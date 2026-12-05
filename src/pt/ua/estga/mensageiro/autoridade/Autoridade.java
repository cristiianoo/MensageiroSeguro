package pt.ua.estga.mensageiro.autoridade;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.stream.Stream;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

import pt.ua.estga.mensageiro.protocolo.LimiteLigacoes;
import pt.ua.estga.mensageiro.protocolo.Protocolo;
import pt.ua.estga.mensageiro.seguranca.ArmazemChaves;
import pt.ua.estga.mensageiro.seguranca.Caminhos;
import pt.ua.estga.mensageiro.seguranca.CertificadoX509;
import pt.ua.estga.mensageiro.seguranca.ConfiguracaoTLS;
import pt.ua.estga.mensageiro.seguranca.IdentidadeLocal;

/**
 * Autoridade de registo: a única parte do sistema com a chave da CA.
 *
 * No primeiro arranque cria a CA, a sua própria identidade TLS e a do
 * relay. Depois emite certificados de utilizador a quem pedir um nome
 * livre e provar que tem a chave privada correspondente.
 *
 * Está separada do relay de propósito: quem controla o relay não
 * consegue emitir um certificado falso para se fazer passar por alguém.
 */
public final class Autoridade {

    private static final Duration VALIDADE_CA = Duration.ofDays(3650);
    private static final Duration VALIDADE = Duration.ofDays(365);
    private static final int MAXIMO_CONTAS = 10_000;

    // Criar conta é anónimo: sem limite, qualquer um esgotava as threads.
    private static final LimiteLigacoes LIMITE = new LimiteLigacoes(64, 32);

    private final IdentidadeLocal ca;

    private Autoridade(IdentidadeLocal ca) {
        this.ca = ca;
    }

    public static void main(String[] args) throws Exception {
        try {
            if (!preparado()) {
                preparar();
            }
        } catch (IllegalStateException pastaInvalida) {
            System.err.println(pastaInvalida.getMessage());
            System.exit(1);
        }

        IdentidadeLocal ca = IdentidadeLocal.carregar(Caminhos.CA,
                ArmazemChaves.lerSegredo(Caminhos.CA_SEGREDO), "ca");
        Autoridade autoridade = new Autoridade(ca);

        char[] segredo = ArmazemChaves.lerSegredo(Caminhos.AUTORIDADE_SEGREDO);
        // Não pede certificado a quem cria conta: não precisa de confiar em
        // nenhuma CA, nem de ler a pasta do projeto (pode ser de outro
        // utilizador do sistema).
        SSLContext contexto = ConfiguracaoTLS.criarContextoServidor(
                Caminhos.AUTORIDADE, segredo);
        java.util.Arrays.fill(segredo, '\0');

        Files.createDirectories(Caminhos.EMITIDOS);

        try (SSLServerSocket servidor = (SSLServerSocket)
                    contexto.getServerSocketFactory().createServerSocket(
                            Caminhos.PORTA_AUTORIDADE, 50,
                            InetAddress.getLoopbackAddress());
             ExecutorService tarefas =
                    Executors.newVirtualThreadPerTaskExecutor()) {

            servidor.setEnabledProtocols(new String[] {"TLSv1.3"});
            // Quem cria conta ainda não tem certificado: só o servidor
            // se autentica nesta ligação.
            servidor.setNeedClientAuth(false);

            System.out.println("Autoridade à escuta na porta "
                    + Caminhos.PORTA_AUTORIDADE + ", apenas neste computador. "
                    + "Contas emitidas: " + contarEmitidos());

            while (true) {
                SSLSocket cliente = (SSLSocket) servidor.accept();
                java.net.InetAddress origem = cliente.getInetAddress();

                if (!LIMITE.entrar(origem)) {
                    try {
                        cliente.setSoLinger(true, 0);
                        cliente.close();
                    } catch (IOException ignorado) {
                        // Já estava fechada.
                    }
                    continue;
                }

                tarefas.submit(() -> {
                    try {
                        autoridade.atender(cliente);
                    } finally {
                        LIMITE.sair(origem);
                    }
                });
            }
        } catch (java.net.BindException emUso) {
            System.err.println("A porta " + Caminhos.PORTA_AUTORIDADE
                    + " já está em uso. Há outra Autoridade a correr?");
            System.exit(1);
        }
    }

    /** Um pedido por ligação: criar conta. */
    private void atender(SSLSocket cliente) {
        try (cliente) {
            cliente.setSoTimeout(10_000);
            cliente.startHandshake();

            DataInputStream entrada =
                    new DataInputStream(cliente.getInputStream());
            DataOutputStream saida =
                    new DataOutputStream(cliente.getOutputStream());

            Protocolo.Mensagem pedido = Protocolo.receber(entrada);

            if (pedido.tipo() != Protocolo.CRIAR_CONTA) {
                responder(saida, Protocolo.ERRO, "Pedido desconhecido.");
                return;
            }

            try {
                X509Certificate certificado =
                        emitir(PedidoConta.descodificar(pedido.dados()));

                Protocolo.enviar(saida, Protocolo.CERTIFICADO,
                        certificado.getEncoded());
            } catch (FileAlreadyExistsException ocupado) {
                responder(saida, Protocolo.NOME_OCUPADO,
                        "Esse nome já está em uso.");
            } catch (Exception recusado) {
                System.out.println("Pedido recusado: " + recusado.getMessage());
                responder(saida, Protocolo.ERRO, recusado.getMessage());
            }
        } catch (EOFException fim) {
            // O cliente desistiu.
        } catch (Exception erro) {
            System.err.println("Ligação interrompida: "
                    + erro.getClass().getSimpleName() + " — "
                    + erro.getMessage());
        }
    }

    /**
     * Valida o pedido e emite o certificado. Sincronizado: dois pedidos
     * para o mesmo nome ao mesmo tempo não podem ambos ganhar.
     */
    synchronized X509Certificate emitir(PedidoConta pedido) throws Exception {
        PublicKey chave = pedido.validar();

        Path destino = Caminhos.EMITIDOS.resolve(pedido.nome() + ".cer");

        if (Files.exists(destino)) {
            // A resposta anterior pode ter-se perdido. Só quem provou ter
            // a mesma chave recebe o mesmo certificado.
            X509Certificate existente = ler(destino);
            if (existente.getPublicKey().equals(chave)) {
                existente.checkValidity();
                System.out.println("Conta confirmada de novo: " + pedido.nome());
                return existente;
            }
            throw new FileAlreadyExistsException(pedido.nome());
        }

        if (contarEmitidos() >= MAXIMO_CONTAS) {
            throw new IllegalStateException("Limite de contas atingido.");
        }

        X509Certificate certificado = CertificadoX509.emitir(
                ca.certificado(), ca.chavePrivada(), chave, pedido.nome(),
                CertificadoX509.Tipo.CLIENTE, VALIDADE);

        // Escrita atómica: uma falha não deixa um certificado incompleto a
        // ocupar o nome.
        Path temporario = Caminhos.EMITIDOS.resolve(pedido.nome() + ".tmp");
        Files.write(temporario, certificado.getEncoded(),
                StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING,
                StandardOpenOption.WRITE, StandardOpenOption.SYNC);
        Files.move(temporario, destino, StandardCopyOption.ATOMIC_MOVE);

        System.out.println("Conta criada: " + pedido.nome());
        return certificado;
    }

    private static long contarEmitidos() throws IOException {
        try (Stream<Path> ficheiros = Files.list(Caminhos.EMITIDOS)) {
            return ficheiros.filter(f -> f.toString().endsWith(".cer")).count();
        }
    }

    private static X509Certificate ler(Path ficheiro) throws Exception {
        try (InputStream entrada = Files.newInputStream(ficheiro)) {
            return (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(entrada);
        }
    }

    private static void responder(DataOutputStream saida, int tipo,
            String texto) throws IOException {
        Protocolo.enviar(saida, tipo, texto.getBytes(StandardCharsets.UTF_8));
    }

    // ------------------------------------------------------------------
    // Primeiro arranque
    // ------------------------------------------------------------------

    /**
     * A Autoridade só olha para os seus próprios ficheiros: quando corre
     * com outro utilizador do sistema não consegue ler a pasta do relay.
     * Só no primeiro arranque, sem CA, verifica que não há restos de outra
     * instalação na pasta comum.
     */
    private static boolean preparado() throws IOException {
        Path[] proprios = {Caminhos.CA, Caminhos.CA_SEGREDO,
                Caminhos.AUTORIDADE, Caminhos.AUTORIDADE_SEGREDO};

        int existentes = 0;
        for (Path ficheiro : proprios) {
            if (Files.exists(ficheiro)) {
                existentes++;
            }
        }

        if (existentes == proprios.length) {
            return true;
        }

        if (existentes > 0 || Files.exists(Caminhos.RELAY)
                || Files.exists(Caminhos.CA_PUBLICO)
                || Files.exists(Caminhos.RAIZ.resolve("confianca"))
                || Files.exists(Caminhos.RAIZ.resolve("identidades"))) {
            throw new IllegalStateException("A CA não foi encontrada em "
                    + Caminhos.RAIZ_AUTORIDADE + ", mas a pasta " + Caminhos.RAIZ
                    + " já tem identidades (de outra CA, incompletas ou do "
                    + "script antigo). Se separaste a Autoridade, define "
                    + "MENSAGEIRO_AUTORIDADE. Senão, move a pasta "
                    + "(mv certificados certificados-antigos) e arranca de novo.");
        }
        return false;
    }

    private static void preparar() throws Exception {
        System.out.println("Primeiro arranque: a criar a CA e as "
                + "identidades da Autoridade e do relay…");

        KeyPairGenerator gerador = KeyPairGenerator.getInstance("RSA");
        gerador.initialize(3072);

        // CA
        KeyPair chavesCA = gerador.generateKeyPair();
        X509Certificate ca = CertificadoX509.criarCA(
                chavesCA, "CA Grupo 09", VALIDADE_CA);
        ArmazemChaves.guardarIdentidade(Caminhos.CA, "ca",
                chavesCA.getPrivate(),
                ArmazemChaves.criarSegredo(Caminhos.CA_SEGREDO), ca);
        ArmazemChaves.escreverPublico(Caminhos.CA_PUBLICO,
                CertificadoX509.pem(ca));

        // Identidade TLS da própria Autoridade
        KeyPair chavesAutoridade = gerador.generateKeyPair();
        X509Certificate autoridade = CertificadoX509.emitir(ca,
                chavesCA.getPrivate(), chavesAutoridade.getPublic(),
                "localhost", CertificadoX509.Tipo.AUTORIDADE, VALIDADE);
        ArmazemChaves.guardarIdentidade(Caminhos.AUTORIDADE, "autoridade",
                chavesAutoridade.getPrivate(),
                ArmazemChaves.criarSegredo(Caminhos.AUTORIDADE_SEGREDO),
                autoridade, ca);
        ArmazemChaves.escreverPublico(Caminhos.AUTORIDADE_PUBLICO,
                CertificadoX509.pem(autoridade));

        // Identidade do relay: TLS e assinatura dos pontos de controlo.
        KeyPair chavesRelay = gerador.generateKeyPair();
        X509Certificate relay = CertificadoX509.emitir(ca,
                chavesCA.getPrivate(), chavesRelay.getPublic(),
                "localhost", CertificadoX509.Tipo.RELAY, VALIDADE);
        ArmazemChaves.guardarIdentidade(Caminhos.RELAY, "relay",
                chavesRelay.getPrivate(),
                ArmazemChaves.criarSegredo(Caminhos.RELAY_SEGREDO),
                relay, ca);
        ArmazemChaves.escreverPublico(Caminhos.RELAY_PUBLICO,
                CertificadoX509.pem(relay));

        System.out.println("Pasta da Autoridade: " + Caminhos.RAIZ_AUTORIDADE
                + ". Para a separar do relay: scripts/separar-autoridade.sh.");
        System.out.println("Preparação concluída. Os segredos dos servidores "
                + "estão em " + Caminhos.RAIZ + " (só legíveis pelo dono).");
    }
}
