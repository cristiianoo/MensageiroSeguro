package pt.ua.estga.mensageiro.relay;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

import pt.ua.estga.mensageiro.protocolo.LimiteLigacoes;
import pt.ua.estga.mensageiro.protocolo.Protocolo;
import pt.ua.estga.mensageiro.seguranca.ArmazemChaves;
import pt.ua.estga.mensageiro.seguranca.Caminhos;
import pt.ua.estga.mensageiro.seguranca.ConfiguracaoTLS;
import pt.ua.estga.mensageiro.seguranca.IdentidadeLocal;
import pt.ua.estga.mensageiro.seguranca.ValidacaoCertificado;

public final class Relay {

    private static final Path DADOS = Path.of("dados-relay");
    private static final Path DIRETORIO = DADOS.resolve("utilizadores");

    // Intervalo máximo entre pontos de controlo, mesmo com pouca atividade.
    private static final long SEGUNDOS_ENTRE_PONTOS = 60;

    private static final ConcurrentHashMap<String, X509Certificate>
            utilizadores = new ConcurrentHashMap<>();

    // Ligações abertas: no total e por endereço de origem.
    private static final LimiteLigacoes LIMITE = new LimiteLigacoes(256, 64);

    // Ligações recusadas antes de haver identidade. São contadas e
    // registadas uma vez por intervalo: uma linha por tentativa deixava
    // quem nem tem certificado encher o registo de auditoria.
    private static final AtomicLong FALHAS_TLS = new AtomicLong();
    private static final AtomicLong FALHAS_LIMITE = new AtomicLong();

    private static SessoesRelay sessoes;
    private static RegistoAuditoria auditoria;

    public static void main(String[] args) throws Exception {
        if (!Files.exists(Caminhos.RELAY_SEGREDO)) {
            System.err.println("O relay ainda não tem identidade. Arranca "
                    + "primeiro a Autoridade: no primeiro arranque cria a CA "
                    + "e a identidade do relay.");
            System.exit(1);
        }

        // Arranque sem perguntas: o segredo do PKCS12 está num ficheiro
        // só legível pelo dono (limitação documentada: quem lê o disco
        // do relay fica com a chave do relay).
        char[] segredo = ArmazemChaves.lerSegredo(Caminhos.RELAY_SEGREDO);

        SSLContext contexto;
        IdentidadeLocal identidadeRelay;

        try {
            contexto = ConfiguracaoTLS.criarContexto(Caminhos.RELAY, segredo);

            // A mesma chave assina os pontos de controlo da auditoria.
            identidadeRelay = IdentidadeLocal.carregar(
                    Caminhos.RELAY, segredo, "relay");
        } finally {
            Arrays.fill(segredo, '\0');
        }

        try {
            servir(contexto, identidadeRelay);
        } catch (Exception erro) {
            // Sem isto, as threads já criadas mantinham o processo vivo.
            System.err.println("O relay não pode continuar: "
                    + descrever(erro));
            System.exit(1);
        }
    }

    private static void servir(
            SSLContext contexto, IdentidadeLocal identidadeRelay)
            throws Exception {

        // A porta é aberta antes de tocar na auditoria: um segundo relay
        // falha aqui, sem escrever nada.
        try (SSLServerSocket servidor = (SSLServerSocket)
                    contexto.getServerSocketFactory().createServerSocket(
                            Caminhos.PORTA_RELAY, 50,
                            InetAddress.getLoopbackAddress());
             ExecutorService tarefas =
                    Executors.newVirtualThreadPerTaskExecutor()) {

            servidor.setEnabledProtocols(new String[] {"TLSv1.3"});
            servidor.setNeedClientAuth(true);

            carregarDiretorio();

            sessoes = new SessoesRelay(
                    new ArmazemMensagens(DADOS.resolve("caixas")));
            auditoria = new RegistoAuditoria(
                    DADOS.resolve("auditoria.log"),
                    identidadeRelay.chavePrivada(),
                    identidadeRelay.certificado().getPublicKey());

            auditoria.registar("ARRANQUE");

            ScheduledExecutorService relogio =
                    Executors.newSingleThreadScheduledExecutor();

            relogio.scheduleAtFixedRate(() -> {
                try {
                    registarFalhasAgregadas();
                    auditoria.pontoDeControlo();
                } catch (Exception erro) {
                    System.err.println("Ponto de controlo falhou: "
                            + erro.getMessage());
                }
            }, SEGUNDOS_ENTRE_PONTOS, SEGUNDOS_ENTRE_PONTOS, TimeUnit.SECONDS);

            relogio.scheduleWithFixedDelay(() -> sessoes.fecharBloqueadas(
                    LigacaoCliente.LIMITE_ESCRITA_NANOS), 1, 1, TimeUnit.SECONDS);

            // Ctrl+C: fecha a cadeia com um último ponto de controlo.
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                relogio.shutdownNow();
                try {
                    registarFalhasAgregadas();
                    auditoria.registar("PARAGEM");
                    auditoria.close();
                } catch (Exception ignorado) {
                    // Estamos a terminar.
                }
            }));

            System.out.println(
                    "Relay à escuta na porta 8443, apenas neste computador.");

            while (true) {
                SSLSocket cliente = (SSLSocket) servidor.accept();
                InetAddress origem = cliente.getInetAddress();

                if (!LIMITE.entrar(origem)) {
                    FALHAS_LIMITE.incrementAndGet();
                    fecharJa(cliente);
                    continue;
                }

                tarefas.submit(() -> {
                    try {
                        atender(cliente);
                    } finally {
                        LIMITE.sair(origem);
                    }
                });
            }
        }
    }

    private static void atender(SSLSocket cliente) {

        String identidadeSessao = null;
        LigacaoCliente ligacao = null;

        try (cliente) {
            cliente.setSoTimeout(10_000);
            // Sem isto, close() espera sem limite por uma escrita parada.
            cliente.setSoLinger(true, 1);

            try {
                cliente.startHandshake();
            } catch (IOException falhaTLS) {
                // Sem identidade autenticada: só se conta (inclui quem
                // abre a ligação e não completa o handshake em 10 s).
                FALHAS_TLS.incrementAndGet();
                throw falhaTLS;
            }

            X509Certificate certificado = (X509Certificate)
                    cliente.getSession().getPeerCertificates()[0];

            String identidade = obterIdentidade(certificado);

            System.out.println("Ligação TLS autenticada: " + identidade);

            // Permitimos até 30 minutos sem receber dados do cliente.
            cliente.setSoTimeout(30 * 60 * 1000);

            DataInputStream entrada =
                    new DataInputStream(cliente.getInputStream());
            LigacaoCliente saida = new LigacaoCliente(cliente);

            identidadeSessao = identidade;
            ligacao = saida;
            sessoes.abrir(saida);

            boolean registado = false;

            while (true) {
                Protocolo.Mensagem pedido = Protocolo.receber(entrada);
                // Sem auditoria, esta sessão deixa de aceitar operações.
                auditoria.exigirOperacional();

                switch (pedido.tipo()) {
                    case Protocolo.REGISTAR -> {
                        if (pedido.dados().length != 0) {
                            responderTexto(saida, Protocolo.ERRO,
                                    "O registo não aceita dados adicionais.");
                            continue;
                        }

                        // Um certificado diferente não substitui o anterior.
                        X509Certificate anterior = utilizadores.putIfAbsent(
                                identidade, certificado);

                        if (anterior != null
                                && !anterior.equals(certificado)) {
                            auditoria.registar("FALHA", "certificado",
                                    identidade);
                            responderTexto(saida, Protocolo.ERRO,
                                    "Identidade associada a outro certificado.");
                            continue;
                        }

                        if (!registado) {
                            sessoes.adicionar(identidade, saida);
                        }

                        if (anterior == null) {
                            guardarNoDiretorio(identidade, certificado);
                            auditoria.registar("REGISTO", identidade);
                        }

                        registado = true;
                        responderTexto(saida, Protocolo.SUCESSO,
                                "Registo confirmado: " + identidade);

                        System.out.println("Registo confirmado: " + identidade);
                    }

                    case Protocolo.PROCURAR -> {
                        if (!registado) {
                            responderTexto(saida, Protocolo.ERRO,
                                    "É necessário registar esta ligação.");
                            continue;
                        }

                        String procurado = new String(
                                pedido.dados(), StandardCharsets.UTF_8);

                        if (!identificadorValido(procurado)) {
                            responderTexto(saida, Protocolo.ERRO,
                                    "Identificador inválido.");
                            continue;
                        }

                        X509Certificate encontrado =
                                utilizadores.get(procurado);

                        if (encontrado == null) {
                            responderTexto(saida, Protocolo.ERRO,
                                    "Utilizador não encontrado.");
                        } else {
                            saida.enviar(Protocolo.CERTIFICADO,
                                    encontrado.getEncoded());
                        }
                    }

                    case Protocolo.ENVIAR -> {
                        if (!registado) {
                            responderTexto(saida, Protocolo.ERRO,
                                    "É necessário registar esta ligação.");
                            continue;
                        }

                        try {
                            SessoesRelay.PedidoEnvio envio =
                                    SessoesRelay.interpretar(
                                            identidade, pedido.dados());

                            SessoesRelay.Resultado resultado =
                                    sessoes.encaminhar(envio,
                                            utilizadores::containsKey);

                            auditoria.registar("ENVIO", identidade,
                                    envio.destinatario(),
                                    resultado.name());

                            responderTexto(saida, Protocolo.SUCESSO,
                                    resultado == SessoesRelay.Resultado.ENCAMINHADO
                                            ? "Envelope encaminhado."
                                            : "Destinatário desligado: "
                                              + "envelope guardado no relay.");
                        } catch (IOException erroEnvio) {
                            auditoria.registar("FALHA", "envio", identidade);
                            responderTexto(saida, Protocolo.ERRO,
                                    "Não foi possível encaminhar o envelope: "
                                    + erroEnvio.getMessage());
                        }
                    }

                    case Protocolo.LEVANTAR -> {
                        // Controlo de acesso: só a caixa da identidade
                        // autenticada por TLS; o pedido não leva nome.
                        if (!registado || pedido.dados().length != 0) {
                            auditoria.registar("FALHA", "levantamento",
                                    identidade);
                            responderTexto(saida, Protocolo.ERRO,
                                    "Pedido de levantamento recusado.");
                            continue;
                        }

                        int entregues = sessoes.levantar(identidade, saida);

                        auditoria.registar("LEVANTAMENTO", identidade,
                                Integer.toString(entregues));

                        responderTexto(saida, Protocolo.SUCESSO,
                                "Mensagens levantadas: " + entregues);
                    }

                    case Protocolo.CONFIRMAR -> {
                        // Sem resposta, para não se misturar com as dos
                        // pedidos. Se se perder, a entrega repete-se e o
                        // cliente reconhece-a.
                        if (!registado) {
                            throw new IOException(
                                    "Confirmação sem registo da ligação.");
                        }
                        if (sessoes.confirmar(
                                identidade, saida, pedido.dados())) {
                            auditoria.registar("CONFIRMACAO", identidade);
                        }
                    }

                    default -> responderTexto(saida, Protocolo.ERRO,
                            "Tipo de pedido desconhecido.");
                }
            }
        } catch (EOFException fim) {
            // O cliente terminou a ligação.
        } catch (Exception erro) {
            System.err.println(
                    "Ligação rejeitada ou interrompida: "
                    + erro.getClass().getSimpleName()
                    + " — " + erro.getMessage());
        } finally {
            if (ligacao != null) {
                sessoes.remover(identidadeSessao, ligacao);
            }
        }
    }

    /** Uma linha por tipo e por intervalo, só se houve falhas. */
    private static void registarFalhasAgregadas() {
        long tls = FALHAS_TLS.getAndSet(0);
        if (tls > 0) {
            auditoria.registar("FALHA", "tls", Long.toString(tls));
        }
        long limite = FALHAS_LIMITE.getAndSet(0);
        if (limite > 0) {
            auditoria.registar("FALHA", "limite", Long.toString(limite));
        }
    }

    /** Recusa imediata: sem handshake e sem esperar por dados pendentes. */
    private static void fecharJa(SSLSocket socket) {
        try {
            socket.setSoLinger(true, 0);
            socket.close();
        } catch (IOException ignorado) {
            // Já estava fechada.
        }
    }

    /** Recupera o diretório de utilizadores depois de um reinício. */
    private static void carregarDiretorio() throws Exception {
        Files.createDirectories(DIRETORIO);
        CertificateFactory fabrica = CertificateFactory.getInstance("X.509");

        try (Stream<Path> ficheiros = Files.list(DIRETORIO)) {
            for (Path ficheiro : ficheiros
                    .filter(f -> f.toString().endsWith(".cer")).toList()) {

                X509Certificate certificado = (X509Certificate)
                        fabrica.generateCertificate(new ByteArrayInputStream(
                                Files.readAllBytes(ficheiro)));

                String identidade = obterIdentidade(certificado);

                try {
                    // De uma CA anterior ou expirado: não ocupa o nome, mas
                    // o ficheiro fica. Só um novo registo o substitui.
                    ValidacaoCertificado.validarUtilizador(
                            certificado.getEncoded(), identidade);
                } catch (Exception invalido) {
                    System.out.println("Ignorado no diretório: " + identidade
                            + " (" + invalido.getMessage() + ")");
                    continue;
                }

                utilizadores.put(identidade, certificado);
            }
        }

        System.out.println("Utilizadores conhecidos: " + utilizadores.size());
    }

    private static void guardarNoDiretorio(
            String identidade, X509Certificate certificado) throws Exception {
        Path temporario = DIRETORIO.resolve(identidade + ".tmp");
        Files.write(temporario, certificado.getEncoded());
        Files.move(temporario, DIRETORIO.resolve(identidade + ".cer"),
                StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING);
    }

    private static String obterIdentidade(X509Certificate certificado)
            throws Exception {

        LdapName nome = new LdapName(
                certificado.getSubjectX500Principal().getName());

        String identidade = null;

        for (Rdn atributo : nome.getRdns()) {
            // Nesta versão só aceitamos atributos simples.
            if (atributo.size() != 1) {
                throw new IllegalArgumentException(
                        "Nome do certificado não suportado.");
            }

            if ("CN".equalsIgnoreCase(atributo.getType())) {
                if (identidade != null) {
                    throw new IllegalArgumentException(
                            "Certificado com vários identificadores CN.");
                }
                identidade = atributo.getValue().toString();
            }
        }

        if (!identificadorValido(identidade)) {
            throw new IllegalArgumentException(
                    "Identidade inválida no certificado.");
        }

        return identidade;
    }

    private static String descrever(Exception erro) {
        if (erro instanceof java.net.BindException) {
            return "a porta 8443 já está em uso. Há outro relay a correr?";
        }
        String causa = erro.getCause() == null
                ? "" : " Causa: " + erro.getCause().getMessage();
        return erro.getMessage() + causa;
    }

    private static boolean identificadorValido(String valor) {
        return valor != null && valor.matches("[a-z0-9_-]{1,32}");
    }

    private static void responderTexto(
            LigacaoCliente saida, int tipo, String texto)
            throws IOException {

        saida.enviar(tipo, texto.getBytes(StandardCharsets.UTF_8));
    }
}
