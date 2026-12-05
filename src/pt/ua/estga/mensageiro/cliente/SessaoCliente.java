package pt.ua.estga.mensageiro.cliente;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

import pt.ua.estga.mensageiro.protocolo.Protocolo;
import pt.ua.estga.mensageiro.seguranca.Caminhos;
import pt.ua.estga.mensageiro.seguranca.CertificadoX509;
import pt.ua.estga.mensageiro.seguranca.ConfiguracaoTLS;
import pt.ua.estga.mensageiro.seguranca.EnvelopeSeguro;
import pt.ua.estga.mensageiro.seguranca.IdentidadeLocal;
import pt.ua.estga.mensageiro.seguranca.ValidacaoCertificado;

/**
 * Sessão de um cliente com o relay: ligação TLS, pedidos e receção
 * de envelopes. Usada pelo cliente de consola e pela interface gráfica,
 * para que a lógica de segurança exista num único sítio.
 */
public final class SessaoCliente implements AutoCloseable {

    /** Recebe o que chega do relay sem ter sido pedido. */
    public interface Ouvinte {

        /**
         * Só é chamado depois de verificar assinatura e decifrar. Só deve
         * regressar com a mensagem mostrada: a seguir é confirmada ao
         * relay, que a apaga. Se lançar uma exceção, não é confirmada.
         */
        void mensagemVerificada(String remetente, String texto);

        /** O remetente indicado não é fiável: o envelope falhou. */
        void mensagemRejeitada(String motivo);

        /** Mensagem já aceite antes: não volta a ser mostrada. */
        default void mensagemRepetida(String remetente) {
        }

        /** Não foi possível verificar agora: fica guardada no relay. */
        default void mensagemAdiada(String motivo) {
            mensagemRejeitada("ficou no relay para nova tentativa: " + motivo);
        }

        void ligacaoTerminada(String motivo);
    }

    /** O certificado do relay não foi aceite (módulo A). */
    public static final class RelayRejeitado extends IOException {
        RelayRejeitado(Exception causa) {
            super("Relay rejeitado: o certificado apresentado não é válido "
                    + "para esta CA ou para localhost.", causa);
        }
    }

    private final String utilizador;
    private final IdentidadeLocal identidade;
    private final SSLSocket ligacao;
    private final DataInputStream entrada;
    private final DataOutputStream saida;
    private final Ouvinte ouvinte;
    private final MensagensRecebidas recebidas;

    private final ArrayBlockingQueue<Protocolo.Mensagem> respostas =
            new ArrayBlockingQueue<>(16);

    private final Object pedidos = new Object();

    // Limitamos as mensagens que ficam à espera de verificação.
    // O relay só envia 32 de cada vez sem confirmação (a janela).
    private final ThreadPoolExecutor entregas = new ThreadPoolExecutor(
            1, 1, 0L, TimeUnit.MILLISECONDS,
            new ArrayBlockingQueue<>(256),
            Thread.ofPlatform().daemon().name("entregas").factory(),
            new ThreadPoolExecutor.AbortPolicy());

    private final Thread leitor;

    private volatile boolean ativa = true;

    private SessaoCliente(
            String utilizador,
            IdentidadeLocal identidade,
            SSLSocket ligacao,
            MensagensRecebidas recebidas,
            Ouvinte ouvinte) throws IOException {

        this.utilizador = utilizador;
        this.identidade = identidade;
        this.ligacao = ligacao;
        this.ouvinte = ouvinte;
        this.recebidas = recebidas;

        entrada = new DataInputStream(ligacao.getInputStream());
        saida = new DataOutputStream(ligacao.getOutputStream());

        leitor = Thread.ofPlatform().daemon().name("leitor").start(this::ler);
    }

    /**
     * Abre a conta local com a palavra-passe pessoal, valida-a e liga
     * ao relay por TLS mútuo. A palavra-passe só decifra o PKCS12 neste
     * computador e é apagada da memória antes de retornar.
     */
    public static SessaoCliente ligar(
            String utilizador,
            char[] palavraPasse,
            Ouvinte ouvinte) throws Exception {

        SSLContext contexto;
        IdentidadeLocal identidade;

        try {
            if (!Contas.existe(utilizador)) {
                throw new IllegalStateException("Não existe a conta "
                        + utilizador + " neste computador.");
            }

            Path ficheiro = Caminhos.conta(utilizador);

            contexto = ConfiguracaoTLS.criarContexto(ficheiro, palavraPasse);

            identidade = IdentidadeLocal.carregar(
                    ficheiro, palavraPasse, utilizador);

            // Confirmamos também a identidade carregada localmente.
            ValidacaoCertificado.validarUtilizador(
                    identidade.certificado().getEncoded(), utilizador);
        } finally {
            Arrays.fill(palavraPasse, '\0');
        }

        MensagensRecebidas recebidas = new MensagensRecebidas(
                Caminhos.recebidas(utilizador));

        SSLSocket ligacao = null;

        try {
            ligacao = (SSLSocket) contexto.getSocketFactory().createSocket();
            ligacao.setEnabledProtocols(new String[] {"TLSv1.3"});

            SSLParameters parametros = ligacao.getSSLParameters();
            parametros.setEndpointIdentificationAlgorithm("HTTPS");
            ligacao.setSSLParameters(parametros);

            ligacao.connect(new InetSocketAddress(
                    "localhost", Caminhos.PORTA_RELAY), 5_000);
            ligacao.setSoTimeout(10_000);

            try {
                ligacao.startHandshake();
            } catch (SSLHandshakeException falhaTLS) {
                // Demonstração do módulo A: relay falso ou não confiável.
                throw new RelayRejeitado(falhaTLS);
            }

            try {
                // Um certificado da Autoridade também passaria no TLS.
                ValidacaoCertificado.exigirPapel((X509Certificate)
                        ligacao.getSession().getPeerCertificates()[0],
                        CertificadoX509.Tipo.RELAY);
            } catch (Exception papelErrado) {
                throw new RelayRejeitado(papelErrado);
            }

            // A partir daqui podemos ficar à espera de mensagens.
            ligacao.setSoTimeout(0);

            return new SessaoCliente(utilizador, identidade, ligacao,
                    recebidas, ouvinte);

        } catch (Exception erro) {
            recebidas.close();
            if (ligacao != null) {
                ligacao.close();
            }
            throw erro;
        }
    }

    public String utilizador() {
        return utilizador;
    }

    public String protocolo() {
        return ligacao.getSession().getProtocol();
    }

    public boolean ativa() {
        return ativa;
    }

    /** Associa esta sessão à identidade do certificado TLS. */
    public String registar() throws Exception {
        Protocolo.Mensagem resposta = pedir(Protocolo.REGISTAR, new byte[0]);
        exigirSucesso(resposta);
        return texto(resposta);
    }

    /**
     * Pede as mensagens guardadas. As entregas chegam antes da resposta
     * e seguem o caminho normal de verificação, até ao Ouvinte.
     */
    public String levantar() throws Exception {
        Protocolo.Mensagem resposta = pedir(Protocolo.LEVANTAR, new byte[0]);
        exigirSucesso(resposta);
        return texto(resposta);
    }

    /** Obtém o certificado de um utilizador e valida-o com a CA. */
    public X509Certificate procurar(String nome) throws Exception {
        if (!nome.matches("[a-z0-9_-]{1,32}")) {
            throw new IllegalArgumentException("Identificador inválido.");
        }

        Protocolo.Mensagem resposta = pedir(
                Protocolo.PROCURAR,
                nome.getBytes(StandardCharsets.UTF_8));

        if (resposta.tipo() == Protocolo.ERRO) {
            throw new IllegalStateException(texto(resposta));
        }

        if (resposta.tipo() != Protocolo.CERTIFICADO) {
            throw new IllegalStateException("Resposta inesperada à procura.");
        }

        return ValidacaoCertificado.validarUtilizador(resposta.dados(), nome);
    }

    /** Valida o destinatário, cria o envelope e envia-o. */
    public String enviar(String destinatario, String mensagem)
            throws Exception {

        X509Certificate certificado = procurar(destinatario);

        byte[] envelope = EnvelopeSeguro.criar(
                utilizador,
                destinatario,
                mensagem.getBytes(StandardCharsets.UTF_8),
                identidade.chavePrivada(),
                certificado.getPublicKey());

        ByteArrayOutputStream bytes = new ByteArrayOutputStream();

        try (DataOutputStream pedido = new DataOutputStream(bytes)) {
            pedido.writeUTF(destinatario);
            pedido.writeInt(envelope.length);
            pedido.write(envelope);
        }

        Protocolo.Mensagem resposta =
                pedir(Protocolo.ENVIAR, bytes.toByteArray());

        exigirSucesso(resposta);
        return texto(resposta);
    }

    @Override
    public void close() {
        terminarLigacao();
        leitor.interrupt();
        entregas.shutdownNow();

        try {
            // A mensagem em curso acaba antes de libertarmos o registo.
            entregas.awaitTermination(2, TimeUnit.SECONDS);
        } catch (InterruptedException interrompido) {
            Thread.currentThread().interrupt();
        }
        try {
            recebidas.close();
        } catch (IOException ignorado) {
            // Cada linha já foi forçada para o disco.
        }
    }

    private void ler() {
        try {
            while (ativa) {
                Protocolo.Mensagem mensagem = Protocolo.receber(entrada);

                if (mensagem.tipo() == Protocolo.ENTREGA) {
                    if (entregas.isShutdown()) {
                        break;
                    }

                    entregas.submit(() -> receberEnvelope(mensagem));
                } else if (!respostas.offer(mensagem)) {
                    throw new IllegalStateException(
                            "Demasiadas respostas pendentes.");
                }
            }
        } catch (Exception erro) {
            if (ativa) {
                // Um fecho normal do relay chega como EOF, sem mensagem.
                ouvinte.ligacaoTerminada(erro instanceof java.io.EOFException
                        || erro.getMessage() == null
                                ? "o relay fechou a ligação."
                                : erro.getMessage());
            }
            terminarLigacao();
        }
    }

    private Protocolo.Mensagem pedir(int tipo, byte[] dados)
            throws Exception {

        // Só há um pedido em espera de resposta de cada vez.
        synchronized (pedidos) {
            if (!ativa) {
                throw new IllegalStateException("A ligação está fechada.");
            }

            synchronized (saida) {
                Protocolo.enviar(saida, tipo, dados);
            }

            Protocolo.Mensagem resposta =
                    respostas.poll(15, TimeUnit.SECONDS);

            if (resposta == null) {
                // Não reutilizamos uma sessão com respostas incertas.
                terminarLigacao();
                throw new IllegalStateException(
                        "O relay não respondeu a tempo. Reinicia o cliente.");
            }

            return resposta;
        }
    }

    /**
     * Trata uma entrega e responde ao relay:
     * - aceite, repetida ou inválida: confirmada, o relay apaga-a;
     * - impossível de verificar agora: adiada, o relay mantém-na.
     *
     * A ordem importa: mostrar, registar em disco e só depois confirmar.
     * Uma falha a meio pode mostrar a mensagem outra vez, mas não a perde.
     */
    private void receberEnvelope(Protocolo.Mensagem entrega) {
        String id = null;
        boolean tratada = false;

        try {
            String remetente;
            byte[] envelope;

            try (DataInputStream dados = new DataInputStream(
                    new ByteArrayInputStream(entrega.dados()))) {
                id = dados.readUTF();
                remetente = dados.readUTF();
                int tamanho = dados.readInt();

                if (tamanho < 1 || tamanho > 60 * 1024) {
                    throw new IllegalArgumentException(
                            "Tamanho de envelope inválido.");
                }

                envelope = new byte[tamanho];
                dados.readFully(envelope);

                if (dados.read() != -1) {
                    throw new IllegalArgumentException(
                            "Dados adicionais na entrega.");
                }
            } catch (Exception malFormada) {
                tratada = true;
                throw malFormada;
            }

            X509Certificate certificado;
            try {
                certificado = procurar(remetente);
            } catch (Exception semCertificado) {
                // Pode ser passageiro: não deitamos a mensagem fora.
                avisarAdiada(semCertificado);
                return;
            }

            EnvelopeSeguro.Aberto aberto;
            try {
                aberto = EnvelopeSeguro.abrirComId(
                        envelope,
                        remetente,
                        utilizador,
                        certificado.getPublicKey(),
                        identidade.chavePrivada());
            } catch (Exception invalido) {
                // Com o certificado validado, tentar de novo não a torna válida.
                tratada = true;
                throw invalido;
            }

            if (recebidas.contem(remetente, aberto.id())) {
                tratada = true;
                ouvinte.mensagemRepetida(remetente);
                return;
            }

            try {
                // Só entregamos o conteúdo depois de verificar o envelope.
                ouvinte.mensagemVerificada(remetente,
                        new String(aberto.texto(), StandardCharsets.UTF_8));
                recebidas.acrescentar(remetente, aberto.id());
                tratada = true;
            } catch (Exception naoGuardada) {
                avisarAdiada(naoGuardada);
            }

        } catch (Exception erro) {
            ouvinte.mensagemRejeitada(erro.getMessage());
        } finally {
            if (id != null) {
                responderEntrega(id, tratada);
            }
        }
    }

    private void avisarAdiada(Exception erro) {
        // Ao fechar, as mensagens em curso ficam no relay: não é um erro.
        if (ativa) {
            ouvinte.mensagemAdiada(erro.getMessage());
        }
    }

    private void responderEntrega(String id, boolean tratada) {
        try {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            try (DataOutputStream dados = new DataOutputStream(bytes)) {
                dados.writeBoolean(tratada);
                dados.writeUTF(id);
            }
            synchronized (saida) {
                Protocolo.enviar(saida, Protocolo.CONFIRMAR, bytes.toByteArray());
            }
        } catch (IOException semLigacao) {
            // O relay volta a entregá-la e reconhecemo-la como repetida.
        }
    }

    private static void exigirSucesso(Protocolo.Mensagem resposta) {
        if (resposta.tipo() != Protocolo.SUCESSO) {
            throw new IllegalStateException(
                    "Pedido recusado: " + texto(resposta));
        }
    }

    private void terminarLigacao() {
        ativa = false;

        try {
            ligacao.close();
        } catch (IOException ignorado) {
            // A ligação já está a terminar.
        }
    }

    private static String texto(Protocolo.Mensagem mensagem) {
        return new String(mensagem.dados(), StandardCharsets.UTF_8);
    }
}
