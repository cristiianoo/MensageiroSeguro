package pt.ua.estga.mensageiro.cliente;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

import pt.ua.estga.mensageiro.autoridade.PedidoConta;
import pt.ua.estga.mensageiro.protocolo.Protocolo;
import pt.ua.estga.mensageiro.seguranca.ArmazemChaves;
import pt.ua.estga.mensageiro.seguranca.Caminhos;
import pt.ua.estga.mensageiro.seguranca.CertificadoX509;
import pt.ua.estga.mensageiro.seguranca.ConfiguracaoTLS;
import pt.ua.estga.mensageiro.seguranca.IdentidadeLocal;
import pt.ua.estga.mensageiro.seguranca.ValidacaoCertificado;

/** Contas guardadas neste computador e criação de contas novas. */
public final class Contas {

    public static final int MINIMO_PALAVRA_PASSE = 8;

    private Contas() {
    }

    /** O nome pertence a outra pessoa. */
    public static final class NomeOcupado extends IOException {
        NomeOcupado(String motivo) {
            super(motivo);
        }
    }

    public static boolean existe(String nome) {
        return nome.matches("[a-z0-9_-]{3,32}")
                && Files.exists(Caminhos.conta(nome));
    }

    /**
     * Cria uma conta nova:
     * 1. gera o par de chaves aqui (a chave privada nunca sai daqui);
     * 2. guarda-o já, cifrado com a palavra-passe, como conta pendente;
     * 3. pede à Autoridade um certificado, com prova de posse;
     * 4. confirma que o certificado é da CA, para este nome e esta chave;
     * 5. guarda a conta definitiva e apaga a pendente.
     *
     * Se falhar depois do passo 2, repetir com a mesma palavra-passe usa a
     * mesma chave, e a Autoridade devolve o certificado já emitido. Sem
     * isto, uma resposta perdida deixava o nome ocupado para sempre.
     *
     * A palavra-passe não é enviada a ninguém.
     */
    public static void criar(String nome, char[] palavraPasse)
            throws Exception {

        PedidoConta.validarNome(nome);

        if (palavraPasse.length < MINIMO_PALAVRA_PASSE) {
            throw new IllegalArgumentException("A palavra-passe tem de ter "
                    + "pelo menos " + MINIMO_PALAVRA_PASSE + " caracteres.");
        }

        if (existe(nome)) {
            throw new IllegalStateException(
                    "Já existe a conta " + nome + " neste computador.");
        }

        Path pendente = Caminhos.contaPendente(nome);
        KeyPair chaves = chavesPendentes(nome, pendente, palavraPasse);

        byte[] resposta;
        try {
            resposta = pedirCertificado(PedidoConta.criar(nome, chaves));
        } catch (NomeOcupado definitivo) {
            // Esta chave nunca vai servir: a próxima tentativa é limpa.
            Files.deleteIfExists(pendente);
            throw definitivo;
        }

        // Não confiamos cegamente na resposta: tem de ser um certificado
        // de utilizador da nossa CA, com o nome pedido e a nossa chave.
        X509Certificate certificado =
                ValidacaoCertificado.validarUtilizador(resposta, nome);

        if (!certificado.getPublicKey().equals(chaves.getPublic())) {
            throw new SecurityException(
                    "O certificado recebido não é para a chave gerada.");
        }

        ArmazemChaves.guardarIdentidade(Caminhos.conta(nome), nome,
                chaves.getPrivate(), palavraPasse,
                certificado, ConfiguracaoTLS.lerCA());
        Files.deleteIfExists(pendente);
    }

    private static KeyPair chavesPendentes(
            String nome, Path pendente, char[] palavraPasse) throws Exception {

        if (Files.exists(pendente)) {
            try {
                IdentidadeLocal guardada = IdentidadeLocal.carregar(
                        pendente, palavraPasse, nome);
                return new KeyPair(guardada.certificado().getPublicKey(),
                        guardada.chavePrivada());
            } catch (IOException outraPalavraPasse) {
                throw new IllegalStateException("A criação da conta " + nome
                        + " ficou a meio. Usa a palavra-passe que escolheste "
                        + "nessa altura, ou apaga " + pendente
                        + " para desistir.", outraPalavraPasse);
            }
        }

        KeyPairGenerator gerador = KeyPairGenerator.getInstance("RSA");
        gerador.initialize(3072);
        KeyPair chaves = gerador.generateKeyPair();

        // O PKCS12 exige um certificado. Este é provisório e autoassinado:
        // só transporta a chave pública e ninguém confia nele.
        ArmazemChaves.guardarIdentidade(pendente, nome,
                chaves.getPrivate(), palavraPasse,
                CertificadoX509.criarCA(
                        chaves, "provisorio", Duration.ofDays(3650)));
        return chaves;
    }

    private static byte[] pedirCertificado(PedidoConta pedido)
            throws Exception {

        try (SSLSocket ligacao = (SSLSocket) ConfiguracaoTLS
                .criarContextoSemIdentidade().getSocketFactory()
                .createSocket()) {

            ligacao.setEnabledProtocols(new String[] {"TLSv1.3"});

            // Confirmamos que falamos com um servidor da nossa CA.
            SSLParameters parametros = ligacao.getSSLParameters();
            parametros.setEndpointIdentificationAlgorithm("HTTPS");
            ligacao.setSSLParameters(parametros);

            try {
                ligacao.connect(new InetSocketAddress(
                        "localhost", Caminhos.PORTA_AUTORIDADE), 5_000);
            } catch (java.net.ConnectException semServidor) {
                throw new IOException("Não foi possível contactar a "
                        + "Autoridade em localhost:" + Caminhos.PORTA_AUTORIDADE
                        + ". Está a correr?", semServidor);
            }
            ligacao.setSoTimeout(15_000);

            ligacao.startHandshake();
            ValidacaoCertificado.exigirPapel((X509Certificate)
                    ligacao.getSession().getPeerCertificates()[0],
                    CertificadoX509.Tipo.AUTORIDADE);

            Protocolo.enviar(new DataOutputStream(ligacao.getOutputStream()),
                    Protocolo.CRIAR_CONTA, pedido.codificar());

            Protocolo.Mensagem resposta = Protocolo.receber(
                    new DataInputStream(ligacao.getInputStream()));

            if (resposta.tipo() == Protocolo.NOME_OCUPADO) {
                throw new NomeOcupado(new String(
                        resposta.dados(), StandardCharsets.UTF_8));
            }
            if (resposta.tipo() == Protocolo.ERRO) {
                throw new IllegalStateException("Conta recusada: " + new String(
                        resposta.dados(), StandardCharsets.UTF_8));
            }
            if (resposta.tipo() != Protocolo.CERTIFICADO) {
                throw new IllegalStateException("Resposta inesperada.");
            }
            return resposta.dados();
        }
    }

    // ------------------------------------------------------------------
    // Contactos: só nomes, um por linha. O certificado é sempre pedido
    // ao relay e validado de novo quando é preciso.
    // ------------------------------------------------------------------

    public static List<String> contactos(String conta) {
        List<String> nomes = new ArrayList<>();
        try {
            for (String linha : Files.readAllLines(
                    Caminhos.contactos(conta), StandardCharsets.UTF_8)) {
                if (linha.matches("[a-z0-9_-]{1,32}")
                        && !nomes.contains(linha)) {
                    nomes.add(linha);
                }
            }
        } catch (IOException semFicheiro) {
            // Ainda não há contactos.
        }
        return nomes;
    }

    public static void adicionarContacto(String conta, String contacto)
            throws IOException {
        if (contactos(conta).contains(contacto)) {
            return;
        }
        Files.writeString(Caminhos.contactos(conta), contacto + "\n",
                StandardCharsets.UTF_8, StandardOpenOption.CREATE,
                StandardOpenOption.APPEND);
    }
}
