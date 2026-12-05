package pt.ua.estga.mensageiro.cliente;

import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Comparator;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

import pt.ua.estga.mensageiro.seguranca.ArmazemChaves;
import pt.ua.estga.mensageiro.seguranca.Caminhos;
import pt.ua.estga.mensageiro.seguranca.CertificadoX509;
import pt.ua.estga.mensageiro.seguranca.ConfiguracaoTLS;

/** Módulo A: relays falsos. Correr com o relay verdadeiro parado. */
public final class TesteRelayFalso {

    private static final char[] PASSE = "so-para-este-teste".toCharArray();

    public static void main(String[] args) throws Exception {
        ContasTeste.preparar();
        Path pasta = Files.createTempDirectory("relay-falso-g09-");

        try {
            KeyPairGenerator gerador = KeyPairGenerator.getInstance("RSA");
            gerador.initialize(3072);

            // Controlo: sem um relay bom aceite, rejeitar não provava nada.
            testar(Caminhos.RELAY,
                    ArmazemChaves.lerSegredo(Caminhos.RELAY_SEGREDO),
                    "relay verdadeiro", true);

            KeyPair outraCA = gerador.generateKeyPair();
            X509Certificate ca = CertificadoX509.criarCA(
                    outraCA, "CA Grupo 09", Duration.ofDays(1));
            KeyPair falso = gerador.generateKeyPair();
            Path identidade = pasta.resolve("falso.p12");
            ArmazemChaves.guardarIdentidade(identidade, "relay",
                    falso.getPrivate(), PASSE, CertificadoX509.emitir(ca,
                            outraCA.getPrivate(), falso.getPublic(), "localhost",
                            CertificadoX509.Tipo.RELAY, Duration.ofDays(1)), ca);
            testar(identidade, PASSE, "emitido por outra CA com o mesmo nome", false);

            Path autoassinado = pasta.resolve("autoassinado.p12");
            ArmazemChaves.guardarIdentidade(autoassinado, "relay",
                    outraCA.getPrivate(), PASSE, ca);
            testar(autoassinado, PASSE, "certificado autoassinado", false);

            testar(Caminhos.conta(ContasTeste.JOAO), ContasTeste.passe(),
                    "certificado da CA emitido apenas para cliente", false);
            testar(Caminhos.AUTORIDADE,
                    ArmazemChaves.lerSegredo(Caminhos.AUTORIDADE_SEGREDO),
                    "certificado da Autoridade", false);
        } finally {
            try (var caminhos = Files.walk(pasta)) {
                for (Path p : caminhos.sorted(Comparator.reverseOrder()).toList()) {
                    Files.delete(p);
                }
            }
        }
    }

    private static void testar(Path identidade, char[] passe, String caso,
            boolean esperado) throws Exception {

        SSLContext contexto = ConfiguracaoTLS.criarContexto(identidade, passe);

        try (SSLServerSocket servidor = (SSLServerSocket)
                     contexto.getServerSocketFactory().createServerSocket(
                             Caminhos.PORTA_RELAY, 5,
                             InetAddress.getLoopbackAddress());
             ExecutorService tarefas = Executors.newSingleThreadExecutor()) {

            servidor.setEnabledProtocols(new String[] {"TLSv1.3"});
            servidor.setSoTimeout(10_000);

            Future<?> servir = tarefas.submit(() -> {
                try (SSLSocket socket = (SSLSocket) servidor.accept()) {
                    socket.setSoTimeout(10_000);
                    socket.startHandshake();
                    socket.getInputStream().read();
                } catch (java.io.IOException fim) {
                    // O cliente termina a ligação.
                }
            });

            boolean aceite;
            try {
                ContasTeste.ligar(ContasTeste.JOAO, new SemMensagens()).close();
                aceite = true;
            } catch (SessaoCliente.RelayRejeitado rejeitado) {
                aceite = false;
            }
            servir.get(15, TimeUnit.SECONDS);

            if (aceite != esperado) {
                throw new AssertionError(caso + ": aceite=" + aceite);
            }
            System.out.println("OK — " + (aceite
                    ? "aceite: " : "relay falso rejeitado: ") + caso + ".");
        }
    }

    private static final class SemMensagens implements SessaoCliente.Ouvinte {
        @Override
        public void mensagemVerificada(String remetente, String texto) {
        }

        @Override
        public void mensagemRejeitada(String motivo) {
        }

        @Override
        public void ligacaoTerminada(String motivo) {
        }
    }
}
