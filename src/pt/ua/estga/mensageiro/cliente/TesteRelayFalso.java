package pt.ua.estga.mensageiro.cliente;

import java.nio.file.*;
import java.util.concurrent.*;
import javax.net.ssl.*;
import pt.ua.estga.mensageiro.seguranca.ConfiguracaoTLS;

/** Correr com o relay verdadeiro parado, numa preparação local de teste. */
public final class TesteRelayFalso {
    private static void testar(Path identidade, char[] passe, String caso) throws Exception {
        SSLContext contexto = ConfiguracaoTLS.criarContexto(identidade, passe,
                Path.of("certificados/confianca/confianca.p12"), passe);
        try (SSLServerSocket servidor = (SSLServerSocket) contexto.getServerSocketFactory()
                .createServerSocket(8443, 5, java.net.InetAddress.getLoopbackAddress());
             ExecutorService tarefas = Executors.newSingleThreadExecutor()) {
            servidor.setEnabledProtocols(new String[]{"TLSv1.3"});
            servidor.setSoTimeout(10000);
            Future<?> aceitando = tarefas.submit(() -> {
                try (SSLSocket socket = (SSLSocket) servidor.accept()) {
                    socket.setSoTimeout(10000); socket.startHandshake();
                    socket.getInputStream().read();
                } catch (java.io.IOException esperado) { /* O cliente termina a ligação. */ }
            });
            boolean rejeitado = false;
            try (var cliente = SessaoCliente.ligar("joao", passe.clone(), passe.clone(), new SessaoCliente.Ouvinte() {
                public void mensagemVerificada(String r, String t) {}
                public void mensagemRejeitada(String m) {}
                public void ligacaoTerminada(String m) {}
            })) {
                throw new AssertionError("Relay falso aceite: " + caso);
            } catch (SessaoCliente.RelayRejeitado esperado) { rejeitado = true; }
            aceitando.get(15, TimeUnit.SECONDS);
            if (!rejeitado) throw new AssertionError(caso);
            System.out.println("OK — relay falso rejeitado: " + caso);
        }
    }
    public static void main(String[] args) throws Exception {
        if (System.console() == null) throw new IllegalStateException("Executa num Terminal interativo.");
        char[] passe = System.console().readPassword("Palavra-passe da preparação de teste: ");
        Path pasta = Files.createTempDirectory("relay-falso-g09-");
        try {
            Path identidade = pasta.resolve("falso.p12");
            String keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
            var processo = new ProcessBuilder(keytool, "-genkeypair", "-alias", "falso", "-keyalg", "RSA", "-keysize", "3072",
                    "-dname", "CN=localhost", "-ext", "SAN=dns:localhost", "-ext", "EKU=serverAuth", "-validity", "1",
                    "-storetype", "PKCS12", "-keystore", identidade.toString(), "-storepass:env", "G09_TESTE_PASSE");
            processo.environment().put("G09_TESTE_PASSE", new String(passe));
            processo.redirectErrorStream(true).redirectOutput(pasta.resolve("keytool.log").toFile());
            if (processo.start().waitFor() != 0) throw new IllegalStateException("Falhou a preparação do certificado falso.");
            testar(identidade, passe, "certificado autoassinado fora da CA");
            testar(Path.of("certificados/identidades/joao.p12"), passe, "certificado da CA emitido apenas para cliente");
        } finally {
            java.util.Arrays.fill(passe, '\0');
            try (var caminhos = Files.walk(pasta)) {
                for (Path p : caminhos.sorted(java.util.Comparator.reverseOrder()).toList()) Files.delete(p);
            }
        }
    }
}
