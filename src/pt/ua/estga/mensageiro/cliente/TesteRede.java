package pt.ua.estga.mensageiro.cliente;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.concurrent.*;
import javax.net.ssl.*;
import pt.ua.estga.mensageiro.protocolo.Protocolo;
import pt.ua.estga.mensageiro.seguranca.ConfiguracaoTLS;

/** Teste de integração em duas fases, com reinício manual do relay entre elas. */
public final class TesteRede {
    private static final class Observador implements SessaoCliente.Ouvinte {
        final BlockingQueue<String> mensagens = new LinkedBlockingQueue<>();
        public void mensagemVerificada(String remetente, String texto) { mensagens.add(remetente + ":" + texto); }
        public void mensagemRejeitada(String motivo) { mensagens.add("REJEITADA:" + motivo); }
        public void ligacaoTerminada(String motivo) {}
    }
    private static void exigir(boolean condicao, String nome) {
        if (!condicao) throw new AssertionError(nome);
        System.out.println("OK — " + nome);
    }
    private static SessaoCliente ligar(String nome, char[] passe, Observador o) throws Exception {
        return SessaoCliente.ligar(nome, passe.clone(), passe.clone(), o);
    }
    public static void main(String[] args) throws Exception {
        if (args.length != 1 || !(args[0].equals("guardar") || args[0].equals("levantar")))
            throw new IllegalArgumentException("Utilização: TesteRede guardar|levantar");
        Console consola = System.console();
        if (consola == null) throw new IllegalStateException("Executa num Terminal interativo.");
        char[] passe = consola.readPassword("Palavra-passe da preparação de teste: ");
        try {
            if (args[0].equals("guardar")) {
                Observador oc = new Observador();
                try (var j = ligar("joao", passe, new Observador()); var c = ligar("cristiano", passe, oc)) {
                    j.registar(); c.registar();
                    exigir(j.protocolo().equals("TLSv1.3"), "TLS 1.3 estabelecido");
                    j.enviar("cristiano", "teste-online-g09");
                    exigir("joao:teste-online-g09".equals(oc.mensagens.poll(10, TimeUnit.SECONDS)), "mensagem online verificada pelo destinatário");
                }
                // Dá tempo ao relay para retirar as sessões que acabámos de fechar.
                Thread.sleep(300);
                try (var j = ligar("joao", passe, new Observador())) {
                    j.registar();
                    for (int i = 1; i <= 3; i++) exigir(j.enviar("cristiano", "teste-offline-g09-" + i).contains("guardado"), "mensagem offline " + i + " guardada");
                    exigir(j.levantar().endsWith("0"), "João não levanta mensagens do Cristiano");
                }
                testarPedidoAlheio(passe);
                testarSemCertificado();
                System.out.println("PARA O RELAY com Ctrl+C, volta a arrancá-lo e executa TesteRede levantar.");
            } else {
                Observador oc = new Observador();
                try (var c = ligar("cristiano", passe, oc)) {
                    c.registar();
                    exigir(c.levantar().endsWith("3"), "três mensagens persistiram ao reinício do relay");
                    for (int i = 1; i <= 3; i++) exigir(("joao:teste-offline-g09-" + i).equals(oc.mensagens.poll(10, TimeUnit.SECONDS)), "mensagem " + i + " verificada e na ordem certa");
                    exigir(c.levantar().endsWith("0"), "caixa esvaziada após levantamento");
                    c.procurar("joao");
                    exigir(true, "diretório de certificados persiste ao reinício");
                }
            }
        } finally { java.util.Arrays.fill(passe, '\0'); }
    }
    private static void testarPedidoAlheio(char[] passe) throws Exception {
        SSLContext contexto = ConfiguracaoTLS.criarContexto(Path.of("certificados/identidades/joao.p12"), passe,
                Path.of("certificados/confianca/confianca.p12"), passe);
        try (SSLSocket s = (SSLSocket) contexto.getSocketFactory().createSocket("localhost", 8443)) {
            s.setSoTimeout(10000); s.startHandshake();
            var in = new DataInputStream(s.getInputStream()); var out = new DataOutputStream(s.getOutputStream());
            Protocolo.enviar(out, Protocolo.LEVANTAR, new byte[0]);
            exigir(Protocolo.receber(in).tipo() == Protocolo.ERRO, "levantamento sem registo recusado");
            Protocolo.enviar(out, Protocolo.REGISTAR, new byte[0]);
            exigir(Protocolo.receber(in).tipo() == Protocolo.SUCESSO, "sessão de teste registada");
            Protocolo.enviar(out, Protocolo.LEVANTAR, "cristiano".getBytes(StandardCharsets.UTF_8));
            exigir(Protocolo.receber(in).tipo() == Protocolo.ERRO, "pedido explícito da caixa alheia recusado");
        }
    }
    private static void testarSemCertificado() throws Exception {
        SSLContext contexto = SSLContext.getInstance("TLSv1.3");
        // O trust manager normal mantém a verificação do relay.
        var fabrica = java.security.cert.CertificateFactory.getInstance("X.509");
        java.security.KeyStore ks = java.security.KeyStore.getInstance("PKCS12"); ks.load(null, null);
        try (var in = java.nio.file.Files.newInputStream(Path.of("certificados/publicos/ca-grupo09.crt"))) {
            ks.setCertificateEntry("ca", fabrica.generateCertificate(in));
        }
        TrustManagerFactory tm = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()); tm.init(ks);
        contexto.init(new KeyManager[0], tm.getTrustManagers(), null);
        try (SSLSocket s = (SSLSocket) contexto.getSocketFactory().createSocket("localhost", 8443)) {
            s.setSoTimeout(10000);
            try {
                s.startHandshake();
                Protocolo.enviar(new DataOutputStream(s.getOutputStream()), Protocolo.REGISTAR, new byte[0]);
                Protocolo.receber(new DataInputStream(s.getInputStream()));
            } catch (IOException esperado) {
                exigir(true, "cliente sem certificado não consegue registar-se"); return;
            }
        }
        throw new AssertionError("cliente sem certificado aceite");
    }
}
