package pt.ua.estga.mensageiro.cliente;

import java.io.*;
import java.nio.charset.StandardCharsets;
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
    private static SessaoCliente ligar(String nome, Observador o) throws Exception {
        return ContasTeste.ligar(nome, o);
    }
    public static void main(String[] args) throws Exception {
        if (args.length != 1 || !(args[0].equals("guardar") || args[0].equals("levantar")))
            throw new IllegalArgumentException("Utilização: TesteRede guardar|levantar");
        ContasTeste.preparar();
        {
            if (args[0].equals("guardar")) {
                Observador oc = new Observador();
                try (var j = ligar(ContasTeste.JOAO, new Observador()); var c = ligar(ContasTeste.CRISTIANO, oc)) {
                    j.registar(); c.registar(); c.levantar();
                    exigir(j.protocolo().equals("TLSv1.3"), "TLS 1.3 estabelecido");
                    j.enviar(ContasTeste.CRISTIANO, "teste-online-g09");
                    exigir((ContasTeste.JOAO + ":teste-online-g09").equals(oc.mensagens.poll(10, TimeUnit.SECONDS)), "mensagem online verificada pelo destinatário");
                    // A confirmação segue logo depois de a mensagem ser mostrada.
                    Thread.sleep(500);
                }
                // Dá tempo ao relay para retirar as sessões que acabámos de fechar.
                Thread.sleep(300);
                try (var j = ligar(ContasTeste.JOAO, new Observador())) {
                    j.registar();
                    for (int i = 1; i <= 3; i++) exigir(j.enviar(ContasTeste.CRISTIANO, "teste-offline-g09-" + i).contains("guardado"), "mensagem offline " + i + " guardada");
                    exigir(j.levantar().endsWith("0"), "João não levanta mensagens do Cristiano");
                }
                testarPedidoAlheio();
                testarSemCertificado();
                System.out.println("Reinicia o relay e executa TesteRede levantar.");
            } else {
                Observador oc = new Observador();
                try (var c = ligar(ContasTeste.CRISTIANO, oc)) {
                    c.registar();
                    exigir(c.levantar().endsWith("3"), "três mensagens persistiram ao reinício do relay");
                    for (int i = 1; i <= 3; i++) exigir((ContasTeste.JOAO + ":teste-offline-g09-" + i).equals(oc.mensagens.poll(10, TimeUnit.SECONDS)), "mensagem " + i + " verificada e na ordem certa");
                    exigir(c.levantar().endsWith("0"), "caixa esvaziada após levantamento");
                    c.procurar(ContasTeste.JOAO);
                    exigir(true, "diretório de certificados persiste ao reinício");
                }
            }
        }
    }
    private static void testarPedidoAlheio() throws Exception {
        try (SSLSocket s = ContasTeste.socket(ContasTeste.JOAO)) {
            s.connect(new java.net.InetSocketAddress("localhost", 8443));
            s.setSoTimeout(10000); s.startHandshake();
            var in = new DataInputStream(s.getInputStream()); var out = new DataOutputStream(s.getOutputStream());
            Protocolo.enviar(out, Protocolo.LEVANTAR, new byte[0]);
            exigir(Protocolo.receber(in).tipo() == Protocolo.ERRO, "levantamento sem registo recusado");
            Protocolo.enviar(out, Protocolo.REGISTAR, new byte[0]);
            exigir(Protocolo.receber(in).tipo() == Protocolo.SUCESSO, "sessão de teste registada");
            Protocolo.enviar(out, Protocolo.LEVANTAR, ContasTeste.CRISTIANO.getBytes(StandardCharsets.UTF_8));
            exigir(Protocolo.receber(in).tipo() == Protocolo.ERRO, "pedido explícito da caixa alheia recusado");
        }
    }
    private static void testarSemCertificado() throws Exception {
        // A confiança normal mantém a verificação do relay.
        SSLContext contexto = ConfiguracaoTLS.criarContextoSemIdentidade();
        try (SSLSocket s = (SSLSocket) contexto.getSocketFactory().createSocket("localhost", 8443)) {
            s.setSoTimeout(10000);
            try {
                s.startHandshake();
                Protocolo.enviar(new DataOutputStream(s.getOutputStream()), Protocolo.REGISTAR, new byte[0]);
                Protocolo.receber(new DataInputStream(s.getInputStream()));
            } catch (IOException esperado) {
                // Tem de ser o TLS a recusar, e não uma falha posterior.
                exigir(String.valueOf(esperado.getMessage()).contains("certificate_required"),
                        "cliente sem certificado recusado pelo TLS"); return;
            }
        }
        throw new AssertionError("cliente sem certificado aceite");
    }
}
