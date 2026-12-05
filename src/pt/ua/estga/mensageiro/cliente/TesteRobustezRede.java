package pt.ua.estga.mensageiro.cliente;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;

import pt.ua.estga.mensageiro.protocolo.Protocolo;
import pt.ua.estga.mensageiro.seguranca.ConfiguracaoTLS;

/**
 * Falhas de ligação contra um relay verdadeiro, já a correr na mesma pasta
 * e sem clientes ligados. Usar numa extração de teste.
 */
public final class TesteRobustezRede {

    private static final Path CAIXA = Path.of(
            "dados-relay/caixas/" + ContasTeste.CRISTIANO);

    private static final class Observador implements SessaoCliente.Ouvinte {
        final BlockingQueue<String> mensagens = new LinkedBlockingQueue<>();
        final BlockingQueue<String> repetidas = new LinkedBlockingQueue<>();
        boolean falhar;

        @Override
        public void mensagemVerificada(String remetente, String texto) {
            if (falhar) {
                throw new IllegalStateException("falha simulada a mostrar");
            }
            mensagens.add(texto);
        }

        @Override
        public void mensagemRejeitada(String motivo) {
            mensagens.add("REJEITADA:" + motivo);
        }

        @Override
        public void mensagemRepetida(String remetente) {
            repetidas.add(remetente);
        }

        @Override
        public void mensagemAdiada(String motivo) {
            repetidas.add("ADIADA");
        }

        @Override
        public void ligacaoTerminada(String motivo) {
        }
    }

    public static void main(String[] args) throws Exception {
        ContasTeste.preparar();

        try (SessaoCliente c = ligar(ContasTeste.CRISTIANO, new Observador())) {
            c.levantar();
            esvaziar();
        }
        ligacaoPerdida();
        repeticao();
        falhaAMostrar();
        destinatarioParado();
        ligacoesAnonimas();
        limitePorOrigem();
    }

    /** Sem certificado, não se consegue encher o registo de auditoria. */
    private static void ligacoesAnonimas() throws Exception {
        Path registo = Path.of("dados-relay/auditoria.log");
        long antes = Files.readAllLines(registo).size();
        SSLContext anonimo = ConfiguracaoTLS.criarContextoSemIdentidade();
        int recusadas = 0;
        for (int i = 0; i < 100; i++) {
            try (SSLSocket s = (SSLSocket) anonimo.getSocketFactory().createSocket()) {
                s.connect(new InetSocketAddress("localhost", 8443), 5_000);
                s.setSoTimeout(5_000);
                s.startHandshake();
                Protocolo.enviar(new DataOutputStream(s.getOutputStream()),
                        Protocolo.REGISTAR, new byte[0]);
                Protocolo.receber(new DataInputStream(s.getInputStream()));
            } catch (java.io.IOException esperado) {
                recusadas++;
            }
        }
        long depois = Files.readAllLines(registo).size();
        exigir(recusadas == 100 && depois - antes < 5,
                "100 ligações sem certificado recusadas e o registo cresceu "
                        + (depois - antes) + " linhas");
    }

    /** Ligações paradas da mesma origem não passam do limite. */
    private static void limitePorOrigem() throws Exception {
        java.util.List<java.net.Socket> paradas = new java.util.ArrayList<>();
        try {
            for (int i = 0; i < 64; i++) {
                java.net.Socket s = new java.net.Socket("localhost", 8443);
                paradas.add(s);
            }
            Thread.sleep(300);
            try (java.net.Socket a_mais = new java.net.Socket("localhost", 8443)) {
                a_mais.setSoTimeout(3_000);
                long inicio = System.nanoTime();
                int lido;
                try {
                    lido = a_mais.getInputStream().read();
                } catch (java.io.IOException fechada) {
                    lido = -1;
                }
                exigir(lido == -1 && System.nanoTime() - inicio < 2_000_000_000L,
                        "a ligação 65 da mesma origem é fechada logo");
            }
        } finally {
            for (java.net.Socket s : paradas) {
                s.close();
            }
        }
        Thread.sleep(500);
        try (SessaoCliente c = ligar(ContasTeste.CRISTIANO, new Observador())) {
            exigir(c.ativa(), "fechadas as paradas, os clientes voltam a entrar");
        }
    }

    /** O destinatário recebe no socket mas desaparece sem confirmar. */
    private static void ligacaoPerdida() throws Exception {
        try (SSLSocket morto = ligacaoCrua()) {
            enviar("importante");
            Thread.sleep(500);
            exigir(guardadas() == 1, "mensagem encaminhada fica guardada até ser confirmada");

            // A ligação antiga ainda existe quando o utilizador volta a entrar.
            Observador o = new Observador();
            try (SessaoCliente c = ligar(ContasTeste.CRISTIANO, o)) {
                c.levantar();
                exigir("importante".equals(o.mensagens.poll(10, TimeUnit.SECONDS)),
                        "volta a entrar com a ligação antiga pendurada e recebe a mensagem");
                esvaziar();
                exigir(true, "relay apaga a mensagem depois da confirmação");
            }
        }
    }

    /** Um relay malicioso volta a pôr na caixa um envelope já aceite. */
    private static void repeticao() throws Exception {
        enviar("paga 10");
        Path original;
        try (var ficheiros = Files.list(CAIXA)) {
            original = ficheiros.filter(f -> f.toString().endsWith(".msg"))
                    .findFirst().orElseThrow();
        }
        byte[] copia = Files.readAllBytes(original);
        Files.write(CAIXA.resolve(original.getFileName().toString()
                .replaceFirst("^.{19}", "0000000000000000001")), copia);

        Observador o = new Observador();
        try (SessaoCliente c = ligar(ContasTeste.CRISTIANO, o)) {
            c.levantar();
            exigir("paga 10".equals(o.mensagens.poll(10, TimeUnit.SECONDS))
                    && ContasTeste.JOAO.equals(o.repetidas.poll(10, TimeUnit.SECONDS)),
                    "envelope duplicado mostrado uma única vez");
            esvaziar();
        }

        Files.write(original, copia);
        Observador depois = new Observador();
        try (SessaoCliente c = ligar(ContasTeste.CRISTIANO, depois)) {
            c.levantar();
            exigir(ContasTeste.JOAO.equals(depois.repetidas.poll(10, TimeUnit.SECONDS))
                    && depois.mensagens.isEmpty(),
                    "envelope repetido recusado depois de reiniciar o cliente");
            esvaziar();
        }
    }

    private static void falhaAMostrar() throws Exception {
        enviar("por mostrar");
        Observador o = new Observador();
        o.falhar = true;
        try (SessaoCliente c = ligar(ContasTeste.CRISTIANO, o)) {
            c.levantar();
            exigir("ADIADA".equals(o.repetidas.poll(10, TimeUnit.SECONDS)),
                    "mensagem que não foi possível mostrar é adiada");
            Thread.sleep(300);
            exigir(guardadas() == 1, "mensagem adiada continua no relay");
            o.falhar = false;
            c.levantar();
            exigir("por mostrar".equals(o.mensagens.poll(10, TimeUnit.SECONDS)),
                    "mensagem adiada é entregue no levantamento seguinte");
            esvaziar();
        }
    }

    private static void destinatarioParado() throws Exception {
        String grande = "x".repeat(16_000);

        try (SSLSocket parado = ligacaoCrua();
             SessaoCliente j = ligar(ContasTeste.JOAO, new Observador())) {

            long maisLento = 0;
            for (int i = 0; i < 200; i++) {
                long inicio = System.nanoTime();
                j.enviar(ContasTeste.CRISTIANO, grande + i);
                maisLento = Math.max(maisLento, System.nanoTime() - inicio);
            }
            exigir(maisLento < TimeUnit.SECONDS.toNanos(5),
                    "200 envios a um destinatário que não lê: o mais lento demorou "
                            + maisLento / 1_000_000 + " ms");
            try {
                j.enviar(ContasTeste.CRISTIANO, "a mais");
                throw new AssertionError("limite da caixa não aplicado");
            } catch (IllegalStateException esperado) {
                exigir(j.ativa(), "caixa cheia recusada sem perder a sessão");
            }
        }

        Observador o = new Observador();
        try (SessaoCliente c = ligar(ContasTeste.CRISTIANO, o)) {
            c.levantar();
            for (int i = 0; i < 200; i++) {
                String m = o.mensagens.poll(20, TimeUnit.SECONDS);
                if (!(grande + i).equals(m)) {
                    throw new AssertionError("mensagem " + i + " em falta ou fora de ordem");
                }
            }
            exigir(true, "as 200 mensagens chegam todas, uma vez e por ordem");
            esvaziar();
            exigir(o.mensagens.isEmpty(), "nenhuma mensagem em duplicado");
        }
    }

    // ------------------------------------------------------------------

    private static SessaoCliente ligar(String nome, Observador o)
            throws Exception {
        SessaoCliente s = ContasTeste.ligar(nome, o);
        s.registar();
        return s;
    }

    private static void enviar(String texto) throws Exception {
        try (SessaoCliente j = ligar(ContasTeste.JOAO, new Observador())) {
            j.enviar(ContasTeste.CRISTIANO, texto);
        }
    }

    /** Ligação autenticada que pede as mensagens e deixa de ler. */
    private static SSLSocket ligacaoCrua() throws Exception {
        SSLSocket s = ContasTeste.socket(ContasTeste.CRISTIANO);
        s.setReceiveBufferSize(4096);
        s.setSoLinger(true, 0);
        s.connect(new InetSocketAddress("localhost", 8443), 5_000);
        DataOutputStream saida = new DataOutputStream(s.getOutputStream());
        DataInputStream entrada = new DataInputStream(s.getInputStream());
        for (int tipo : new int[] {Protocolo.REGISTAR, Protocolo.LEVANTAR}) {
            Protocolo.enviar(saida, tipo, new byte[0]);
            if (Protocolo.receber(entrada).tipo() != Protocolo.SUCESSO) {
                throw new AssertionError("ligação de teste recusada");
            }
        }
        return s;
    }

    private static long guardadas() throws Exception {
        if (!Files.isDirectory(CAIXA)) {
            return 0;
        }
        try (var ficheiros = Files.list(CAIXA)) {
            return ficheiros.filter(f -> f.toString().endsWith(".msg")).count();
        }
    }

    private static void esvaziar() throws Exception {
        for (int i = 0; i < 1000 && guardadas() > 0; i++) {
            Thread.sleep(10);
        }
        if (guardadas() > 0) {
            throw new AssertionError("a caixa não ficou vazia");
        }
    }

    private static void exigir(boolean condicao, String caso) {
        if (!condicao) {
            throw new AssertionError(caso);
        }
        System.out.println("OK — " + caso + ".");
    }
}
