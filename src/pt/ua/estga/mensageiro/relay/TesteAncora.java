package pt.ua.estga.mensageiro.relay;

import java.io.ByteArrayInputStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;

import pt.ua.estga.mensageiro.auditoria.VerificadorAuditoria;
import pt.ua.estga.mensageiro.protocolo.LimiteLigacoes;

/** Âncora externa da auditoria e limite de ligações, sem rede. */
public final class TesteAncora {

    private static KeyPair relay;

    public static void main(String[] args) throws Exception {
        KeyPairGenerator gerador = KeyPairGenerator.getInstance("RSA");
        gerador.initialize(3072);
        relay = gerador.generateKeyPair();
        KeyPair outro = gerador.generateKeyPair();

        Path pasta = Files.createTempDirectory("teste-ancora-g09-");
        try {
            Path log = pasta.resolve("auditoria.log");
            try (RegistoAuditoria a = abrir(log)) {
                for (int i = 0; i < 20; i++) {
                    a.registar("TESTE", "ana");
                }
            }
            List<String> linhas = Files.readAllLines(log);
            String ancoraLinha = linhas.stream()
                    .filter(l -> l.startsWith("C|20|")).findFirst().orElseThrow();
            Path ancora = pasta.resolve("ancora.txt");
            Files.writeString(ancora, ancoraLinha + "\n");
            VerificadorAuditoria.Ancora a20 = lerAncora(ancora);

            exigir(verificar(linhas, a20).sequencia() == 20,
                    "registo intacto aceite com a âncora");

            try (RegistoAuditoria a = abrir(log)) {
                for (int i = 0; i < 7; i++) {
                    a.registar("TESTE", "rui");
                }
            }
            exigir(verificar(Files.readAllLines(log), a20).sequencia() == 27,
                    "registo que continuou depois da âncora aceite");

            // Corte exatamente num ponto assinado anterior (entrada 10):
            // sem âncora passa; com âncora é detetado.
            List<String> cortado = new ArrayList<>(linhas.subList(0,
                    linhas.indexOf(linhas.stream().filter(l -> l.startsWith("C|10|"))
                            .findFirst().orElseThrow()) + 1));
            exigir(verificar(cortado, null).sequencia() == 10,
                    "sem âncora, o corte num ponto assinado passa (limitação)");
            rejeitar(() -> verificar(cortado, a20), "com âncora, o corte é detetado");

            // Corte e continuação: a entrada 20 volta a existir, mas outra.
            Path continuado = pasta.resolve("continuado.log");
            Files.write(continuado, cortado);
            try (RegistoAuditoria a = abrir(continuado)) {
                for (int i = 0; i < 15; i++) {
                    a.registar("TESTE", "eva");
                }
            }
            rejeitar(() -> verificar(Files.readAllLines(continuado), a20),
                    "corte seguido de entradas novas é detetado");

            // O administrador tem a chave do relay e reescreve tudo.
            List<String> reescrito = reescrever(linhas, relay.getPrivate());
            exigir(verificar(reescrito, null).sequencia() == 20,
                    "sem âncora, a reescrita com a chave do relay passa (limitação)");
            rejeitar(() -> verificar(reescrito, a20),
                    "com âncora, a reescrita com a chave do relay é detetada");

            // A própria âncora tem de ser autêntica.
            Path alterada = pasta.resolve("alterada.txt");
            Files.writeString(alterada, ancoraLinha.replaceFirst(
                    "C\\|20\\|.", "C|20|" + (ancoraLinha.charAt(5) == '0' ? '1' : '0')));
            rejeitar(() -> lerAncora(alterada), "âncora alterada recusada");
            rejeitar(() -> VerificadorAuditoria.lerAncora(ancora, outro.getPublic()),
                    "âncora de outro relay recusada");

            limite();
        } finally {
            try (var caminhos = Files.walk(pasta)) {
                for (Path p : caminhos.sorted(Comparator.reverseOrder()).toList()) {
                    Files.delete(p);
                }
            }
        }
    }

    private static void limite() throws Exception {
        LimiteLigacoes limite = new LimiteLigacoes(5, 3);
        InetAddress a = InetAddress.getByName("10.0.0.1");
        InetAddress b = InetAddress.getByName("10.0.0.2");
        InetAddress c = InetAddress.getByName("10.0.0.3");

        exigir(limite.entrar(a) && limite.entrar(a) && limite.entrar(a),
                "três ligações da mesma origem aceites");
        exigir(!limite.entrar(a), "a quarta da mesma origem é recusada");
        exigir(limite.entrar(b) && limite.entrar(b), "outra origem continua a entrar");
        exigir(!limite.entrar(c), "limite total aplicado");
        limite.sair(a);
        exigir(limite.entrar(c), "ao sair uma, volta a haver lugar");
    }

    /** O que um administrador com a chave do relay consegue fazer. */
    private static List<String> reescrever(List<String> linhas, PrivateKey chave)
            throws Exception {
        List<String> novas = new ArrayList<>();
        byte[] hash = new byte[32];
        for (String linha : linhas) {
            String[] p = linha.split("\\|", -1);
            if (p[0].equals("E")) {
                if (p[1].equals("3")) {
                    p[4] = "falso";
                }
                String corpo = String.join("|", p[0], p[1], p[2], p[3], p[4]);
                hash = RegistoAuditoria.encadear(hash, corpo);
                novas.add(corpo + "|" + HexFormat.of().formatHex(hash));
            } else {
                String dados = "C|" + p[1] + "|" + HexFormat.of().formatHex(hash);
                Signature s = Signature.getInstance("SHA256withRSA");
                s.initSign(chave);
                s.update(dados.getBytes(StandardCharsets.UTF_8));
                novas.add(dados + "|" + Base64.getEncoder().encodeToString(s.sign()));
            }
        }
        return novas;
    }

    private static RegistoAuditoria abrir(Path ficheiro) throws Exception {
        return new RegistoAuditoria(ficheiro, relay.getPrivate(), relay.getPublic());
    }

    private static VerificadorAuditoria.Ancora lerAncora(Path ficheiro)
            throws Exception {
        return VerificadorAuditoria.lerAncora(ficheiro, relay.getPublic());
    }

    private static VerificadorAuditoria.Estado verificar(
            List<String> linhas, VerificadorAuditoria.Ancora ancora) throws Exception {
        byte[] bytes = (String.join("\n", linhas) + "\n")
                .getBytes(StandardCharsets.UTF_8);
        return VerificadorAuditoria.verificar(
                new ByteArrayInputStream(bytes), relay.getPublic(), ancora);
    }

    @FunctionalInterface
    private interface Acao {
        void executar() throws Exception;
    }

    private static void exigir(boolean condicao, String caso) {
        if (!condicao) {
            throw new AssertionError(caso);
        }
        System.out.println("OK — " + caso + ".");
    }

    private static void rejeitar(Acao acao, String caso) {
        try {
            acao.executar();
        } catch (Exception esperado) {
            System.out.println("OK — " + caso + " (" + esperado.getMessage() + ").");
            return;
        }
        throw new AssertionError("Aceite indevidamente: " + caso);
    }
}
