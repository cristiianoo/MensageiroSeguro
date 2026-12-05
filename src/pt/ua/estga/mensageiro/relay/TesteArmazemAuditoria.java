package pt.ua.estga.mensageiro.relay;

import java.io.IOException;
import java.nio.file.*;
import java.security.KeyPairGenerator;
import java.util.*;
import pt.ua.estga.mensageiro.auditoria.VerificadorAuditoria;

/** Testes isolados: não mexem nos dados nem nos certificados do utilizador. */
public final class TesteArmazemAuditoria {
    private static void exigir(boolean condicao, String nome) {
        if (!condicao) throw new AssertionError(nome);
        System.out.println("OK — " + nome);
    }
    @FunctionalInterface private interface Acao { void executar() throws Exception; }
    private static void rejeitar(Acao acao, String nome) throws Exception {
        try { acao.executar(); } catch (IOException | IllegalStateException | IllegalArgumentException esperado) {
            System.out.println("OK — " + nome); return;
        }
        throw new AssertionError(nome);
    }
    public static void main(String[] args) throws Exception {
        Path pasta = Files.createTempDirectory("teste-g09-");
        try {
            Path caixas = pasta.resolve("caixas");
            ArmazemMensagens armazem = new ArmazemMensagens(caixas);
            for (int i = 0; i < 200; i++) armazem.guardar("cristiano", Integer.toString(i).getBytes(java.nio.charset.StandardCharsets.UTF_8));
            rejeitar(() -> armazem.guardar("cristiano", new byte[1]), "limite de 200 mensagens");
            rejeitar(() -> armazem.guardar("../outra-caixa", new byte[1]), "nome de caixa inválido recusado");
            exigir(armazem.pendentes("joao").isEmpty(), "outra caixa não recebe mensagens do Cristiano");
            ArmazemMensagens reaberto = new ArmazemMensagens(caixas);
            List<String> ids = reaberto.pendentes("cristiano");
            exigir(ids.size() == 200, "persistência após reabrir armazém");
            for (int i = 0; i < 200; i++) if (!new String(reaberto.ler("cristiano", ids.get(i)), java.nio.charset.StandardCharsets.UTF_8).equals(Integer.toString(i))) throw new AssertionError("ordem " + i);
            exigir(reaberto.pendentes("cristiano").size() == 200, "200 mensagens por ordem; ler não apaga");
            for (String id : ids) if (!reaberto.apagar("cristiano", id)) throw new AssertionError("apagar " + id);
            exigir(reaberto.pendentes("cristiano").isEmpty(), "só a confirmação esvazia a caixa");
            var gerador = KeyPairGenerator.getInstance("RSA"); gerador.initialize(3072);
            var relay = gerador.generateKeyPair(); var terceiro = gerador.generateKeyPair();
            Path log = pasta.resolve("auditoria.log");
            try (var a = new RegistoAuditoria(log, relay.getPrivate(), relay.getPublic())) {
                for (int i = 0; i < 12; i++) a.registar("TESTE", "joao");
            }
            var estado = VerificadorAuditoria.verificar(log, relay.getPublic());
            exigir(estado.sequencia() == 12 && estado.ultimoPonto() == 12 && estado.pontos() == 2, "pontos automáticos aos 10 eventos e no fecho");
            try (var a = new RegistoAuditoria(log, relay.getPrivate(), relay.getPublic())) { a.registar("REINICIO"); }
            exigir(VerificadorAuditoria.verificar(log, relay.getPublic()).sequencia() == 13, "retoma válida preserva sequência e assinaturas");
            rejeitar(() -> VerificadorAuditoria.verificar(log, terceiro.getPublic()), "chave pública diferente rejeitada");
            List<String> original = Files.readAllLines(log);
            for (String caso : List.of("alterado", "removido", "reordenado")) {
                List<String> copia = new ArrayList<>(original);
                if (caso.equals("alterado")) copia.set(1, copia.get(1).replace("TESTE", "FALSO"));
                if (caso.equals("removido")) copia.remove(1);
                if (caso.equals("reordenado")) Collections.swap(copia, 1, 2);
                Path adulterado = pasta.resolve(caso + ".log"); Files.write(adulterado, copia);
                rejeitar(() -> VerificadorAuditoria.verificar(adulterado, relay.getPublic()), "verificador recusa " + caso);
                rejeitar(() -> { try (var a = new RegistoAuditoria(adulterado, relay.getPrivate(), relay.getPublic())) {} }, "retoma recusa " + caso);
            }
            // Recalcular hashes não substitui a assinatura do relay.
            List<String> recalculado = new ArrayList<>();
            byte[] hash = new byte[32];
            for (String linha : original) {
                String[] campos = linha.split("\\|", -1);
                if (campos[0].equals("E")) {
                    if (campos[1].equals("2")) campos[3] = "FALSO";
                    String corpo = String.join("|", Arrays.copyOf(campos, 5));
                    hash = RegistoAuditoria.encadear(hash, corpo);
                    recalculado.add(corpo + "|" + HexFormat.of().formatHex(hash));
                } else {
                    campos[2] = HexFormat.of().formatHex(hash);
                    recalculado.add(String.join("|", campos));
                }
            }
            Path refeito = pasta.resolve("recalculado.log"); Files.write(refeito, recalculado);
            rejeitar(() -> VerificadorAuditoria.verificar(refeito, relay.getPublic()), "cadeia recalculada sem chave do relay rejeitada");
            Path semPonto = pasta.resolve("sem-ponto.log");
            Files.write(semPonto, original.subList(0, 9));
            try (var a = new RegistoAuditoria(semPonto, relay.getPrivate(), relay.getPublic())) {}
            exigir(VerificadorAuditoria.verificar(semPonto, relay.getPublic()).retomas().size() == 1,
                    "final sem assinatura: retoma assinala-o em vez de o autenticar");
            Path incompleto = pasta.resolve("incompleto.log");
            Files.writeString(incompleto, String.join("\n", original));
            try (var a = new RegistoAuditoria(incompleto, relay.getPrivate(), relay.getPublic())) {}
            exigir(VerificadorAuditoria.verificar(incompleto, relay.getPublic()).retomas().get(0).contains("Fragmento"),
                    "última linha incompleta preservada à parte e assinalada");
            try (var a = new RegistoAuditoria(pasta.resolve("falha.log"), relay.getPrivate(), relay.getPublic())) {
                a.close();
                rejeitar(() -> a.registar("TESTE"), "falha de escrita propagada");
                rejeitar(a::exigirOperacional, "operações seguintes recusadas após falha de auditoria");
            } catch (IOException esperadoNoFecho) { /* O fecho também comunica a falha. */ }
            Path truncado = pasta.resolve("truncado.log"); Files.write(truncado, original.subList(0, 11));
            exigir(VerificadorAuditoria.verificar(truncado, relay.getPublic()).sequencia() == 10, "limitação: prefixo assinado exige âncora externa");
        } finally {
            try (var caminhos = Files.walk(pasta)) {
                for (Path p : caminhos.sorted(Comparator.reverseOrder()).toList()) Files.delete(p);
            }
        }
    }
}
