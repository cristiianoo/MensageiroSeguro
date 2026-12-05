package pt.ua.estga.mensageiro.cliente;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Comparator;
import java.util.UUID;

/** Registo de mensagens recebidas, sem rede. */
public final class TesteRepeticao {

    public static void main(String[] args) throws Exception {
        Path pasta = Files.createTempDirectory("teste-repeticao-g09-");
        Path ficheiro = pasta.resolve("recebidas.log");
        UUID id = UUID.randomUUID();
        UUID outro = UUID.randomUUID();

        try {
            try (MensagensRecebidas r = new MensagensRecebidas(ficheiro)) {
                exigir(!r.contem("ana", id), "mensagem nova aceite");
                r.acrescentar("ana", id);
                exigir(r.contem("ana", id), "repetição reconhecida");
                exigir(!r.contem("rui", id),
                        "outro remetente não bloqueia o mesmo identificador");
                rejeitar(() -> new MensagensRecebidas(ficheiro),
                        "a mesma conta não abre duas vezes");
            }

            try (MensagensRecebidas r = new MensagensRecebidas(ficheiro)) {
                exigir(r.contem("ana", id), "repetição reconhecida após reiniciar");
            }

            Files.writeString(ficheiro, "ana|" + outro.toString().substring(0, 9),
                    StandardOpenOption.APPEND);
            try (MensagensRecebidas r = new MensagensRecebidas(ficheiro)) {
                exigir(r.contem("ana", id), "linha interrompida não estraga as outras");
                Thread.currentThread().interrupt();
                r.acrescentar("ana", outro);
                exigir(Thread.interrupted(), "interrupção a meio não perde o registo");
            }
            try (MensagensRecebidas r = new MensagensRecebidas(ficheiro)) {
                exigir(r.contem("ana", outro), "registo continua depois da recuperação");
            }

            Files.writeString(ficheiro, "lixo\n", StandardOpenOption.APPEND);
            rejeitar(() -> new MensagensRecebidas(ficheiro),
                    "registo danificado é recusado, não ignorado");
        } finally {
            try (var caminhos = Files.walk(pasta)) {
                for (Path p : caminhos.sorted(Comparator.reverseOrder()).toList()) {
                    Files.delete(p);
                }
            }
        }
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

    private static void rejeitar(Acao acao, String caso) throws Exception {
        try {
            acao.executar();
        } catch (IOException esperado) {
            System.out.println("OK — " + caso + ".");
            return;
        }
        throw new AssertionError("Aceite indevidamente: " + caso);
    }
}
