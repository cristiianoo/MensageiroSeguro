package pt.ua.estga.mensageiro.seguranca;

import java.nio.file.Path;

/**
 * Onde cada coisa fica. Tudo está fora do git (.gitignore).
 *
 * Numa instalação real, ca/ e autoridade/ estariam na máquina da
 * Autoridade, relay/ na do relay e contas/ no computador de cada
 * utilizador. Na demonstração está tudo na mesma pasta.
 */
public final class Caminhos {

    public static final Path RAIZ = Path.of("certificados");

    /** Públicos: podem ser distribuídos com o programa. */
    public static final Path CA_PUBLICO =
            RAIZ.resolve("publicos/ca-grupo09.crt");
    public static final Path RELAY_PUBLICO =
            RAIZ.resolve("publicos/relay.crt");

    public static final Path AUTORIDADE_PUBLICO =
            RAIZ.resolve("publicos/autoridade.crt");

    /**
     * Só a Autoridade lê estes ficheiros. Por omissão ficam na pasta comum;
     * com MENSAGEIRO_AUTORIDADE apontam para uma pasta de outro utilizador
     * do sistema, que o relay não consegue ler (scripts/separar-autoridade.sh).
     */
    public static final Path RAIZ_AUTORIDADE = Path.of(
            System.getenv().getOrDefault("MENSAGEIRO_AUTORIDADE", "certificados"));
    public static final Path CA = RAIZ_AUTORIDADE.resolve("ca/ca-grupo09.p12");
    public static final Path CA_SEGREDO = RAIZ_AUTORIDADE.resolve("ca/ca.segredo");
    public static final Path AUTORIDADE =
            RAIZ_AUTORIDADE.resolve("autoridade/autoridade.p12");
    public static final Path AUTORIDADE_SEGREDO =
            RAIZ_AUTORIDADE.resolve("autoridade/autoridade.segredo");
    public static final Path EMITIDOS =
            RAIZ_AUTORIDADE.resolve("autoridade/emitidos");

    /** Só o relay lê estes ficheiros. */
    public static final Path RELAY = RAIZ.resolve("relay/relay.p12");
    public static final Path RELAY_SEGREDO =
            RAIZ.resolve("relay/relay.segredo");

    /** Contas dos utilizadores neste computador. */
    public static final Path CONTAS = RAIZ.resolve("contas");

    public static final int PORTA_RELAY = 8443;
    public static final int PORTA_AUTORIDADE = 8444;

    private Caminhos() {
    }

    public static Path conta(String nome) {
        return CONTAS.resolve(validar(nome) + ".p12");
    }

    /** Chave de uma conta cuja criação ainda não terminou. */
    public static Path contaPendente(String nome) {
        return CONTAS.resolve(validar(nome) + ".pendente.p12");
    }

    public static Path contactos(String nome) {
        return CONTAS.resolve(validar(nome) + ".contactos");
    }

    public static Path recebidas(String nome) {
        return Path.of("dados-cliente", validar(nome), "recebidas.log");
    }

    /** Um nome nunca pode apontar para fora da pasta das contas. */
    private static String validar(String nome) {
        if (nome == null || !nome.matches("[a-z0-9_-]{1,32}")) {
            throw new IllegalArgumentException("Nome de conta inválido.");
        }
        return nome;
    }
}
