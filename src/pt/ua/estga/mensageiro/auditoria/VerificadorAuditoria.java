package pt.ua.estga.mensageiro.auditoria;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;

/**
 * Verificador independente do registo de auditoria do relay.
 *
 * Não depende de nenhuma classe do relay: só do formato documentado,
 * do certificado público do relay e do certificado da CA.
 *
 * Utilização:
 *   VerificadorAuditoria <auditoria.log> <relay.crt> <ca.crt>
 *       [--ancora FICHEIRO] [--guardar-ancora FICHEIRO]
 *
 * A âncora é a última linha C que o auditor viu numa verificação anterior,
 * guardada fora do relay. Com ela, cortar o registo ou reescrevê-lo com a
 * chave do relay deixa de passar despercebido.
 *
 * Código 0: cadeia coerente e pontos presentes válidos; ver os avisos de
 * entradas não autenticadas. Código 1: erro; código 2: utilização incorreta.
 */
public final class VerificadorAuditoria {

    private static final HexFormat HEX = HexFormat.of();

    private VerificadorAuditoria() {
    }

    public static void main(String[] args) throws Exception {
        Path ancora = null;
        Path guardar = null;
        List<String> posicionais = new ArrayList<>();

        for (int i = 0; i < args.length; i++) {
            if (args[i].equals("--ancora") && i + 1 < args.length) {
                ancora = Path.of(args[++i]);
            } else if (args[i].equals("--guardar-ancora") && i + 1 < args.length) {
                guardar = Path.of(args[++i]);
            } else {
                posicionais.add(args[i]);
            }
        }

        if (posicionais.size() != 3) {
            System.err.println("Utilização: VerificadorAuditoria "
                    + "<auditoria.log> <relay.crt> <ca.crt> "
                    + "[--ancora FICHEIRO] [--guardar-ancora FICHEIRO]");
            System.exit(2);
        }

        Estado estado;
        try {
            PublicKey chaveRelay = validarCertificadoRelay(
                    Path.of(posicionais.get(1)), Path.of(posicionais.get(2)));
            Ancora esperada = ancora == null ? null : lerAncora(ancora, chaveRelay);
            try (InputStream entrada =
                    Files.newInputStream(Path.of(posicionais.get(0)))) {
                estado = verificar(entrada, chaveRelay, esperada);
            }
            if (esperada != null) {
                System.out.println("Âncora confirmada: a entrada " + esperada.seq()
                        + " e tudo o que vem antes estão iguais ao que foi visto.");
            }
        } catch (Exception erro) {
            System.err.println("REGISTO OU CERTIFICADO INVÁLIDO: " + erro.getMessage());
            System.exit(1);
            return;
        }
        System.out.println("Cadeia coerente: " + estado.sequencia()
                + " entradas, " + estado.pontos() + " pontos de controlo válidos.");
        if (estado.ultimoPonto() < estado.sequencia() || estado.pontos() == 0) {
            System.out.println("AVISO: o final sem ponto assinado não está autenticado.");
        }
        for (String retoma : estado.retomas()) {
            System.out.println("AVISO: " + retoma);
        }
        System.out.println("Último ponto assinado: seq=" + estado.ultimoPonto());

        if (guardar == null) {
            System.out.println("Sem âncora guardada, um corte num ponto assinado ou "
                    + "uma reescrita com a chave do relay não são detetáveis. "
                    + "Use --guardar-ancora FICHEIRO, fora do relay.");
        } else if (estado.ultimaLinhaC() == null) {
            System.out.println("AVISO: ainda não há ponto assinado: âncora não guardada.");
        } else {
            Path temporario = guardar.resolveSibling(guardar.getFileName() + ".tmp");
            Files.writeString(temporario, estado.ultimaLinhaC() + "\n",
                    StandardCharsets.UTF_8);
            Files.move(temporario, guardar, StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE);
            System.out.println("Âncora guardada em " + guardar + ": seq="
                    + estado.ultimoPonto() + ". Use-a com --ancora na próxima "
                    + "verificação.");
        }
    }

    /** Ponto de controlo guardado pelo auditor numa verificação anterior. */
    public record Ancora(long seq, byte[] hash) {
        public Ancora { hash = hash.clone(); }
        @Override public byte[] hash() { return hash.clone(); }
    }

    /**
     * Lê uma linha C guardada e confirma que foi assinada por este relay:
     * uma âncora inventada não pode servir para aprovar um registo falso.
     */
    public static Ancora lerAncora(Path ficheiro, PublicKey chaveRelay)
            throws Exception {
        String linha = Files.readString(ficheiro, StandardCharsets.UTF_8).strip();
        String[] p = linha.split("\\|", -1);
        if (p.length != 4 || !p[0].equals("C") || !p[1].matches("[1-9][0-9]{0,18}")
                || !p[2].matches("[0-9a-f]{64}")) {
            throw new IllegalStateException("âncora mal formada");
        }
        Signature assinatura = Signature.getInstance("SHA256withRSA");
        assinatura.initVerify(chaveRelay);
        assinatura.update(("C|" + p[1] + "|" + p[2]).getBytes(StandardCharsets.UTF_8));
        if (!assinatura.verify(Base64.getDecoder().decode(p[3]))) {
            throw new IllegalStateException(
                    "a âncora não foi assinada por este relay");
        }
        return new Ancora(Long.parseLong(p[1]), HEX.parseHex(p[2]));
    }

    /** Estado validado, também usado pelo relay antes de retomar o ficheiro. */
    public record Estado(long sequencia, byte[] hash, long ultimoPonto, int pontos,
            List<String> retomas, String ultimaLinhaC) {
        public Estado { hash = hash.clone(); retomas = List.copyOf(retomas); }
        @Override public byte[] hash() { return hash.clone(); }
    }

    public static Estado verificar(Path ficheiro, PublicKey chaveRelay)
            throws Exception {
        try (InputStream entrada = Files.newInputStream(ficheiro)) {
            return verificar(entrada, chaveRelay);
        }
    }

    /** Recebe os bytes do registo; não fecha a origem. */
    public static Estado verificar(InputStream origem, PublicKey chaveRelay)
            throws Exception {
        return verificar(origem, chaveRelay, null);
    }

    /**
     * Com âncora: a entrada da âncora tem de existir e ter o mesmo hash.
     * Como cada hash depende de todos os anteriores, isto confirma também
     * que nada antes dela mudou.
     */
    public static Estado verificar(InputStream origem, PublicKey chaveRelay,
            Ancora ancora) throws Exception {
        long seguinte = 1;
        String ultimaLinhaC = null;
        byte[] hash = new byte[32];
        long ultimoPonto = 0;
        int pontos = 0;
        // Lemos linha a linha para não carregar o histórico inteiro em memória.
        List<String> retomas = new ArrayList<>();
        // newDecoder recusa UTF-8 inválido, em vez de o substituir.
        var leitor = new BufferedReader(new InputStreamReader(
                origem, StandardCharsets.UTF_8.newDecoder()));
        String linha;
        int numero = 0;
        while ((linha = leitor.readLine()) != null) {
            numero++;
            String[] p = linha.split("\\|", -1);
            try {
                if (p[0].equals("E") && p.length == 6) {
                    hash = verificarEntrada(p, linha.substring(0,
                            linha.lastIndexOf('|')), seguinte, hash);
                    if (ancora != null && seguinte == ancora.seq()
                            && !MessageDigest.isEqual(hash, ancora.hash())) {
                        throw new IllegalStateException("o histórico diverge da "
                                + "âncora guardada na entrada " + ancora.seq()
                                + " (reescrito ou cortado e continuado)");
                    }
                    if (p[3].equals("RETOMA")) {
                        retomas.add(verificarRetoma(
                                p[4], seguinte - 1, ultimoPonto));
                    }
                    seguinte++;
                } else if (p[0].equals("C") && p.length == 4) {
                    verificarPonto(p, seguinte - 1, hash, chaveRelay);
                    ultimoPonto = seguinte - 1;
                    pontos++;
                    ultimaLinhaC = linha;
                } else {
                    throw new IllegalStateException("linha mal formada");
                }
            } catch (Exception erro) {
                throw new IllegalStateException("linha " + numero + ": "
                        + erro.getMessage(), erro);
            }
        }
        if (ancora != null && seguinte - 1 < ancora.seq()) {
            throw new IllegalStateException("registo truncado: a âncora guardada "
                    + "é da entrada " + ancora.seq() + ", mas o registo só tem "
                    + (seguinte - 1));
        }
        return new Estado(seguinte - 1, hash, ultimoPonto, pontos, retomas,
                ultimaLinhaC);
    }

    /**
     * Verifica uma entrada "E|seq|instante|tipo|campos|hash".
     *
     * @param p             campos da linha, já separados por '|'
     * @param linhaSemHash  a linha sem o último campo (o que foi "hashado")
     * @param seqEsperado   número de sequência que esta entrada deve ter
     * @param hashAnterior  hash da entrada anterior (32 zeros na primeira)
     * @return o hash desta entrada, que passa a ser o "anterior"
     * @throws IllegalStateException com uma descrição do problema
     */
    private static byte[] verificarEntrada(
            String[] p,
            String linhaSemHash,
            long seqEsperado,
            byte[] hashAnterior) throws Exception {

        // Sequência: deteta entradas removidas ou reordenadas.
        long seq = Long.parseLong(p[1]);

        if (seq != seqEsperado) {
            throw new IllegalStateException("esperada a entrada "
                    + seqEsperado + ", encontrada a " + seq
                    + " (entrada removida ou reordenada)");
        }

        // Cadeia: deteta entradas alteradas (ou cujo antecessor mudou).
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        sha.update(hashAnterior);
        sha.update(linhaSemHash.getBytes(StandardCharsets.UTF_8));
        byte[] calculado = sha.digest();

        if (!MessageDigest.isEqual(calculado, HEX.parseHex(p[5]))) {
            throw new IllegalStateException(
                    "hash não corresponde (entrada alterada)");
        }

        return calculado;
    }

    /**
     * Verifica "ultimoPonto,ultimaEntrada,fragmento", os campos de uma
     * RETOMA. Declara que, depois de uma paragem abrupta, o final do
     * registo não tinha assinatura: só a coerência dos hashes o sustenta.
     */
    private static String verificarRetoma(
            String campos, long entradasAntes, long ultimoPonto) {
        String[] c = campos.split(",", -1);
        if (c.length != 3 || Long.parseLong(c[0]) != ultimoPonto
                || Long.parseLong(c[1]) != entradasAntes
                || !c[2].matches("-|[0-9a-f]{64}")) {
            throw new IllegalStateException("RETOMA não corresponde ao registo");
        }
        String texto = "retoma após paragem abrupta (entrada "
                + (entradasAntes + 1) + "): ";
        texto += entradasAntes > ultimoPonto
                ? "as entradas " + (ultimoPonto + 1) + " a " + entradasAntes
                        + " não estavam autenticadas nessa altura."
                : "não havia entradas completas por autenticar.";
        return c[2].equals("-") ? texto
                : texto + " Fragmento final removido, SHA-256 " + c[2] + ".";
    }

    /** Verifica um ponto de controlo "C|seq|hash|assinatura". */
    private static void verificarPonto(
            String[] p,
            long seqAtual,
            byte[] hashAtual,
            PublicKey chaveRelay) throws Exception {

        if (Long.parseLong(p[1]) != seqAtual
                || !MessageDigest.isEqual(HEX.parseHex(p[2]), hashAtual)) {
            throw new IllegalStateException(
                    "ponto de controlo não corresponde à cadeia");
        }

        Signature assinatura = Signature.getInstance("SHA256withRSA");
        assinatura.initVerify(chaveRelay);
        assinatura.update(("C|" + p[1] + "|" + p[2])
                .getBytes(StandardCharsets.UTF_8));

        if (!assinatura.verify(Base64.getDecoder().decode(p[3]))) {
            throw new IllegalStateException(
                    "assinatura do ponto de controlo inválida");
        }
    }

    /** Só confiamos na chave do relay se a CA do grupo a tiver emitido. */
    private static PublicKey validarCertificadoRelay(
            Path ficheiroRelay, Path ficheiroCA) throws Exception {

        CertificateFactory fabrica = CertificateFactory.getInstance("X.509");
        X509Certificate relay;
        X509Certificate ca;

        try (InputStream entrada = Files.newInputStream(ficheiroRelay)) {
            relay = (X509Certificate) fabrica.generateCertificate(entrada);
        }

        try (InputStream entrada = Files.newInputStream(ficheiroCA)) {
            ca = (X509Certificate) fabrica.generateCertificate(entrada);
        }

        relay.checkValidity();
        ca.checkValidity();
        boolean[] usos = relay.getKeyUsage();
        if (relay.getBasicConstraints() != -1 || usos == null || !usos[0]
                || relay.getExtendedKeyUsage() == null
                || !relay.getExtendedKeyUsage().contains("1.3.6.1.5.5.7.3.1")) {
            throw new IllegalArgumentException("É necessário o certificado do servidor relay.");
        }
        boolean localhost = relay.getSubjectAlternativeNames() != null
                && relay.getSubjectAlternativeNames().stream().anyMatch(nome ->
                        Integer.valueOf(2).equals(nome.get(0))
                        && "localhost".equalsIgnoreCase(nome.get(1).toString()));
        if (!localhost) {
            throw new IllegalArgumentException("O certificado não identifica o relay localhost.");
        }
        // A Autoridade também tem um certificado de servidor da mesma CA.
        if (!("," + relay.getSubjectX500Principal().getName() + ",")
                .contains(",OU=Relay,")) {
            throw new IllegalArgumentException("O certificado não é o do relay.");
        }
        PKIXParameters parametros =
                new PKIXParameters(Set.of(new TrustAnchor(ca, null)));
        parametros.setRevocationEnabled(false);

        CertPathValidator.getInstance("PKIX").validate(
                fabrica.generateCertPath(List.of(relay)), parametros);

        return relay.getPublicKey();
    }
}
