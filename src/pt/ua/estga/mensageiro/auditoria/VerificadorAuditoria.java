package pt.ua.estga.mensageiro.auditoria;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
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
 *
 * Código 0: cadeia coerente e pontos presentes válidos; ver os avisos de
 * entradas não autenticadas. Código 1: erro; código 2: utilização incorreta.
 */
public final class VerificadorAuditoria {

    private static final HexFormat HEX = HexFormat.of();

    private VerificadorAuditoria() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 3) {
            System.err.println("Utilização: VerificadorAuditoria "
                    + "<auditoria.log> <relay.crt> <ca.crt>");
            System.exit(2);
        }

        PublicKey chaveRelay = validarCertificadoRelay(
                Path.of(args[1]), Path.of(args[2]));

        Estado estado;
        try {
            estado = verificar(Path.of(args[0]), chaveRelay);
        } catch (Exception erro) {
            System.err.println("REGISTO INVÁLIDO: " + erro.getMessage());
            System.exit(1);
            return;
        }
        System.out.println("Cadeia coerente: " + estado.sequencia()
                + " entradas, " + estado.pontos() + " pontos de controlo válidos.");
        if (estado.ultimoPonto() < estado.sequencia() || estado.pontos() == 0) {
            System.out.println("AVISO: o final sem ponto assinado não está autenticado.");
        }
        System.out.println("Último ponto assinado: seq=" + estado.ultimoPonto());
        System.out.println("Guarde fora do relay a linha C completa e o certificado "
                + "esperado do relay, para comparar verificações futuras.");
    }

    /** Estado validado, também usado pelo relay antes de retomar o ficheiro. */
    public record Estado(long sequencia, byte[] hash, long ultimoPonto, int pontos) {
        public Estado { hash = hash.clone(); }
        @Override public byte[] hash() { return hash.clone(); }
    }

    public static Estado verificar(Path ficheiro, PublicKey chaveRelay)
            throws Exception {
        long seguinte = 1;
        byte[] hash = new byte[32];
        long ultimoPonto = 0;
        int pontos = 0;
        // Lemos linha a linha para não carregar o histórico inteiro em memória.
        try (var leitor = Files.newBufferedReader(ficheiro, StandardCharsets.UTF_8)) {
            String linha;
            int numero = 0;
            while ((linha = leitor.readLine()) != null) {
                numero++;
                String[] p = linha.split("\\|", -1);
                try {
                    if (p[0].equals("E") && p.length == 6) {
                        hash = verificarEntrada(p, linha.substring(0,
                                linha.lastIndexOf('|')), seguinte, hash);
                        seguinte++;
                    } else if (p[0].equals("C") && p.length == 4) {
                        verificarPonto(p, seguinte - 1, hash, chaveRelay);
                        ultimoPonto = seguinte - 1;
                        pontos++;
                    } else {
                        throw new IllegalStateException("linha mal formada");
                    }
                } catch (Exception erro) {
                    throw new IllegalStateException("linha " + numero + ": "
                            + erro.getMessage(), erro);
                }
            }
        }
        return new Estado(seguinte - 1, hash, ultimoPonto, pontos);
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
        PKIXParameters parametros =
                new PKIXParameters(Set.of(new TrustAnchor(ca, null)));
        parametros.setRevocationEnabled(false);

        CertPathValidator.getInstance("PKIX").validate(
                fabrica.generateCertPath(List.of(relay)), parametros);

        return relay.getPublicKey();
    }
}
