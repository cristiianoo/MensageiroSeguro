package pt.ua.estga.mensageiro.relay;

import java.io.BufferedInputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HexFormat;

import pt.ua.estga.mensageiro.auditoria.VerificadorAuditoria;

/**
 * Registo de auditoria com hash encadeado e pontos de controlo assinados.
 *
 * Formato (uma linha por registo, texto UTF-8):
 *
 *   E|seq|instante|tipo|campos|hash
 *       hash = SHA-256(hashAnterior || "E|seq|instante|tipo|campos")
 *       O primeiro hashAnterior são 32 bytes a zero.
 *
 *   C|seq|hash|assinatura
 *       Ponto de controlo: assinatura SHA256withRSA do relay sobre
 *       "C|seq|hash", em que seq/hash são os da última entrada.
 *
 * Os campos nunca contêm o conteúdo das mensagens (minimização).
 */
public final class RegistoAuditoria implements AutoCloseable {

    public static final String SEPARADOR = "|";

    // Assinamos um ponto de controlo a cada N entradas novas.
    private static final int ENTRADAS_POR_PONTO = 10;

    private static final HexFormat HEX = HexFormat.of();

    private final PrivateKey chaveRelay;
    private final FileChannel canal;
    private final FileChannel canalTrinco;

    private RuntimeException falha;

    private long seq;
    private byte[] ultimoHash;
    private long seqUltimoPonto;

    public RegistoAuditoria(Path ficheiro, PrivateKey chaveRelay, PublicKey chavePublicaRelay)
            throws IOException {

        this.chaveRelay = chaveRelay;
        Path absoluto = ficheiro.toAbsolutePath();
        Files.createDirectories(absoluto.getParent());

        seq = 0;
        ultimoHash = new byte[32];
        seqUltimoPonto = 0;

        // Dois relays a escrever no mesmo registo partiam a cadeia. O
        // trinco é do sistema operativo: desaparece se o processo morrer.
        canalTrinco = FileChannel.open(
                absoluto.resolveSibling(absoluto.getFileName() + ".lock"),
                StandardOpenOption.CREATE, StandardOpenOption.WRITE);

        try {
            trancar();

            canal = FileChannel.open(absoluto, StandardOpenOption.CREATE,
                    StandardOpenOption.READ, StandardOpenOption.WRITE);
            try {
                retomar(absoluto, chavePublicaRelay);
            } catch (Exception erro) {
                canal.close();
                throw new IOException(
                        "Auditoria anterior inválida; arranque recusado.", erro);
            }
        } catch (IOException erro) {
            canalTrinco.close();
            throw erro;
        }
    }

    private void trancar() throws IOException {
        FileLock trinco;
        try {
            trinco = canalTrinco.tryLock();
        } catch (OverlappingFileLockException mesmoProcesso) {
            trinco = null;
        }
        if (trinco == null) {
            throw new IOException(
                    "O registo de auditoria está a ser usado por outro relay.");
        }
    }

    /**
     * Continua a cadeia de um registo existente.
     *
     * Uma cadeia inválida impede sempre o arranque. Se for coerente mas o
     * final não estiver assinado (falha de energia, kill), continuamos, com
     * uma entrada RETOMA que diz quais as entradas por autenticar. Uma
     * adulteração desse final é indistinguível de uma falha, e por isso não
     * pode ficar assinada como se fosse de confiança.
     */
    private void retomar(Path ficheiro, PublicKey chavePublica)
            throws Exception {

        long tamanho = canal.size();
        long fim = fimDaUltimaLinha(tamanho);

        // Primeiro verificar; só depois alterar o ficheiro.
        VerificadorAuditoria.Estado estado;
        try (InputStream linhas = new BufferedInputStream(
                new Limitado(Files.newInputStream(ficheiro), fim))) {
            estado = VerificadorAuditoria.verificar(linhas, chavePublica);
        }

        seq = estado.sequencia();
        ultimoHash = estado.hash();
        seqUltimoPonto = estado.ultimoPonto();

        String fragmento = "-";
        if (fim < tamanho) {
            fragmento = guardarFragmento(ficheiro, fim, tamanho);
            canal.truncate(fim);
        }
        canal.position(fim);

        if (seq != seqUltimoPonto || fim < tamanho) {
            registar("RETOMA", Long.toString(seqUltimoPonto),
                    Long.toString(seq), fragmento);
            pontoDeControlo();
        }
    }

    /** Posição a seguir ao último fim de linha; 0 se não houver nenhum. */
    private long fimDaUltimaLinha(long tamanho) throws IOException {
        ByteBuffer bloco = ByteBuffer.allocate(8192);
        long fim = tamanho;
        while (fim > 0) {
            long inicio = Math.max(0, fim - bloco.capacity());
            bloco.clear().limit((int) (fim - inicio));
            while (bloco.hasRemaining()
                    && canal.read(bloco, inicio + bloco.position()) > 0) {
                // Continua até encher o bloco.
            }
            for (int i = bloco.position() - 1; i >= 0; i--) {
                if (bloco.get(i) == '\n') {
                    return inicio + i + 1;
                }
            }
            fim = inicio;
        }
        return 0;
    }

    /** Preserva a linha interrompida antes de a retirar do registo. */
    private String guardarFragmento(Path ficheiro, long inicio, long fim)
            throws Exception {
        // Uma linha nossa é curta: um fragmento enorme não é uma falha.
        if (fim - inicio > 64 * 1024) {
            throw new IOException("Final do registo com tamanho anómalo.");
        }

        ByteBuffer bytes = ByteBuffer.allocate((int) (fim - inicio));
        while (bytes.hasRemaining()
                && canal.read(bytes, inicio + bytes.position()) > 0) {
            // Continua até ler o fragmento todo.
        }

        String resumo = HEX.formatHex(MessageDigest.getInstance("SHA-256")
                .digest(bytes.array()));
        Files.write(ficheiro.resolveSibling(
                ficheiro.getFileName() + ".fragmento-" + resumo), bytes.array());
        return resumo;
    }

    /** Lê só os primeiros bytes de um ficheiro. */
    private static final class Limitado extends FilterInputStream {
        private long restantes;

        Limitado(InputStream origem, long limite) {
            super(origem);
            restantes = limite;
        }

        @Override
        public int read() throws IOException {
            byte[] um = new byte[1];
            return read(um, 0, 1) == 1 ? um[0] & 0xFF : -1;
        }

        @Override
        public int read(byte[] destino, int inicio, int n) throws IOException {
            if (restantes == 0) {
                return -1;
            }
            int lidos = super.read(destino, inicio, (int) Math.min(n, restantes));
            restantes -= Math.max(lidos, 0);
            return lidos;
        }
    }

    private void escrever(String linha) throws IOException {
        ByteBuffer bytes = ByteBuffer.wrap(
                (linha + "\n").getBytes(StandardCharsets.UTF_8));
        while (bytes.hasRemaining()) {
            canal.write(bytes);
        }
    }

    /**
     * Acrescenta um evento.
     *
     * @param tipo   REGISTO, ENVIO, LEVANTAMENTO, FALHA, ...
     * @param campos valores sem '|' nem ',' (identidades, códigos)
     */
    public synchronized void registar(String tipo, String... campos) {
        exigirOperacional();
        try {
            validarCampo(tipo);
            for (String campo : campos) {
                validarCampo(campo);
            }

            seq++;

            String linhaSemHash = String.join(SEPARADOR,
                    "E",
                    Long.toString(seq),
                    // Precisão ao segundo chega para auditoria.
                    Instant.now().truncatedTo(ChronoUnit.SECONDS).toString(),
                    tipo,
                    String.join(",", campos));

            ultimoHash = encadear(ultimoHash, linhaSemHash);

            escrever(linhaSemHash + SEPARADOR + HEX.formatHex(ultimoHash));

            if (seq - seqUltimoPonto >= ENTRADAS_POR_PONTO) {
                pontoDeControlo();
            }
        } catch (Exception erro) {
            falha = new IllegalStateException("Auditoria indisponível; operação recusada.", erro);
            throw falha;
        }
    }

    /** Assina o estado atual da cadeia, se houver entradas novas. */
    public synchronized void pontoDeControlo() throws Exception {
        exigirOperacional();
        try {
            if (seq == seqUltimoPonto) {
                return;
            }

            String dados = String.join(SEPARADOR,
                    "C", Long.toString(seq), HEX.formatHex(ultimoHash));

            Signature assinatura = Signature.getInstance("SHA256withRSA");
            assinatura.initSign(chaveRelay);
            assinatura.update(dados.getBytes(StandardCharsets.UTF_8));

            escrever(dados + SEPARADOR
                    + Base64.getEncoder().encodeToString(assinatura.sign()));
            // O que está assinado tem de resistir a uma falha de energia.
            canal.force(false);

            seqUltimoPonto = seq;
        } catch (Exception erro) {
            falha = new IllegalStateException("Falha no ponto de controlo.", erro);
            throw falha;
        }
    }

    public synchronized void exigirOperacional() {
        if (falha != null) {
            throw falha;
        }
    }

    private static void validarCampo(String campo) {
        if (campo == null || campo.contains("|") || campo.contains(",")
                || campo.contains("\n") || campo.contains("\r")) {
            throw new IllegalArgumentException("Campo de auditoria inválido.");
        }
    }

    /** Função de encadeamento, igual à usada pelo verificador. */
    static byte[] encadear(byte[] hashAnterior, String linhaSemHash)
            throws Exception {
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        sha.update(hashAnterior);
        sha.update(linhaSemHash.getBytes(StandardCharsets.UTF_8));
        return sha.digest();
    }

    @Override
    public synchronized void close() throws IOException {
        try {
            pontoDeControlo();
        } catch (Exception erro) {
            throw new IOException("Último ponto de controlo falhou.", erro);
        } finally {
            canal.close();
            canalTrinco.close();
        }
    }
}
