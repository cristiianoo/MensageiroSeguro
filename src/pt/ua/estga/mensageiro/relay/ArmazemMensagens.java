package pt.ua.estga.mensageiro.relay;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Stream;

/**
 * Guarda em disco todas as entregas, até o destinatário as confirmar.
 *
 * Cada entrega fica num ficheiro próprio, dentro da caixa do destinatário.
 * O conteúdo é remetente + envelope, já cifrado e assinado pelo cliente:
 * o relay não consegue ler nem alterar a mensagem sem que o destinatário
 * o detete.
 */
public final class ArmazemMensagens {

    // Limite por caixa, para um remetente não encher o disco do relay.
    private static final int MAX_POR_CAIXA = 200;

    private static final String FORMATO_ID = "[0-9]{19}-[0-9a-f]{8}"
            + "(-[0-9a-f]{4}){3}-[0-9a-f]{12}";

    private final Path raiz;
    private final ConcurrentHashMap<String, Long> ultimos =
            new ConcurrentHashMap<>();

    // Um trinco por caixa.
    private final ConcurrentHashMap<String, Object> trincos =
            new ConcurrentHashMap<>();

    public ArmazemMensagens(Path raiz) throws IOException {
        this.raiz = raiz;
        Files.createDirectories(raiz);
    }

    /** @return identificador da entrega; ordena por ordem de chegada */
    public String guardar(String destinatario, byte[] entrega)
            throws IOException {

        synchronized (trinco(destinatario)) {
            Path caixa = raiz.resolve(destinatario);
            Files.createDirectories(caixa);

            List<String> pendentes = pendentes(destinatario);

            if (pendentes.size() >= MAX_POR_CAIXA) {
                throw new IOException("Caixa do destinatário cheia.");
            }

            // Mensagens no mesmo milissegundo também mantêm a ordem.
            long anterior = ultimos.getOrDefault(destinatario, 0L);
            if (!pendentes.isEmpty()) {
                anterior = Math.max(anterior, Long.parseLong(
                        pendentes.get(pendentes.size() - 1).substring(0, 19)));
            }

            long ordem = Math.max(System.currentTimeMillis(), anterior + 1);
            ultimos.put(destinatario, ordem);
            String id = String.format(Locale.ROOT, "%019d-%s",
                    ordem, UUID.randomUUID());

            // Escrita atómica: nunca fica um ficheiro meio escrito. O force
            // põe os bytes no disco antes de respondermos ao remetente.
            Path temporario = caixa.resolve(id + ".tmp");
            try (FileChannel canal = FileChannel.open(temporario,
                    StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
                ByteBuffer bytes = ByteBuffer.wrap(entrega);
                while (bytes.hasRemaining()) {
                    canal.write(bytes);
                }
                canal.force(true);
            }
            Files.move(temporario, ficheiro(destinatario, id),
                    StandardCopyOption.ATOMIC_MOVE);
            return id;
        }
    }

    /** Identificadores por confirmar, do mais antigo para o mais recente. */
    public List<String> pendentes(String destinatario) throws IOException {
        synchronized (trinco(destinatario)) {
            Path caixa = raiz.resolve(destinatario);

            if (!Files.isDirectory(caixa)) {
                return List.of();
            }

            try (Stream<Path> ficheiros = Files.list(caixa)) {
                return ficheiros.map(f -> f.getFileName().toString())
                        .filter(n -> n.endsWith(".msg"))
                        .map(n -> n.substring(0, n.length() - 4))
                        .filter(n -> n.matches(FORMATO_ID))
                        .sorted()
                        .toList();
            }
        }
    }

    /** Conteúdo de uma entrega, ou null se já tiver sido confirmada. */
    public byte[] ler(String destinatario, String id) throws IOException {
        synchronized (trinco(destinatario)) {
            try {
                return Files.readAllBytes(ficheiro(destinatario, id));
            } catch (NoSuchFileException confirmada) {
                return null;
            }
        }
    }

    /** Apaga uma entrega confirmada. Repetir a confirmação não tem efeito. */
    public boolean apagar(String destinatario, String id) throws IOException {
        synchronized (trinco(destinatario)) {
            return Files.deleteIfExists(ficheiro(destinatario, id));
        }
    }

    private Path ficheiro(String destinatario, String id) {
        // O id vem do cliente: não pode servir para sair da caixa.
        if (id == null || !id.matches(FORMATO_ID)) {
            throw new IllegalArgumentException("Entrega inválida.");
        }
        return raiz.resolve(destinatario).resolve(id + ".msg");
    }

    private Object trinco(String destinatario) {
        if (destinatario == null || !destinatario.matches("[a-z0-9_-]{1,32}")) {
            throw new IllegalArgumentException("Destinatário inválido.");
        }
        return trincos.computeIfAbsent(destinatario, d -> new Object());
    }
}
