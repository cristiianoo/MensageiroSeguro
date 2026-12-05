package pt.ua.estga.mensageiro.cliente;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.OverlappingFileLockException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

/**
 * Identificadores das mensagens já aceites por uma conta, em disco.
 *
 * Serve para reconhecer repetições: as normais (a confirmação perdeu-se
 * e o relay reenviou) e as maliciosas (o relay repete um envelope). O
 * UUID está nos metadados assinados, por isso o relay não o pode mudar.
 *
 * Uma linha por mensagem: "remetente|uuid". Não guarda conteúdo.
 */
final class MensagensRecebidas implements AutoCloseable {

    private final FileChannel canal;
    private final Set<String> vistas = new HashSet<>();

    MensagensRecebidas(Path ficheiro) throws IOException {
        Files.createDirectories(ficheiro.toAbsolutePath().getParent());
        canal = FileChannel.open(ficheiro, StandardOpenOption.CREATE,
                StandardOpenOption.READ, StandardOpenOption.WRITE);

        try {
            // A mesma conta em dois programas teria duas listas diferentes.
            boolean trancado;
            try {
                trancado = canal.tryLock() != null;
            } catch (OverlappingFileLockException mesmoProcesso) {
                trancado = false;
            }
            if (!trancado) {
                throw new IOException(
                        "Esta conta já está aberta noutro programa.");
            }
            carregar();
        } catch (IOException erro) {
            canal.close();
            throw erro;
        }
    }

    private void carregar() throws IOException {
        ByteBuffer bytes = ByteBuffer.allocate(Math.toIntExact(canal.size()));
        while (bytes.hasRemaining() && canal.read(bytes) > 0) {
            // Continua até ler o ficheiro todo.
        }
        String texto = new String(bytes.array(), 0, bytes.position(),
                StandardCharsets.UTF_8);

        // Uma linha interrompida por uma falha nunca foi confirmada ao
        // relay: retiramo-la e a mensagem volta a chegar.
        int fim = texto.lastIndexOf('\n') + 1;
        for (String linha : texto.substring(0, fim).split("\n")) {
            if (!linha.isEmpty()
                    && !linha.matches("[a-z0-9_-]{1,32}\\|[0-9a-f-]{36}")) {
                // Ignorá-la podia deixar passar uma repetição.
                throw new IOException(
                        "O registo de mensagens recebidas está danificado.");
            }
            vistas.add(linha);
        }

        int bytesValidos = texto.substring(0, fim)
                .getBytes(StandardCharsets.UTF_8).length;
        canal.truncate(bytesValidos);
        canal.position(bytesValidos);
    }

    synchronized boolean contem(String remetente, UUID id) {
        return vistas.contains(remetente + "|" + id);
    }

    /** Só regressa depois de o registo estar no disco. */
    synchronized void acrescentar(String remetente, UUID id)
            throws IOException {
        String chave = remetente + "|" + id;
        // Mesmo que o disco falhe, não se repete nesta sessão.
        vistas.add(chave);

        // Uma interrupção (a fechar o cliente) fecharia o canal a meio.
        boolean interrompida = Thread.interrupted();
        long inicio = canal.position();
        try {
            ByteBuffer bytes = ByteBuffer.wrap(
                    (chave + "\n").getBytes(StandardCharsets.UTF_8));
            while (bytes.hasRemaining()) {
                canal.write(bytes);
            }
            canal.force(false);
        } catch (IOException erro) {
            if (canal.isOpen()) {
                // Não colamos a linha seguinte a uma linha incompleta.
                canal.truncate(inicio);
                canal.position(inicio);
            }
            throw erro;
        } finally {
            if (interrompida) {
                Thread.currentThread().interrupt();
            }
        }
    }

    @Override
    public synchronized void close() throws IOException {
        canal.close();
    }
}
