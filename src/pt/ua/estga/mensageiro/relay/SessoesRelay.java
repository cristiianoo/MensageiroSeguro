package pt.ua.estga.mensageiro.relay;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Predicate;

public final class SessoesRelay {

    /** ENCAMINHADO: o destinatário está ligado. Não é prova de receção. */
    public enum Resultado { ENCAMINHADO, GUARDADO }

    /** Pedido ENVIAR já validado. */
    public record PedidoEnvio(String destinatario, byte[] entrega) {
    }

    private final ConcurrentHashMap<String, LigacaoCliente> ligacoes =
            new ConcurrentHashMap<>();

    // Todas as ligações abertas, registadas ou não, para o vigia.
    private final Set<LigacaoCliente> abertas = ConcurrentHashMap.newKeySet();

    // Guardar, levantar e confirmar não se cruzam na mesma caixa.
    private final ConcurrentHashMap<String, ReentrantLock> trincos =
            new ConcurrentHashMap<>();

    private final ArmazemMensagens armazem;

    public SessoesRelay(ArmazemMensagens armazem) {
        this.armazem = armazem;
    }

    void abrir(LigacaoCliente ligacao) {
        abertas.add(ligacao);
    }

    /**
     * Uma ligação por utilizador: a mais recente substitui a anterior.
     * Quem perde a rede sem fechar a ligação consegue assim voltar a
     * entrar. As duas provaram, por TLS, ter a mesma chave privada.
     */
    void adicionar(String identidade, LigacaoCliente ligacao) {
        LigacaoCliente anterior = ligacoes.put(identidade, ligacao);

        if (anterior == ligacao) {
            return;
        }
        if (anterior != null) {
            // Fechar pode demorar, se a ligação antiga estiver parada.
            Thread.ofVirtual().start(anterior::fechar);
        }

        ligacao.iniciarEntregas(id -> {
            byte[] guardada = armazem.ler(identidade, id);
            return guardada == null ? null : comIdentificador(id, guardada);
        });
    }

    void remover(String identidade, LigacaoCliente ligacao) {
        abertas.remove(ligacao);
        // Uma ligação antiga não deve remover uma ligação nova.
        if (identidade != null) {
            ligacoes.remove(identidade, ligacao);
        }
        ligacao.fechar();
    }

    /** Fecha as ligações cuja escrita está parada há demasiado tempo. */
    void fecharBloqueadas(long limiteNanos) {
        for (LigacaoCliente ligacao : abertas) {
            if (ligacao.bloqueada(limiteNanos)) {
                abertas.remove(ligacao);
                Thread.ofVirtual().start(ligacao::fechar);
            }
        }
    }

    /**
     * Valida um pedido ENVIAR e prepara a trama ENTREGA.
     * O remetente vem da sessão TLS autenticada, nunca do pedido.
     */
    public static PedidoEnvio interpretar(String remetente, byte[] pedido)
            throws IOException {

        String destinatario;
        byte[] envelope;

        try (DataInputStream entrada = new DataInputStream(
                new ByteArrayInputStream(pedido))) {
            destinatario = entrada.readUTF();

            if (!destinatario.matches("[a-z0-9_-]{1,32}")) {
                throw new IOException("Destinatário inválido.");
            }

            int tamanho = entrada.readInt();

            if (tamanho < 1 || tamanho > 60 * 1024) {
                throw new IOException("Tamanho de envelope inválido.");
            }

            envelope = new byte[tamanho];
            entrada.readFully(envelope);

            if (entrada.read() != -1) {
                throw new IOException("Dados adicionais no pedido.");
            }
        }

        ByteArrayOutputStream bytes = new ByteArrayOutputStream();

        try (DataOutputStream entrega = new DataOutputStream(bytes)) {
            entrega.writeUTF(remetente);
            entrega.writeInt(envelope.length);
            entrega.write(envelope);
        }

        return new PedidoEnvio(destinatario, bytes.toByteArray());
    }

    /**
     * Guarda sempre em disco antes de responder ao remetente. Se o
     * destinatário estiver ligado, a entrega fica também na fila dele.
     *
     * @param registado indica se o destinatário existe no diretório
     */
    public Resultado encaminhar(
            PedidoEnvio pedido, Predicate<String> registado)
            throws IOException {

        String destinatario = pedido.destinatario();

        // Não guardamos mensagens para quem nunca se registou.
        if (!registado.test(destinatario)) {
            throw new IOException("Destinatário desconhecido.");
        }

        ReentrantLock trinco = trinco(destinatario);
        trinco.lock();
        try {
            String id = armazem.guardar(destinatario, pedido.entrega());
            LigacaoCliente destino = ligacoes.get(destinatario);

            return destino != null && destino.pronta() && destino.oferecer(id)
                    ? Resultado.ENCAMINHADO
                    : Resultado.GUARDADO;
        } finally {
            trinco.unlock();
        }
    }

    /**
     * Põe na fila do próprio utilizador as mensagens por confirmar.
     *
     * @return quantas foram postas na fila (as já em curso não contam)
     */
    int levantar(String identidade, LigacaoCliente ligacao)
            throws IOException {

        ReentrantLock trinco = trinco(identidade);
        trinco.lock();
        try {
            int oferecidas = 0;
            for (String id : armazem.pendentes(identidade)) {
                if (ligacao.oferecer(id)) {
                    oferecidas++;
                }
            }
            ligacao.marcarPronta();
            return oferecidas;
        } finally {
            trinco.unlock();
        }
    }

    /**
     * Confirmação do destinatário. A caixa é a da identidade TLS e só se
     * aceita uma entrega que tenha sido enviada nesta mesma ligação.
     *
     * @return true se a entrega foi apagada
     */
    boolean confirmar(String identidade, LigacaoCliente ligacao, byte[] dados)
            throws IOException {

        boolean tratada;
        String id;

        try (DataInputStream entrada = new DataInputStream(
                new ByteArrayInputStream(dados))) {
            tratada = entrada.readBoolean();
            id = entrada.readUTF();

            if (entrada.read() != -1) {
                throw new IOException("Dados adicionais na confirmação.");
            }
        }

        ReentrantLock trinco = trinco(identidade);
        trinco.lock();
        try {
            // Apagar antes de libertar: um LEVANTAR não a volta a oferecer.
            if (!ligacao.aguarda(id)) {
                return false;
            }
            boolean apagada = tratada && armazem.apagar(identidade, id);
            ligacao.libertar(id);
            return apagada;
        } finally {
            trinco.unlock();
        }
    }

    private ReentrantLock trinco(String identidade) {
        return trincos.computeIfAbsent(identidade, i -> new ReentrantLock());
    }

    private static byte[] comIdentificador(String id, byte[] guardada)
            throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream entrega = new DataOutputStream(bytes)) {
            entrega.writeUTF(id);
            entrega.write(guardada);
        }
        return bytes.toByteArray();
    }
}
