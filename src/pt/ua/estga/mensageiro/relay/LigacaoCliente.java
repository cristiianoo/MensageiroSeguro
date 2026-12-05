package pt.ua.estga.mensageiro.relay;

import java.io.DataOutputStream;
import java.io.IOException;
import java.util.ArrayDeque;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;

import javax.net.ssl.SSLSocket;

import pt.ua.estga.mensageiro.protocolo.Protocolo;

/**
 * Lado do relay de uma ligação: respostas e entregas.
 *
 * As entregas são escritas por uma thread desta ligação. Quem envia uma
 * mensagem só a põe na fila, por isso um destinatário que não lê nunca
 * bloqueia o remetente.
 *
 * Usamos ReentrantLock: no Java 21, uma thread virtual que bloqueie
 * dentro de synchronized prende a thread do sistema que a suporta.
 */
final class LigacaoCliente {

    /** Entregas enviadas e ainda não confirmadas, no máximo. */
    static final int JANELA = 32;

    /** Uma escrita parada mais tempo do que isto fecha a ligação. */
    static final long LIMITE_ESCRITA_NANOS = TimeUnit.SECONDS.toNanos(10);

    /** Lê uma entrega do disco; null se já não existir. */
    interface Leitor {
        byte[] ler(String id) throws IOException;
    }

    /** Fecho da ligação, separado para os testes não precisarem de rede. */
    interface Fecho {
        void fechar() throws IOException;
    }

    private final DataOutputStream saida;
    private final Fecho fecho;

    private final ReentrantLock escrita = new ReentrantLock();
    // nanoTime do início da escrita em curso; 0 se não houver nenhuma.
    private volatile long inicioEscrita;

    private final ReentrantLock estado = new ReentrantLock();
    private final Condition mudou = estado.newCondition();
    private final ArrayDeque<String> fila = new ArrayDeque<>();
    private final Set<String> porConfirmar = new HashSet<>();
    private boolean pronta;
    private boolean terminada;

    LigacaoCliente(SSLSocket socket) throws IOException {
        this(new DataOutputStream(socket.getOutputStream()), socket::close);
    }

    LigacaoCliente(DataOutputStream saida, Fecho fecho) {
        this.saida = saida;
        this.fecho = fecho;
    }

    void enviar(int tipo, byte[] dados) throws IOException {
        escrita.lock();
        try {
            // "| 1" garante que nunca gravamos o valor reservado 0.
            inicioEscrita = System.nanoTime() | 1;
            Protocolo.enviar(saida, tipo, dados);
        } finally {
            inicioEscrita = 0;
            escrita.unlock();
        }
    }

    /** Começa a escrever as entregas que forem postas na fila. */
    void iniciarEntregas(Leitor leitor) {
        Thread.ofVirtual().start(() -> escreverEntregas(leitor));
    }

    private void escreverEntregas(Leitor leitor) {
        try {
            while (true) {
                String id;

                estado.lock();
                try {
                    while (!terminada && (fila.isEmpty()
                            || porConfirmar.size() >= JANELA)) {
                        mudou.await();
                    }
                    if (terminada) {
                        return;
                    }
                    id = fila.remove();
                    porConfirmar.add(id);
                } finally {
                    estado.unlock();
                }

                byte[] entrega = leitor.ler(id);

                if (entrega == null) {
                    libertar(id);
                } else {
                    enviar(Protocolo.ENTREGA, entrega);
                }
            }
        } catch (IOException | InterruptedException erro) {
            // Nada se perde: a entrega continua em disco, por confirmar.
            fechar();
        }
    }

    /** Põe na fila, se ainda lá não estiver nem estiver por confirmar. */
    boolean oferecer(String id) {
        estado.lock();
        try {
            if (terminada || porConfirmar.contains(id) || fila.contains(id)) {
                return false;
            }
            fila.add(id);
            mudou.signalAll();
            return true;
        } finally {
            estado.unlock();
        }
    }

    /** A entrega foi enviada nesta ligação e espera confirmação? */
    boolean aguarda(String id) {
        estado.lock();
        try {
            return porConfirmar.contains(id);
        } finally {
            estado.unlock();
        }
    }

    /** A entrega foi confirmada ou adiada: abre espaço na janela. */
    void libertar(String id) {
        estado.lock();
        try {
            porConfirmar.remove(id);
            mudou.signalAll();
        } finally {
            estado.unlock();
        }
    }

    /**
     * Só recebe mensagens novas depois do primeiro LEVANTAR: assim as
     * que estavam guardadas chegam primeiro e a ordem mantém-se.
     */
    void marcarPronta() {
        estado.lock();
        try {
            pronta = true;
        } finally {
            estado.unlock();
        }
    }

    boolean pronta() {
        estado.lock();
        try {
            return pronta && !terminada;
        } finally {
            estado.unlock();
        }
    }

    boolean bloqueada(long limiteNanos) {
        long inicio = inicioEscrita;
        return inicio != 0 && System.nanoTime() - inicio > limiteNanos;
    }

    void fechar() {
        estado.lock();
        try {
            terminada = true;
            mudou.signalAll();
        } finally {
            estado.unlock();
        }

        try {
            fecho.fechar();
        } catch (IOException ignorado) {
            // A ligação já está a terminar.
        }
    }
}
