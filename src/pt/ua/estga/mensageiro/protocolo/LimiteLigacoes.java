package pt.ua.estga.mensageiro.protocolo;

import java.net.InetAddress;
import java.util.HashMap;
import java.util.Map;

/**
 * Limita as ligações abertas, no total e por endereço de origem.
 *
 * Sem isto, quem nem sequer tem certificado abre ligações até esgotar
 * memória e threads: cada ligação espera até 10 s pelo handshake.
 * Numa demonstração em localhost todos os clientes têm a mesma origem,
 * por isso o limite por origem tem de folgar para os clientes legítimos.
 */
public final class LimiteLigacoes {

    private final int maximoTotal;
    private final int maximoPorOrigem;
    private final Map<InetAddress, Integer> porOrigem = new HashMap<>();
    private int total;

    public LimiteLigacoes(int maximoTotal, int maximoPorOrigem) {
        this.maximoTotal = maximoTotal;
        this.maximoPorOrigem = maximoPorOrigem;
    }

    /** @return false se a ligação deve ser recusada já */
    public synchronized boolean entrar(InetAddress origem) {
        int daOrigem = porOrigem.getOrDefault(origem, 0);
        if (total >= maximoTotal || daOrigem >= maximoPorOrigem) {
            return false;
        }
        porOrigem.put(origem, daOrigem + 1);
        total++;
        return true;
    }

    public synchronized void sair(InetAddress origem) {
        int daOrigem = porOrigem.getOrDefault(origem, 0);
        if (daOrigem <= 1) {
            porOrigem.remove(origem);
        } else {
            porOrigem.put(origem, daOrigem - 1);
        }
        total = Math.max(0, total - 1);
    }
}
