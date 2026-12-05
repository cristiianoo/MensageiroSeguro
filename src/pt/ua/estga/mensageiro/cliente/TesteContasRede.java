package pt.ua.estga.mensageiro.cliente;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import javax.net.ssl.SSLSocket;

import pt.ua.estga.mensageiro.autoridade.PedidoConta;
import pt.ua.estga.mensageiro.protocolo.Protocolo;
import pt.ua.estga.mensageiro.seguranca.ArmazemChaves;
import pt.ua.estga.mensageiro.seguranca.Caminhos;
import pt.ua.estga.mensageiro.seguranca.CertificadoX509;
import pt.ua.estga.mensageiro.seguranca.ConfiguracaoTLS;
import pt.ua.estga.mensageiro.seguranca.IdentidadeLocal;

/** Criação de contas contra a Autoridade verdadeira, em pasta de teste. */
public final class TesteContasRede {

    public static void main(String[] args) throws Exception {
        String nome = "nova-" + System.nanoTime();

        Contas.criar(nome, passe());
        exigir(Contas.existe(nome)
                && !Files.exists(Caminhos.contaPendente(nome)), "conta criada");

        rejeitar(() -> {
            Contas.criar(nome, passe());
            return null;
        }, "a mesma conta não se cria duas vezes neste computador");

        // Noutro computador: o mesmo nome com outra chave.
        KeyPair intruso = chaves();
        exigir(pedir(PedidoConta.criar(nome, intruso)).tipo()
                == Protocolo.NOME_OCUPADO, "nome ocupado recusado a outra chave");

        // A resposta perde-se: a conta fica pendente, com a chave guardada.
        String perdida = "perdida-" + System.nanoTime();
        KeyPair chave = chaves();
        ArmazemChaves.guardarIdentidade(Caminhos.contaPendente(perdida),
                perdida, chave.getPrivate(), passe(), CertificadoX509.criarCA(
                        chave, "provisorio", java.time.Duration.ofDays(1)));
        exigir(pedir(PedidoConta.criar(perdida, chave)).tipo()
                == Protocolo.CERTIFICADO, "Autoridade emitiu e a resposta perdeu-se");
        rejeitar(() -> {
            Contas.criar(perdida, "outra palavra-passe".toCharArray());
            return null;
        }, "conta pendente não abre com outra palavra-passe");
        Contas.criar(perdida, passe());
        exigir(IdentidadeLocal.carregar(Caminhos.conta(perdida), passe(), perdida)
                .certificado().getPublicKey().equals(chave.getPublic()),
                "repetir a criação recupera o nome e a chave");

        // Nome ocupado por outro: não fica uma conta pendente sem saída.
        String disputado = "disputado-" + System.nanoTime();
        pedir(PedidoConta.criar(disputado, intruso));
        rejeitar(() -> {
            Contas.criar(disputado, passe());
            return null;
        }, "nome de outra pessoa recusado");
        exigir(!Files.exists(Caminhos.contaPendente(disputado)),
                "recusa definitiva não deixa conta pendente");

        // Dez pedidos simultâneos para o mesmo nome, com chaves diferentes.
        String corrida = "corrida-" + System.nanoTime();
        // As chaves são geradas antes e todos partem ao mesmo tempo: gerar
        // uma chave demora muito mais do que o pedido e escondia a corrida.
        List<PedidoConta> pedidos = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            pedidos.add(PedidoConta.criar(corrida, chaves()));
        }
        CyclicBarrier partida = new CyclicBarrier(pedidos.size());
        try (var tarefas = Executors.newFixedThreadPool(pedidos.size())) {
            List<Callable<Integer>> corredores = new ArrayList<>();
            for (PedidoConta p : pedidos) {
                corredores.add(() -> {
                    partida.await();
                    return pedir(p).tipo();
                });
            }
            int emitidos = 0;
            for (Future<Integer> f : tarefas.invokeAll(corredores)) {
                emitidos += f.get() == Protocolo.CERTIFICADO ? 1 : 0;
            }
            exigir(emitidos == 1, "em 10 pedidos simultâneos só um fica com o nome");
        }

        for (String mau : new String[] {
                "../relay/relay", "..", "a/b", "", "ab", "Maria", "relay"}) {
            if (Contas.existe(mau)) {
                throw new AssertionError("nome aceite: " + mau);
            }
        }
        exigir(true, "nomes inválidos nunca contam como conta existente");
        rejeitar(() -> Caminhos.conta("../relay/relay"),
                "nome com caminho não sai da pasta das contas");
        rejeitar(() -> SessaoCliente.ligar(nome, "errada123".toCharArray(), null),
                "palavra-passe errada recusada");
        rejeitar(() -> SessaoCliente.ligar("ninguem", passe(), null),
                "conta inexistente recusada");
    }

    private static Protocolo.Mensagem pedir(PedidoConta pedido) throws Exception {
        try (SSLSocket s = (SSLSocket) ConfiguracaoTLS
                .criarContextoSemIdentidade().getSocketFactory().createSocket()) {
            s.connect(new InetSocketAddress(
                    "localhost", Caminhos.PORTA_AUTORIDADE), 5_000);
            Protocolo.enviar(new DataOutputStream(s.getOutputStream()),
                    Protocolo.CRIAR_CONTA, pedido.codificar());
            return Protocolo.receber(new DataInputStream(s.getInputStream()));
        }
    }

    private static char[] passe() {
        return ContasTeste.passe();
    }

    private static KeyPair chaves() throws Exception {
        KeyPairGenerator gerador = KeyPairGenerator.getInstance("RSA");
        gerador.initialize(3072);
        return gerador.generateKeyPair();
    }

    private static void exigir(boolean condicao, String caso) {
        if (!condicao) {
            throw new AssertionError(caso);
        }
        System.out.println("OK — " + caso + ".");
    }

    private static void rejeitar(Callable<?> acao, String caso) {
        try {
            acao.call();
        } catch (Exception esperado) {
            System.out.println("OK — " + caso + ".");
            return;
        }
        throw new AssertionError("Aceite indevidamente: " + caso);
    }
}
