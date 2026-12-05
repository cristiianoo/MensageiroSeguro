package pt.ua.estga.mensageiro.cliente;

import javax.net.ssl.SSLSocket;

import pt.ua.estga.mensageiro.seguranca.Caminhos;
import pt.ua.estga.mensageiro.seguranca.ConfiguracaoTLS;

/** Contas só para os testes de rede, criadas quando são precisas. */
final class ContasTeste {

    static final String JOAO = "teste-joao";
    static final String CRISTIANO = "teste-cristiano";

    private ContasTeste() {
    }

    /** Não protege nada: estas contas só existem na pasta de teste. */
    static char[] passe() {
        return "palavra-passe-de-teste".toCharArray();
    }

    static void preparar() throws Exception {
        for (String nome : new String[] {JOAO, CRISTIANO}) {
            if (!Contas.existe(nome)) {
                Contas.criar(nome, passe());
            }
        }
    }

    static SessaoCliente ligar(String nome, SessaoCliente.Ouvinte ouvinte)
            throws Exception {
        return SessaoCliente.ligar(nome, passe(), ouvinte);
    }

    static SSLSocket socket(String nome) throws Exception {
        return (SSLSocket) ConfiguracaoTLS.criarContexto(
                Caminhos.conta(nome), passe()).getSocketFactory().createSocket();
    }
}
