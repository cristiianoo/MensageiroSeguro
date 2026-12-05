package pt.ua.estga.mensageiro.relay;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import pt.ua.estga.mensageiro.auditoria.VerificadorAuditoria;

/** Falhas e recuperação, sem rede e sem tocar nos dados do utilizador. */
public final class TesteRobustez {

    private static KeyPair relay;

    public static void main(String[] args) throws Exception {
        KeyPairGenerator gerador = KeyPairGenerator.getInstance("RSA");
        gerador.initialize(3072);
        relay = gerador.generateKeyPair();

        Path pasta = Files.createTempDirectory("teste-robustez-g09-");
        try {
            confirmacao(pasta.resolve("caixas1"));
            destinatarioParado(pasta.resolve("caixas2"));
            retoma(pasta);
            doisRelays(pasta.resolve("trinco.log"));
        } finally {
            try (var caminhos = Files.walk(pasta)) {
                for (Path p : caminhos.sorted(Comparator.reverseOrder()).toList()) {
                    Files.delete(p);
                }
            }
        }
    }

    private static void confirmacao(Path caixas) throws Exception {
        ArmazemMensagens armazem = new ArmazemMensagens(caixas);
        SessoesRelay sessoes = new SessoesRelay(armazem);

        LigacaoCliente primeira = ligacao(new ByteArrayOutputStream());
        sessoes.adicionar("ana", primeira);

        enviar(sessoes, "ana", "m0");
        exigir(sessoes.levantar("ana", primeira) == 1, "pendente posta na fila");
        exigir(enviar(sessoes, "ana", "m1")
                == SessoesRelay.Resultado.ENCAMINHADO, "online encaminhada");

        List<String> ids = armazem.pendentes("ana");
        esperar(() -> primeira.aguarda(ids.get(0)) && primeira.aguarda(ids.get(1)));
        exigir(armazem.pendentes("ana").size() == 2,
                "escrever na ligação não apaga a mensagem");
        exigir(sessoes.levantar("ana", primeira) == 0,
                "mensagens em curso não são oferecidas outra vez");

        LigacaoCliente outra = ligacao(new ByteArrayOutputStream());
        sessoes.adicionar("rui", outra);
        exigir(!sessoes.confirmar("rui", outra, confirmar(true, ids.get(0)))
                && armazem.pendentes("ana").size() == 2,
                "um utilizador não confirma mensagens de outro");
        exigir(!sessoes.confirmar("ana", primeira,
                confirmar(true, "../../rui/x")), "identificador com caminho ignorado");
        rejeitar(() -> armazem.apagar("ana", "../rui/x"),
                "armazém recusa identificador com caminho");

        exigir(sessoes.confirmar("ana", primeira, confirmar(true, ids.get(0)))
                && armazem.pendentes("ana").equals(List.of(ids.get(1))),
                "confirmar apaga só essa mensagem");
        exigir(!sessoes.confirmar("ana", primeira, confirmar(true, ids.get(0))),
                "confirmar duas vezes não tem efeito");
        sessoes.confirmar("ana", primeira, confirmar(false, ids.get(1)));
        exigir(armazem.pendentes("ana").size() == 1
                && sessoes.levantar("ana", primeira) == 1,
                "mensagem adiada fica guardada e volta a ser entregue");

        LigacaoCliente segunda = ligacao(new ByteArrayOutputStream());
        sessoes.adicionar("ana", segunda);
        esperar(() -> !primeira.pronta());
        sessoes.remover("ana", primeira);
        exigir(sessoes.levantar("ana", segunda) == 1,
                "nova ligação substitui a antiga e recebe o que ficou por confirmar");
        enviar(sessoes, "ana", "m2");
        String nova = armazem.pendentes("ana").get(1);
        esperar(() -> segunda.aguarda(nova));
        exigir(true, "mensagens novas seguem para a ligação nova");
    }

    private static void destinatarioParado(Path caixas) throws Exception {
        ArmazemMensagens armazem = new ArmazemMensagens(caixas);
        SessoesRelay sessoes = new SessoesRelay(armazem);

        // Uma escrita que só termina quando a ligação é fechada.
        CountDownLatch fechada = new CountDownLatch(1);
        AtomicBoolean aEscrever = new AtomicBoolean();
        LigacaoCliente parada = new LigacaoCliente(
                new DataOutputStream(new OutputStream() {
                    @Override
                    public void write(int b) throws IOException {
                        aEscrever.set(true);
                        try {
                            fechada.await();
                        } catch (InterruptedException erro) {
                            Thread.currentThread().interrupt();
                        }
                        throw new IOException("ligação fechada");
                    }
                }), fechada::countDown);

        sessoes.abrir(parada);
        sessoes.adicionar("ana", parada);
        sessoes.levantar("ana", parada);

        long inicio = System.nanoTime();
        for (int i = 0; i < 100; i++) {
            enviar(sessoes, "ana", "m" + i);
        }
        exigir(System.nanoTime() - inicio < TimeUnit.SECONDS.toNanos(10),
                "100 envios a um destinatário parado não bloqueiam o remetente");

        esperar(aEscrever::get);
        sessoes.fecharBloqueadas(TimeUnit.HOURS.toNanos(1));
        exigir(parada.pronta(), "vigia não fecha ligações dentro do limite");
        Thread.sleep(5);
        sessoes.fecharBloqueadas(1);
        esperar(() -> !parada.pronta());
        exigir(armazem.pendentes("ana").size() == 100,
                "vigia fecha a ligação parada sem perder mensagens");

        // Sem confirmações, o relay não envia mais do que a janela.
        LigacaoCliente calada = ligacao(new ByteArrayOutputStream());
        sessoes.adicionar("ana", calada);
        sessoes.levantar("ana", calada);
        Thread.sleep(300);
        long emCurso = armazem.pendentes("ana").stream()
                .filter(calada::aguarda).count();
        exigir(emCurso == LigacaoCliente.JANELA,
                "no máximo 32 entregas por confirmar");
    }

    private static void retoma(Path pasta) throws Exception {
        Path base = pasta.resolve("base.log");
        try (RegistoAuditoria a = abrir(base)) {
            for (int i = 0; i < 12; i++) {
                a.registar("TESTE", "ana");
            }
        }
        // 12 entradas e 2 pontos. Sem o último ponto: 11 e 12 por assinar.
        List<String> linhas = Files.readAllLines(base);
        Path falha = pasta.resolve("falha.log");
        Files.write(falha, linhas.subList(0, 13));
        Files.writeString(falha, "E|13|2026-", StandardOpenOption.APPEND);

        abrir(falha).close();
        VerificadorAuditoria.Estado estado = verificar(falha);
        exigir(estado.sequencia() == 13 && estado.ultimoPonto() == 13,
                "arranca depois de uma paragem abrupta e assina a retoma");
        exigir(estado.retomas().get(0).contains("entradas 11 a 12"),
                "retoma indica as entradas que não estavam autenticadas");
        try (var ficheiros = Files.list(pasta)) {
            Path guardado = ficheiros.filter(f -> f.getFileName().toString()
                    .startsWith("falha.log.fragmento-")).findFirst().orElseThrow();
            exigir(Files.readString(guardado).equals("E|13|2026-"),
                    "linha interrompida preservada num ficheiro à parte");
        }
        abrir(falha).close();
        exigir(verificar(falha).retomas().size() == 1,
                "um arranque normal não acrescenta outra retoma");

        // Um final por assinar reescrito, com os hashes certos, passa pela
        // cadeia: é por isto que a retoma o tem de assinalar.
        Path forjado = pasta.resolve("forjado.log");
        List<String> ate10 = linhas.subList(0, 11);
        Files.write(forjado, ate10);
        String corpo = "E|11|2026-12-01T00:00:00Z|ENVIO|falso,falso,GUARDADO";
        byte[] hash = RegistoAuditoria.encadear(
                verificar(forjado).hash(), corpo);
        Files.writeString(forjado, corpo + "|"
                + java.util.HexFormat.of().formatHex(hash) + "\n",
                StandardOpenOption.APPEND);
        abrir(forjado).close();
        exigir(verificar(forjado).retomas().get(0).contains("entradas 11 a 11"),
                "final forjado não é apresentado como autenticado");

        // Uma RETOMA inventada que esconda entradas por assinar.
        // Os valores certos são ponto 10 e entrada 12.
        for (String campos : List.of("12,12,-", "10,11,-", "10,12,x")) {
            Path mentira = pasta.resolve("mentira.log");
            Files.write(mentira, linhas.subList(0, 13));
            byte[] anterior = verificar(mentira).hash();
            String falsa = "E|13|2026-12-01T00:00:00Z|RETOMA|" + campos;
            Files.writeString(mentira, falsa + "|" + java.util.HexFormat.of()
                    .formatHex(RegistoAuditoria.encadear(anterior, falsa)) + "\n",
                    StandardOpenOption.APPEND);
            rejeitar(() -> verificar(mentira), "RETOMA falsa rejeitada: " + campos);
        }

        // Cadeia inválida: recusa, e o ficheiro não é alterado.
        Path invalido = pasta.resolve("invalido.log");
        Files.write(invalido, linhas);
        Files.writeString(invalido, Files.readString(invalido)
                .replaceFirst("TESTE", "FALSO") + "fragmento");
        byte[] antes = Files.readAllBytes(invalido);
        rejeitar(() -> abrir(invalido), "cadeia inválida continua a impedir o arranque");
        exigir(java.util.Arrays.equals(antes, Files.readAllBytes(invalido)),
                "registo recusado não é alterado");
        rejeitar(() -> abrir(invalido), "recusa liberta o trinco e repete o diagnóstico");

        Path so = pasta.resolve("so-fragmento.log");
        Files.writeString(so, "E|1|20");
        abrir(so).close();
        exigir(verificar(so).sequencia() == 1, "falha logo na primeira linha recuperada");
        Path vazio = pasta.resolve("vazio.log");
        Files.createFile(vazio);
        abrir(vazio).close();
        exigir(verificar(vazio).sequencia() == 0, "registo vazio não gera retoma");
    }

    private static void doisRelays(Path ficheiro) throws Exception {
        try (RegistoAuditoria primeiro = abrir(ficheiro)) {
            primeiro.registar("TESTE", "ana");
            rejeitar(() -> abrir(ficheiro), "segundo relay não abre o mesmo registo");
            primeiro.registar("TESTE", "ana");
        }
        exigir(verificar(ficheiro).sequencia() == 2, "registo intacto depois da tentativa");
        abrir(ficheiro).close();
        exigir(true, "trinco libertado ao fechar");
    }

    // ------------------------------------------------------------------

    private static RegistoAuditoria abrir(Path ficheiro) throws IOException {
        return new RegistoAuditoria(
                ficheiro, relay.getPrivate(), relay.getPublic());
    }

    private static VerificadorAuditoria.Estado verificar(Path ficheiro)
            throws Exception {
        return VerificadorAuditoria.verificar(ficheiro, relay.getPublic());
    }

    private static LigacaoCliente ligacao(OutputStream saida) {
        return new LigacaoCliente(new DataOutputStream(saida), () -> { });
    }

    private static SessoesRelay.Resultado enviar(
            SessoesRelay sessoes, String para, String texto) throws IOException {
        return sessoes.encaminhar(new SessoesRelay.PedidoEnvio(
                para, texto.getBytes(StandardCharsets.UTF_8)), nome -> true);
    }

    private static byte[] confirmar(boolean tratada, String id)
            throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream saida = new DataOutputStream(bytes);
        saida.writeBoolean(tratada);
        saida.writeUTF(id);
        return bytes.toByteArray();
    }

    @FunctionalInterface
    private interface Condicao {
        boolean verdadeira() throws Exception;
    }

    @FunctionalInterface
    private interface Acao {
        void executar() throws Exception;
    }

    private static void esperar(Condicao condicao) throws Exception {
        for (int i = 0; i < 500; i++) {
            if (condicao.verdadeira()) {
                return;
            }
            Thread.sleep(10);
        }
        throw new AssertionError("A condição esperada não aconteceu.");
    }

    private static void exigir(boolean condicao, String caso) {
        if (!condicao) {
            throw new AssertionError(caso);
        }
        System.out.println("OK — " + caso + ".");
    }

    private static void rejeitar(Acao acao, String caso) {
        try {
            acao.executar();
        } catch (Exception esperado) {
            System.out.println("OK — " + caso + ".");
            return;
        }
        throw new AssertionError("Aceite indevidamente: " + caso);
    }
}
