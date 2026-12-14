# Mensageiro Seguro

**Segurança Informática · UA / ESTGA · 2026–27 · Grupo 9**

Aplicação de mensagens em Java que permite trocar mensagens cifradas e assinadas através de um servidor de encaminhamento (*relay*). O relay conhece os dados necessários ao encaminhamento, mas não possui as chaves privadas dos clientes para recuperar o conteúdo.

Desenvolvido por **João Pedro Soares de Oliveira** e **Cristiano Norberto Pereira Dias Miguel Saraiva**, na unidade curricular de Segurança Informática, lecionada por **Hélder Gomes**.

O contexto atribuído ao Grupo 9 é uma organização humanitária com ligações intermitentes à rede. Serve apenas de enquadramento. O armazenamento de mensagens para destinatários desligados pertence ao núcleo comum do enunciado.

## Como funciona

1. Para criar conta, o cliente gera o seu par de chaves e pede um certificado à Autoridade, provando que tem a chave privada, que nunca sai do seu computador.
2. O cliente e o relay autenticam-se mutuamente através de certificados, numa ligação TLS 1.3. O relay associa o registo à identidade do certificado apresentado.
3. O remetente procura o destinatário e valida o respetivo certificado.
4. O cliente cifra a mensagem com uma chave AES nova, protege essa chave para o destinatário e assina o envelope.
5. O relay guarda sempre o envelope em disco e, se o destinatário estiver ligado, encaminha-o logo. Só o apaga depois de o destinatário confirmar que o tratou.
6. O destinatário valida o certificado do remetente, verifica a assinatura e recupera o conteúdo.

**TLS protege cada ligação ao relay. O envelope protege o conteúdo de cliente a cliente, incluindo perante o próprio relay.**

## Módulos do grupo

| Módulo | Requisito | Estado |
|---|---|---|
| A — Identidade e confiança | TLS com autenticação mútua e certificados | Implementado; rejeições demonstradas |
| B — Proteção das mensagens | Envelope híbrido com assinatura | Implementado; 7 casos em `TesteEnvelope` |
| C — Auditoria do relay | Hashes encadeados, pontos de controlo assinados e verificador independente | Implementado; `testar-auditoria.sh` |

## Tecnologias e mecanismos

| Elemento | Escolha atual |
|---|---|
| Linguagem | Java 21 |
| Dependências da implementação | Apenas bibliotecas do JDK |
| Comunicação | `SSLSocket` / `SSLServerSocket`, sobre TCP |
| Transporte | TLS 1.3 com autenticação mútua |
| Certificados | X.509 v3 emitidos pela Autoridade (gerador DER próprio, só API pública do JDK); papel de cada um no OU |
| Contas | PKCS12 cifrado com a palavra-passe pessoal (PBKDF2, 600 000 iterações) |
| Chaves de identidade | RSA de 3072 bits |
| Cifra do conteúdo | AES-256-GCM; nonce de 96 bits; etiqueta de 128 bits |
| Proteção da chave AES | RSA-OAEP com SHA-256 e MGF1 SHA-256 |
| Assinatura do envelope | `SHA256withRSA`, após a cifra |
| Auditoria | SHA-256 encadeado; pontos de controlo `SHA256withRSA` do relay |
| Protocolo | Binário próprio, com comprimentos explícitos |

A assinatura abrange os bytes exatos do corpo do envelope, incluindo metadados, chave protegida, nonce e cifra. A verificação precede a decifra. Não é utilizada serialização nativa de objetos Java.

## Começar

### Requisitos

- JDK 21, com `java` e `javac` disponíveis no Terminal.
- Bash para os scripts.
- Um Terminal para os servidores e um por cliente.

A demonstração corre **no mesmo computador**: relay em `localhost:8443`, Autoridade em `localhost:8444`.

### 1. Obter o projeto

```bash
git clone git@github.com:cristiianoo/MensageiroSeguro.git
cd MensageiroSeguro
git switch entrega-final
bash scripts/compilar.sh
```

As revisões entregues estão marcadas com etiquetas (por exemplo `git switch --detach entrega-1-2026-11-09`).

### 2. Arrancar os servidores

```bash
bash scripts/arrancar-servidores.sh
```

Arranca a **Autoridade** (em fundo) e o **relay**. No primeiro arranque, a Autoridade cria a CA do grupo e as identidades dos dois servidores; os segredos ficam em ficheiros só legíveis pelo dono (permissões 600, fora do git). Não é pedida nenhuma palavra-passe. `Ctrl+C` para os dois; o relay escreve um último ponto de controlo na auditoria.

#### Separar a CA do relay (Linux)

Por omissão, a Autoridade e o relay correm com o teu utilizador do sistema, e um relay comprometido conseguiria ler a chave da CA. O script seguinte usa `useradd` e destina-se a Linux. No macOS, o arranque normal mantém os dois processos com o mesmo utilizador; não demonstra isolamento da chave da CA. Em Linux, depois do primeiro arranque e com os servidores parados:

```bash
bash scripts/separar-autoridade.sh
```

Cria o utilizador de sistema `mensageiro-ca`, move a CA para `/var/lib/mensageiro-autoridade` (só legível por ele) e confirma que o teu utilizador já não a consegue ler. Pede a palavra-passe de `sudo`. A partir daí a Autoridade corre noutro terminal:

```bash
bash scripts/arrancar-autoridade.sh     # terminal 1: Autoridade, como mensageiro-ca
bash scripts/arrancar-servidores.sh     # terminal 2: só o relay
```

O `sudo` fica limitado ao terminal da Autoridade: o relay, noutro terminal, não o herda.

### 3. Criar conta e entrar

Numa janela:

```bash
java -cp out pt.ua.estga.mensageiro.cliente.ClienteGUI
```

Ou na consola:

```bash
java -cp out pt.ua.estga.mensageiro.cliente.Cliente
```

Na primeira vez, escolher um nome (3 a 32 caracteres: minúsculas, algarismos, `_` ou `-`) e uma palavra-passe pessoal (mínimo 8 caracteres), marcando **Criar conta nova** (na consola, responder `s`). O cliente:

1. gera um par de chaves RSA de 3072 bits neste computador e guarda-o já cifrado com a palavra-passe;
2. envia à Autoridade o nome e a chave pública, assinados com a chave privada (prova de posse);
3. confirma que o certificado recebido é da CA, para este nome e para esta chave;
4. guarda a chave e o certificado em `certificados/contas/<nome>.p12`, cifrado com a palavra-passe.

Se a ligação cair a meio, repetir com o mesmo nome e a mesma palavra-passe termina a criação.

Nas vezes seguintes, basta o nome e a palavra-passe. **A palavra-passe não é enviada a ninguém**: só decifra o ficheiro da conta neste computador. Cada nome pertence a quem o pedir primeiro.

### 4. Trocar mensagens

Na janela, **+ Contacto** acrescenta alguém pelo nome (o certificado é pedido ao relay e validado com a CA). O cabeçalho mostra a impressão digital SHA-256 do certificado, para comparar com o contacto por outro meio. O painel «Eventos de segurança» mostra a ligação TLS, as mensagens levantadas e as rejeitadas.

Na consola:

| Comando | Função |
|---|---|
| `procurar <nome>` | Obter e validar o certificado de um utilizador |
| `enviar <nome>` | Criar e enviar um envelope protegido |
| `levantar` | Receber as mensagens guardadas no relay |
| `sair` | Terminar o cliente |

A consola e a janela usam a mesma `SessaoCliente` e podem falar uma com a outra.

> `Envelope encaminhado` significa que o envelope está guardado e na fila de um destinatário ligado. Não é prova de receção. O cliente só confirma ao relay depois de verificar a mensagem, a mostrar e registar o seu identificador em `dados-cliente/<nome>/recebidas.log`; até lá, o relay volta a entregá-la.

Uma conta só pode estar aberta num programa de cada vez em cada computador. Entrar de novo substitui uma ligação antiga que tenha ficado pendurada.

### 5. Mensagens para quem está desligado

Se o destinatário estiver desligado, o relay responde `Destinatário desligado: envelope guardado no relay.` Quando ele voltar a entrar, as mensagens são levantadas automaticamente (ou com `levantar`). O pedido não leva nome: o relay entrega apenas a caixa do certificado da sessão TLS. O diretório, as mensagens pendentes e o registo ficam em `dados-relay/` e sobrevivem a reinícios.

### 6. Verificar a auditoria

```bash
bash scripts/testar-auditoria.sh
```

Verifica o registo real e três cópias adulteradas (entrada alterada, removida e reordenada). O verificador pode ser usado diretamente; o auditor guarda uma **âncora** (a última linha `C` vista) fora do relay e usa-a na verificação seguinte:

```bash
# Primeira verificação: guardar a âncora fora do relay.
java -cp out pt.ua.estga.mensageiro.auditoria.VerificadorAuditoria \
  dados-relay/auditoria.log certificados/publicos/relay.crt \
  certificados/publicos/ca-grupo09.crt \
  --guardar-ancora "$HOME/ancora-auditoria.txt"

# Verificações seguintes: comparar com a âncora e atualizá-la.
java -cp out pt.ua.estga.mensageiro.auditoria.VerificadorAuditoria \
  dados-relay/auditoria.log certificados/publicos/relay.crt \
  certificados/publicos/ca-grupo09.crt \
  --ancora "$HOME/ancora-auditoria.txt" \
  --guardar-ancora "$HOME/ancora-auditoria.txt"
```

Sem âncora, um registo cortado exatamente num ponto assinado, ou reescrito com a chave do relay, parece íntegro. Com âncora, deteta cortes anteriores ao ponto guardado e alterações do histórico coberto por esse ponto: «registo truncado» ou «o histórico diverge da âncora». Não deteta, por si só, a remoção ou reescrita de eventos posteriores à âncora por quem tenha a chave do relay. A âncora tem de estar onde o administrador do relay não chegue.

> `Envelope encaminhado` confirma que o envelope foi guardado e colocado na fila de envio ao destinatário ligado. Não constitui confirmação de aceitação ou leitura da mensagem.

## Estrutura

| Caminho | Conteúdo |
|---|---|
| `src/pt/ua/estga/mensageiro/autoridade/` | Autoridade de registo (única com a chave da CA) e pedidos de conta |
| `src/pt/ua/estga/mensageiro/cliente/` | Contas, sessão com o relay (`SessaoCliente`), cliente de consola e interface gráfica Swing |
| `src/pt/ua/estga/mensageiro/relay/` | Registo, descoberta, encaminhamento, armazenamento diferido e auditoria |
| `src/pt/ua/estga/mensageiro/auditoria/` | Verificador independente do registo de auditoria |
| `src/pt/ua/estga/mensageiro/seguranca/` | TLS, emissão e validação de certificados, armazenamento de chaves, envelope e testes |
| `src/pt/ua/estga/mensageiro/protocolo/` | Leitura e escrita das tramas |
| `scripts/` | Compilação, arranque dos servidores e testes |
| `certificados/` | Criado pela Autoridade e pelos clientes: CA, servidores, contas (fora do git) |
| `dados-cliente/` | Criado pelo cliente: identificadores das mensagens recebidas (fora do git) |
| `dados-relay/` | Criado pelo relay: caixas, diretório e auditoria (fora do git) |
| `docs/` | Documento de arquitetura e relatório de ameaças (versões da entrega 1, 2 e final) |
| `evidencias/` | Resultados de testes guardados |

## Verificação

```bash
bash scripts/testar-tudo.sh
```

Compila e corre todos os testes numa pasta temporária, com uma CA nova, sem tocar nos dados do projeto. As portas 8443 e 8444 têm de estar livres. Demora cerca de dois minutos e termina com código diferente de zero se algum falhar.

| Teste | O que verifica |
|---|---|
| `testar-envelope.sh` | Recuperação; assinatura, cifra e metadados alterados; chave errada; reassinatura; reencaminhamento |
| `testar-certificados.sh` | Certificado de outro utilizador, do relay, da CA, de outra CA e adulterado; papéis trocados |
| `testar-contas.sh` | Prova de posse, nomes e tamanho da chave |
| `testar-armazem.sh` | Armazém, limite de 200 mensagens, ordem, retoma da auditoria e limitação da truncagem |
| `testar-robustez.sh` | Confirmação e reentrega, destinatário parado, repetições, retoma, segundo relay, âncora externa, limite de ligações |
| `TesteContasRede` | Nome ocupado, resposta perdida, pedidos simultâneos, nomes com caminhos |
| `TesteRede` | Envio online, mensagens guardadas, reinício, caixa alheia, cliente sem certificado |
| `TesteRobustezRede` | Ligação perdida, envelope repetido, mensagem adiada, destinatário que não lê, ligações sem certificado, limite por origem |
| `TesteRelayFalso` | Outra CA, autoassinado, certificado de cliente e da Autoridade |
| `testar-auditoria.sh` | Registo íntegro aceite; entradas alteradas, removidas e reordenadas rejeitadas |

Os testes por rede criam as contas `teste-joao` e `teste-cristiano`; correr só em pastas de teste. Resultados da versão atual em `evidencias/teste-tudo.txt`; os restantes ficheiros são de versões anteriores.

## Limitações atuais

- Sem revogação ou renovação automática de certificados.
- A deteção de repetições depende de `dados-cliente/`: apagar essa pasta faz o cliente esquecer o que já recebeu. O registo não é purgado.
- Uma falha entre mostrar a mensagem e registar o identificador pode mostrá-la outra vez.
- Se a resposta ao remetente se perder, o envelope pode ter ficado guardado; enviar de novo cria uma mensagem diferente.
- Uma mensagem cujo remetente não possa ser validado fica guardada e ocupa lugar na caixa.
- A confirmação de receção é dada pelo destinatário ao relay; o remetente não recebe prova de receção.
- Sem âncora guardada pelo auditor, o administrador pode cortar a auditoria num ponto assinado ou reescrevê-la com a chave do relay. A âncora só protege o que estava antes dela: com a chave do relay, eventos posteriores podem ser falsificados.
- Uma falha na auditoria recusa operações seguintes, mas não desfaz uma operação já executada antes dessa falha. Depois de uma paragem abrupta, o relay continua com uma entrada `RETOMA`, que indica as entradas que não estavam autenticadas; uma linha interrompida é preservada em `auditoria.log.fragmento-<sha256>`. Uma cadeia inválida continua a impedir o arranque. Um administrador que corte o ficheiro exatamente num ponto assinado não deixa rasto de `RETOMA`.
- O registo de auditoria guarda o par remetente/destinatário de cada envio.
- Sem sigilo futuro do envelope RSA.
- O relay observa metadados e pode atrasar, descartar ou repetir envelopes.
- Limites por trama, por caixa (200 mensagens) e de ligações (256 no relay, 64 por origem; 64 e 32 na Autoridade), mas sem proteção completa contra negação de serviço. Em localhost todos os clientes têm a mesma origem. As ligações sem certificado são registadas como contagem por minuto (`FALHA|tls,N`); um `kill -9` perde a contagem desse minuto.
- A criação de conta não confirma a identidade de quem a pede: cada nome fica para quem o pedir primeiro.
- Quem esquecer a palavra-passe perde a conta, e o nome continua ocupado.
- Os segredos dos servidores estão em ficheiros só legíveis pelo dono. **Sem `separar-autoridade.sh`, a Autoridade e o relay correm com o mesmo utilizador do sistema e um relay comprometido conseguiria ler a chave da CA.** Mesmo separados, quem tenha `root` lê tudo, e a chave do relay continua no disco do relay.
- Apagar a pasta `certificados/` cria uma CA nova: `dados-relay/` e as contas anteriores deixam de servir.
- O histórico das conversas não é guardado entre sessões: uma mensagem já confirmada perde-se quando o cliente fecha (a janela avisa se houver mensagens por ler). Demonstração em `localhost`.

## Documentos incluídos

- `docs/Arquitetura_G09_Final.docx` e `docs/Ameacas_G09_Final.docx`: versão final, com 22 ameaças.
- `docs/Arquitetura_G09_Entrega2.docx` e `docs/Ameacas_G09_Entrega2.docx`: entrega 2, preservados (descrevem a versão sem contas).
- `docs/Arquitetura_G09_Entrega1.docx` e `docs/Ameacas_G09_Entrega1.docx`: entrega 1, preservados.

## Entregas

| Data | Objetivo |
|---|---|
| 09/11/2026 | Primeira troca protegida, arquitetura inicial e análise inicial de ameaças |
| 30/11/2026 | Sistema completo, armazenamento diferido, autorização e módulos A/B/C |
| 14/12/2026 | Versão final, testes e documentação |
| 21/12/2026 | Defesa individual |

## Cuidados com o repositório

Não adicionar chaves privadas, palavras-passe, ficheiros PKCS12 ou certificados gerados para a demonstração. Esses ficheiros são criados localmente pela Autoridade e pelos clientes. Manter as exclusões adequadas no `.gitignore`.

## Utilização de IA

A equipa utilizou ChatGPT e Claude como apoio ao desenvolvimento, testes e documentação. A validação incluiu a execução de testes no macOS e a verificação de mensagens online e offline, persistência após reinício, certificados e auditoria. A declaração de utilização de IA consta da secção 7 de docs/Ameacas_G09_Final.docx.