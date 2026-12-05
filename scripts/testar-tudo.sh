#!/usr/bin/env bash
# Compila e corre todos os testes numa pasta temporária, com uma CA nova.
# Não toca em certificados/, dados-relay/ nem dados-cliente/ do projeto.
# As portas 8443 e 8444 têm de estar livres.
set -uo pipefail
cd "$(dirname "$0")/.."

bash scripts/compilar.sh || exit 1

T=$(mktemp -d)
AUTORIDADE='' RELAY='' falhas=0
limpar() {
  [ -n "$RELAY" ] && kill -9 "$RELAY" 2>/dev/null
  [ -n "$AUTORIDADE" ] && kill -9 "$AUTORIDADE" 2>/dev/null
  rm -rf "$T"
}
trap limpar EXIT
trap 'exit 130' INT TERM
cp -R out scripts "$T/"
cd "$T" || exit 1

P=pt.ua.estga.mensageiro
passo() { # nome, comando...
  local nome=$1; shift
  echo; echo "== $nome =="
  if "$@"; then echo "-> PASSOU"; else echo "-> FALHOU"; falhas=$((falhas + 1)); fi
}
esperar() { # processo, ficheiro, texto
  for _ in $(seq 1 120); do
    grep -q "$3" "$2" 2>/dev/null && return 0
    kill -0 "$1" 2>/dev/null || break
    sleep 0.5
  done
  echo "Não arrancou:"; cat "$2"; return 1
}
arrancar_relay() {
  java -cp out $P.relay.Relay > relay.txt 2>&1 & RELAY=$!
  disown
  esperar "$RELAY" relay.txt 'à escuta'
}
parar_relay() { # sinal
  kill "-$1" "$RELAY" 2>/dev/null
  for _ in $(seq 1 40); do kill -0 "$RELAY" 2>/dev/null || break; sleep 0.25; done
  if kill -0 "$RELAY" 2>/dev/null; then return 1; fi
  RELAY=''
}
verificador() { # certificado
  java -cp out $P.auditoria.VerificadorAuditoria \
    dados-relay/auditoria.log "$1" certificados/publicos/ca-grupo09.crt
}
segundo_relay() {
  local antes depois codigo
  antes=$(cksum < dados-relay/auditoria.log)
  java -cp out $P.relay.Relay > segundo.txt 2>&1; codigo=$?
  depois=$(cksum < dados-relay/auditoria.log)
  cat segundo.txt
  [ "$codigo" -ne 0 ] && [ "$antes" = "$depois" ]
}
segunda_autoridade() {
  java -cp out $P.autoridade.Autoridade > segunda.txt 2>&1; local codigo=$?
  cat segunda.txt
  [ "$codigo" -ne 0 ]
}
recuperar() {
  # Um pedido novo garante que há entradas por assinar.
  java -cp out $P.cliente.TesteRede guardar > guardar.txt 2>&1 || { cat guardar.txt; return 1; }
  if tail -1 dados-relay/auditoria.log | grep -q '^C'; then
    echo x | timeout_tls; sleep 1
  fi
  parar_relay KILL && arrancar_relay && parar_relay TERM || return 1
  verificador certificados/publicos/relay.crt | tee verificador.txt
  grep -q 'retoma após paragem abrupta' verificador.txt
}
timeout_tls() { (exec 3<>/dev/tcp/127.0.0.1/8443 && printf 'x' >&3) 2>/dev/null; }
permissoes() {
  local maus
  maus=$(find certificados \( -name '*.p12' -o -name '*.segredo' \) ! -perm 600)
  [ -z "$maus" ] || { echo "$maus"; return 1; }
}
# Com um registo vazio só o certificado pode causar a recusa: com um
# registo real, outra chave falhava sempre na assinatura.
certificado() { # código esperado, certificado
  : > vazio.log
  java -cp out $P.auditoria.VerificadorAuditoria vazio.log \
    "$2" certificados/publicos/ca-grupo09.crt
  [ $? -eq "$1" ]
}

passo 'Envelope' bash scripts/testar-envelope.sh
passo 'Certificados' bash scripts/testar-certificados.sh
passo 'Pedidos de conta' bash scripts/testar-contas.sh
passo 'Armazém e auditoria' bash scripts/testar-armazem.sh
passo 'Robustez' bash scripts/testar-robustez.sh

java -cp out $P.autoridade.Autoridade > autoridade.txt 2>&1 & AUTORIDADE=$!
disown
esperar "$AUTORIDADE" autoridade.txt 'à escuta' || exit 1

passo 'Permissões dos segredos' permissoes
passo 'Segunda Autoridade recusada' segunda_autoridade
passo 'Contas pela rede' java -cp out $P.cliente.TesteContasRede
passo 'Permissões das contas' permissoes
passo 'Relay arranca sem perguntas' arrancar_relay
passo 'Rede: guardar' java -cp out $P.cliente.TesteRede guardar
passo 'Relay para com ponto assinado' parar_relay TERM
passo 'Relay volta a arrancar' arrancar_relay
passo 'Rede: levantar depois do reinício' java -cp out $P.cliente.TesteRede levantar
passo 'Falhas de ligação' java -cp out $P.cliente.TesteRobustezRede
passo 'Segundo relay recusado' segundo_relay
passo 'kill -9 e retoma assinalada' recuperar
[ -n "$RELAY" ] && parar_relay KILL
passo 'Relays falsos' java -cp out $P.cliente.TesteRelayFalso
passo 'Auditoria' bash scripts/testar-auditoria.sh
passo 'Verificador aceita o certificado do relay' certificado 0 certificados/publicos/relay.crt
passo 'Verificador recusa certificado de cliente' certificado 1 certificados/autoridade/emitidos/teste-joao.cer
passo 'Verificador recusa certificado da Autoridade' certificado 1 certificados/publicos/autoridade.crt
passo 'Verificador recusa certificado da CA' certificado 1 certificados/publicos/ca-grupo09.crt

echo
if [ "$falhas" -eq 0 ]; then echo 'TODOS OS TESTES PASSARAM.'; else echo "TESTES FALHADOS: $falhas"; exit 1; fi
