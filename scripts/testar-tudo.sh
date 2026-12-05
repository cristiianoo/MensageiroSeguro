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
  for f in "$T"/separada/*.pid; do [ -f "$f" ] && kill -9 "$(cat "$f")" 2>/dev/null; done
  chmod -R u+rwx "$T" 2>/dev/null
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
verificador() { # certificado [opções]
  local certificado=$1; shift
  java -cp out $P.auditoria.VerificadorAuditoria \
    dados-relay/auditoria.log "$certificado" certificados/publicos/ca-grupo09.crt "$@"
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
  # Pedidos novos até haver entradas por assinar no fim do registo.
  java -cp out $P.cliente.TesteRede guardar > guardar.txt 2>&1 || { cat guardar.txt; return 1; }
  for _ in 1 2 3 4 5; do
    tail -1 dados-relay/auditoria.log | grep -q '^E' && break
    java -cp out $P.cliente.TesteRede levantar > /dev/null 2>&1
  done
  parar_relay KILL && arrancar_relay && parar_relay TERM || return 1
  verificador certificados/publicos/relay.crt | tee verificador.txt
  grep -q 'retoma após paragem abrupta' verificador.txt
}
falhas_agregadas() {
  parar_relay TERM || return 1
  grep -E '\|FALHA\|(tls|limite),[0-9]+\|' dados-relay/auditoria.log | cut -d'|' -f4,5
  local tls
  tls=$(grep -E '\|FALHA\|tls,[0-9]+\|' dados-relay/auditoria.log | cut -d'|' -f5 | cut -d, -f2 | sort -n | tail -1)
  arrancar_relay || return 1
  [ "${tls:-0}" -ge 100 ] && grep -qE '\|FALHA\|limite,[0-9]+\|' dados-relay/auditoria.log
}
ancora() {
  local primeiro
  verificador certificados/publicos/relay.crt --guardar-ancora ancora.txt || return 1
  [ -s ancora.txt ] || return 1
  verificador certificados/publicos/relay.crt --ancora ancora.txt || return 1
  # Cópia cortada no primeiro ponto assinado: sem âncora passa, com âncora não.
  primeiro=$(grep -n '^C' dados-relay/auditoria.log | head -1 | cut -d: -f1)
  head -n "$primeiro" dados-relay/auditoria.log > cortado.log
  java -cp out $P.auditoria.VerificadorAuditoria cortado.log \
    certificados/publicos/relay.crt certificados/publicos/ca-grupo09.crt > /dev/null || return 1
  java -cp out $P.auditoria.VerificadorAuditoria cortado.log \
    certificados/publicos/relay.crt certificados/publicos/ca-grupo09.crt --ancora ancora.txt
  [ $? -eq 1 ]
}
# A Autoridade numa pasta própria (MENSAGEIRO_AUTORIDADE), a correr a
# partir dessa pasta; o relay trabalha com essa pasta ilegível (000), que
# é o que acontece com outro utilizador do sistema.
separada() {
  local S=$T/separada A=$T/separada-autoridade codigo=0
  mkdir -p "$S" "$A" && cp -R out "$S/" && cp -R out "$A/"
  (cd "$S" && MENSAGEIRO_AUTORIDADE="$A" exec java -cp out $P.autoridade.Autoridade) > "$S/aut1.txt" 2>&1 &
  echo $! > "$S/aut.pid"
  for _ in $(seq 1 120); do [ -f "$S/certificados/publicos/relay.crt" ] && break; sleep 0.5; done
  kill "$(cat "$S/aut.pid")"; sleep 2
  [ -d "$S/certificados/ca" ] && { echo 'a CA ficou na pasta comum'; return 1; }
  [ -f "$A/ca/ca.segredo" ] || { echo 'a CA não está na pasta da Autoridade'; return 1; }
  (cd "$A" && MENSAGEIRO_AUTORIDADE="$A" exec java -cp out $P.autoridade.Autoridade) > "$A/aut2.txt" 2>&1 &
  echo $! > "$S/aut.pid"
  esperar "$(cat "$S/aut.pid")" "$A/aut2.txt" 'à escuta' || return 1
  (cd "$S" && exec java -cp out $P.relay.Relay) > "$S/relay1.txt" 2>&1 &
  echo $! > "$S/relay.pid"
  esperar "$(cat "$S/relay.pid")" "$S/relay1.txt" 'à escuta' || return 1
  ( cd "$S" && java -cp out $P.cliente.TesteRede guardar ) || codigo=1
  kill "$(cat "$S/relay.pid")" "$(cat "$S/aut.pid")"; sleep 2
  chmod 000 "$A"
  (cd "$S" && exec java -cp out $P.relay.Relay) > "$S/relay2.txt" 2>&1 &
  echo $! > "$S/relay.pid"
  if esperar "$(cat "$S/relay.pid")" "$S/relay2.txt" 'à escuta'; then
    ( cd "$S" && java -cp out $P.cliente.TesteRede levantar ) || codigo=1
  else codigo=1; fi
  kill "$(cat "$S/relay.pid")" 2>/dev/null; sleep 1
  chmod 700 "$A"
  return $codigo
}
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
passo 'Falhas sem certificado agregadas na auditoria' falhas_agregadas
passo 'Segundo relay recusado' segundo_relay
passo 'kill -9 e retoma assinalada' recuperar
[ -n "$RELAY" ] && parar_relay KILL
passo 'Relays falsos' java -cp out $P.cliente.TesteRelayFalso
passo 'Auditoria' bash scripts/testar-auditoria.sh
passo 'Âncora externa: guardar, confirmar e detetar corte' ancora
passo 'Verificador aceita o certificado do relay' certificado 0 certificados/publicos/relay.crt
passo 'Verificador recusa certificado de cliente' certificado 1 certificados/autoridade/emitidos/teste-joao.cer
passo 'Verificador recusa certificado da Autoridade' certificado 1 certificados/publicos/autoridade.crt
passo 'Verificador recusa certificado da CA' certificado 1 certificados/publicos/ca-grupo09.crt

kill -9 "$AUTORIDADE" 2>/dev/null; AUTORIDADE=''; sleep 1
passo 'Autoridade numa pasta separada; relay sem acesso a ela' separada

echo
if [ "$falhas" -eq 0 ]; then echo 'TODOS OS TESTES PASSARAM.'; else echo "TESTES FALHADOS: $falhas"; exit 1; fi
