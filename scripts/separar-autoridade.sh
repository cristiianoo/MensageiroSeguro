#!/usr/bin/env bash
# Passa a chave da CA para um utilizador do sistema só da Autoridade.
# Correr uma vez, depois do primeiro arranque e com os servidores parados.
# Pede a palavra-passe de sudo. Depois disto, o relay (que corre com o
# teu utilizador) deixa de conseguir ler a chave da CA.
set -euo pipefail
cd "$(dirname "$0")/.."

UTILIZADOR=mensageiro-ca
PASTA=${1:-/var/lib/mensageiro-autoridade}

[ -f certificados/autoridade-separada ] && {
  echo "A Autoridade já está separada em $(cat certificados/autoridade-separada)."; exit 1; }
[ -d certificados/ca ] && [ -d certificados/autoridade ] || {
  echo 'Não há CA em certificados/: arranca primeiro os servidores uma vez.'; exit 1; }
if (exec 3<>/dev/tcp/127.0.0.1/8444) 2>/dev/null; then
  echo 'A Autoridade está a correr: para-a primeiro.'; exit 1
fi

if ! id "$UTILIZADOR" >/dev/null 2>&1; then
  sudo useradd --system --no-create-home \
    --shell "$(command -v nologin || echo /sbin/nologin)" "$UTILIZADOR"
fi
sudo install -d -o "$UTILIZADOR" -g "$UTILIZADOR" -m 700 "$PASTA"
sudo mv certificados/ca certificados/autoridade "$PASTA/"
sudo chown -R "$UTILIZADOR:$UTILIZADOR" "$PASTA"
sudo -k   # o que correr a seguir neste terminal não herda o sudo

echo "$PASTA" > certificados/autoridade-separada

# Prova: com o teu utilizador (o do relay), a chave da CA é ilegível.
if cat "$PASTA/ca/ca.segredo" >/dev/null 2>&1; then
  echo "ERRO: $PASTA continua legível por $(id -un)."; exit 1
fi
echo "Feito. A CA está em $PASTA, só legível por $UTILIZADOR."
echo "Arranque: num terminal, bash scripts/arrancar-autoridade.sh;"
echo "noutro, bash scripts/arrancar-servidores.sh (só o relay)."
