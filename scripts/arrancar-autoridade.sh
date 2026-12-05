#!/usr/bin/env bash
# Arranca só a Autoridade, em primeiro plano. Ctrl+C para parar.
# Se foi separada (separar-autoridade.sh), corre como mensageiro-ca.
set -euo pipefail
cd "$(dirname "$0")/.."

[ -d out ] || bash scripts/compilar.sh
P=pt.ua.estga.mensageiro.autoridade.Autoridade

if [ ! -f certificados/autoridade-separada ]; then
  exec java -cp out "$P"
fi

PASTA=$(cat certificados/autoridade-separada)
UTILIZADOR=mensageiro-ca
# O utilizador da Autoridade não lê a pasta do projeto: leva uma cópia
# do código compilado para a sua própria pasta.
sudo rm -rf "$PASTA/out"
sudo cp -R out "$PASTA/out"
sudo chown -R "$UTILIZADOR:$UTILIZADOR" "$PASTA/out"
echo "Autoridade a correr como $UTILIZADOR, em $PASTA."
exec sudo -u "$UTILIZADOR" env MENSAGEIRO_AUTORIDADE="$PASTA" \
  sh -c "cd '$PASTA' && exec java -cp out $P"
