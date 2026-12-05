#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
java -cp out pt.ua.estga.mensageiro.relay.TesteRobustez
java -cp out pt.ua.estga.mensageiro.cliente.TesteRepeticao
java -cp out pt.ua.estga.mensageiro.relay.TesteAncora
