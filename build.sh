#!/usr/bin/env bash
# Compila Draco en un único Draco.exe. El código está en src/.
# Usa GOFLAGS=-mod=mod porque x/crypto (SSH) va "vendorizado" en src/third_party/ sin go.sum.
set -e
cd "$(dirname "$0")/src"
export GOFLAGS=-mod=mod
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w -H windowsgui" -o ../Draco.exe .
echo "Listo: Draco.exe (en la raíz del proyecto)"
