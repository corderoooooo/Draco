#!/usr/bin/env bash
# Compila Draco en un único Draco.exe (launcher + módulos integrados).
# Usa GOFLAGS=-mod=mod porque x/crypto (SSH) va "vendorizado" en third_party/ sin go.sum.
set -e
export GOFLAGS=-mod=mod
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w -H windowsgui" -o Draco.exe .
echo "Listo: Draco.exe"
