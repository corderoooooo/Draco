package main

// Lee el estado del tailnet usando el Tailscale instalado en este mismo PC
// (tailscale status --json). No necesita credenciales: este equipo ya está en la red.

import "encoding/json"

func tailscaleStatus() (json.RawMessage, error) {
	out, err := tailscaleCmd("status", "--json").Output()
	if err != nil {
		return nil, err
	}
	return json.RawMessage(out), nil
}
