package main

import (
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// sshRun se conecta por SSH con usuario/contraseña y ejecuta un comando con sudo
// (la contraseña también se pasa a sudo por la entrada estándar). Uso: la propia
// Raspberry del usuario, en su red; se acepta su clave de host (dispositivo propio).
func sshRun(host, user, pass, cmd string) (string, error) {
	addr := host
	if !strings.Contains(addr, ":") {
		addr += ":22"
	}
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.Password(pass)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         8 * time.Second,
	}
	client, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		return "", fmt.Errorf("no se pudo conectar por SSH: %v", err)
	}
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	sess.Stdin = strings.NewReader(pass + "\n")
	out, err := sess.CombinedOutput("sudo -S -p '' " + cmd)
	return string(out), err
}
