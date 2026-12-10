package main

// Panel de Tor: comprueba que la salida va por Tor a través del SOCKS de la Raspberry,
// y opcionalmente lee estadísticas por el puerto de control (ControlPort).

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// socks5DialContext devuelve un dialer que tuneliza por un proxy SOCKS5 (sin autenticación).
func socks5DialContext(proxyAddr string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		d := net.Dialer{Timeout: 12 * time.Second}
		c, err := d.DialContext(ctx, "tcp", proxyAddr)
		if err != nil {
			return nil, fmt.Errorf("no se puede conectar al SOCKS de Tor (%s): %v", proxyAddr, err)
		}
		ok := false
		defer func() {
			if !ok {
				c.Close()
			}
		}()
		_ = c.SetDeadline(time.Now().Add(15 * time.Second))
		if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			return nil, err
		}
		rep := make([]byte, 2)
		if _, err := io.ReadFull(c, rep); err != nil {
			return nil, err
		}
		if rep[0] != 0x05 || rep[1] != 0x00 {
			return nil, errors.New("el servidor SOCKS no aceptó la conexión (¿es Tor?)")
		}
		host, portStr, _ := net.SplitHostPort(addr)
		port, _ := strconv.Atoi(portStr)
		if len(host) > 255 {
			return nil, errors.New("host demasiado largo")
		}
		req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
		req = append(req, host...)
		req = append(req, byte(port>>8), byte(port))
		if _, err := c.Write(req); err != nil {
			return nil, err
		}
		head := make([]byte, 4)
		if _, err := io.ReadFull(c, head); err != nil {
			return nil, err
		}
		if head[1] != 0x00 {
			return nil, errors.New("Tor no pudo abrir la conexión de salida")
		}
		var skip int
		switch head[3] {
		case 0x01:
			skip = 4
		case 0x04:
			skip = 16
		case 0x03:
			l := make([]byte, 1)
			if _, err := io.ReadFull(c, l); err != nil {
				return nil, err
			}
			skip = int(l[0])
		}
		if _, err := io.ReadFull(c, make([]byte, skip+2)); err != nil {
			return nil, err
		}
		_ = c.SetDeadline(time.Time{})
		ok = true
		return c, nil
	}
}

type torCheckResult struct {
	Ok      bool   `json:"ok"`
	IsTor   bool   `json:"is_tor"`
	ExitIP  string `json:"exit_ip"`
	Country string `json:"country"`
}

// TorCheck pide la IP a través del SOCKS de Tor y confirma que la salida es un nodo Tor.
func (a *App) TorCheck() (*torCheckResult, error) {
	a.mu.Lock()
	host, port := a.cfg.TorHost, a.cfg.TorSocksPort
	a.mu.Unlock()
	if host == "" {
		return nil, errors.New("falta configurar la dirección de Tor en Ajustes")
	}
	if port == 0 {
		port = 9050
	}
	client := &http.Client{
		Timeout:   25 * time.Second,
		Transport: &http.Transport{DialContext: socks5DialContext(net.JoinHostPort(host, strconv.Itoa(port)))},
	}
	resp, err := client.Get("https://check.torproject.org/api/ip")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	var r struct {
		IsTor bool   `json:"IsTor"`
		IP    string `json:"IP"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, errors.New("respuesta inesperada al comprobar Tor")
	}
	out := &torCheckResult{Ok: true, IsTor: r.IsTor, ExitIP: r.IP}
	// País del nodo de salida (consulta directa, el IP de salida es público de todos modos).
	if r.IP != "" {
		gc := &http.Client{Timeout: 3 * time.Second}
		if gr, e := gc.Get("http://ip-api.com/json/" + r.IP + "?fields=country"); e == nil {
			gb, _ := io.ReadAll(io.LimitReader(gr.Body, 1<<16))
			gr.Body.Close()
			var g struct {
				Country string `json:"country"`
			}
			_ = json.Unmarshal(gb, &g)
			out.Country = g.Country
		}
	}
	return out, nil
}

type torControlResult struct {
	Version      string   `json:"version"`
	Bootstrap    int      `json:"bootstrap"`
	BootstrapMsg string   `json:"bootstrap_msg"`
	BytesRead    int64    `json:"bytes_read"`
	BytesWritten int64    `json:"bytes_written"`
	Circuits     int      `json:"circuits"`
	CircuitPaths []string `json:"circuit_paths"`
}

// TorControl consulta el ControlPort de Tor (si está configurado) para sacar estadísticas.
func (a *App) TorControl() (*torControlResult, error) {
	a.mu.Lock()
	host, port := a.cfg.TorHost, a.cfg.TorCtrlPort
	pass, _ := unprotect(a.cfg.TorCtrlPass)
	a.mu.Unlock()
	if host == "" || port == 0 {
		return nil, errors.New("el puerto de control de Tor no está configurado")
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 8*time.Second)
	if err != nil {
		return nil, fmt.Errorf("no se puede conectar al puerto de control (%s:%d): %v", host, port, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(12 * time.Second))
	br := bufio.NewReader(conn)

	send := func(cmd string) error { _, e := conn.Write([]byte(cmd + "\r\n")); return e }
	// Autenticación
	if err := send(`AUTHENTICATE "` + strings.ReplaceAll(pass, `"`, `\"`) + `"`); err != nil {
		return nil, err
	}
	line, err := br.ReadString('\n')
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(line, "250") {
		return nil, errors.New("Tor rechazó la contraseña del puerto de control")
	}

	// readReply lee una respuesta que puede ser multilínea (250-, 250+ ... ., 250 OK)
	readReply := func() ([]string, error) {
		var lines []string
		for {
			l, err := br.ReadString('\n')
			if err != nil {
				return lines, err
			}
			l = strings.TrimRight(l, "\r\n")
			if len(l) < 4 {
				lines = append(lines, l)
				continue
			}
			sep := l[3]
			body := l[4:]
			if sep == '+' { // bloque de datos hasta una línea con solo "."
				lines = append(lines, body)
				for {
					d, err := br.ReadString('\n')
					if err != nil {
						return lines, err
					}
					d = strings.TrimRight(d, "\r\n")
					if d == "." {
						break
					}
					lines = append(lines, d)
				}
				continue
			}
			lines = append(lines, body)
			if sep == ' ' { // última línea
				break
			}
		}
		return lines, nil
	}

	get := func(what string) ([]string, error) {
		if err := send("GETINFO " + what); err != nil {
			return nil, err
		}
		return readReply()
	}

	res := &torControlResult{}
	if ls, err := get("version"); err == nil {
		for _, l := range ls {
			if strings.HasPrefix(l, "version=") {
				res.Version = strings.TrimPrefix(l, "version=")
			}
		}
	}
	if ls, err := get("status/bootstrap-phase"); err == nil {
		for _, l := range ls {
			if i := strings.Index(l, "PROGRESS="); i >= 0 {
				fmt.Sscanf(l[i:], "PROGRESS=%d", &res.Bootstrap)
			}
			if i := strings.Index(l, "SUMMARY="); i >= 0 {
				res.BootstrapMsg = strings.Trim(l[i+8:], `"`)
			}
		}
	}
	if ls, err := get("traffic/read"); err == nil {
		for _, l := range ls {
			if strings.HasPrefix(l, "traffic/read=") {
				res.BytesRead, _ = strconv.ParseInt(strings.TrimPrefix(l, "traffic/read="), 10, 64)
			}
		}
	}
	if ls, err := get("traffic/written"); err == nil {
		for _, l := range ls {
			if strings.HasPrefix(l, "traffic/written=") {
				res.BytesWritten, _ = strconv.ParseInt(strings.TrimPrefix(l, "traffic/written="), 10, 64)
			}
		}
	}
	if ls, err := get("circuit-status"); err == nil {
		for _, l := range ls {
			l = strings.TrimSpace(l)
			if l == "" || strings.HasPrefix(l, "circuit-status=") {
				continue
			}
			fields := strings.Fields(l)
			if len(fields) >= 2 && fields[1] == "BUILT" {
				res.Circuits++
				if len(fields) >= 3 && len(res.CircuitPaths) < 8 {
					hops := strings.Count(fields[2], ",") + 1
					res.CircuitPaths = append(res.CircuitPaths, fmt.Sprintf("%d saltos", hops))
				}
			}
		}
	}
	_ = send("QUIT")
	return res, nil
}
