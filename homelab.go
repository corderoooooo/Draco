// Draco Homelab — panel de la Raspberry: métricas en vivo (CPU/RAM/temperatura) vía la API
// del Pi-hole, estado de los servicios y reinicio por SSH (cliente ssh del sistema, con clave).
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Estado de sesión del módulo: hay que iniciar sesión (SSH) para entrar.
var homelabAuth struct {
	sync.Mutex
	ok bool
}

func homelabAuthed() bool { homelabAuth.Lock(); defer homelabAuth.Unlock(); return homelabAuth.ok }
func setHomelabAuthed(v bool) {
	homelabAuth.Lock()
	homelabAuth.ok = v
	homelabAuth.Unlock()
}

// ---- Métricas del Pi (vía API Pi-hole v6: /info/system y /info/sensors) ----

func (a *App) piMetrics() (map[string]any, error) {
	if a.pihole == nil {
		return nil, errors.New("Pi-hole no configurado (configúralo en Draco Hub)")
	}
	sysB, err := a.pihole.Call("GET", "/info/system", nil)
	if err != nil {
		return nil, err
	}
	var sys struct {
		System struct {
			Uptime float64 `json:"uptime"`
			Memory struct {
				RAM struct {
					Used float64 `json:"%used"`
				} `json:"ram"`
			} `json:"memory"`
			CPU struct {
				Pct  float64 `json:"%cpu"`
				Load struct {
					Percent []float64 `json:"percent"`
				} `json:"load"`
			} `json:"cpu"`
		} `json:"system"`
	}
	_ = json.Unmarshal(sysB, &sys)
	cpu := sys.System.CPU.Pct
	if len(sys.System.CPU.Load.Percent) > 0 {
		cpu = sys.System.CPU.Load.Percent[0]
	}
	temp := 0.0
	if sB, err := a.pihole.Call("GET", "/info/sensors", nil); err == nil {
		var se struct {
			Sensors struct {
				CPUTemp float64 `json:"cpu_temp"`
			} `json:"sensors"`
		}
		if json.Unmarshal(sB, &se) == nil {
			temp = se.Sensors.CPUTemp
		}
	}
	return map[string]any{
		"ok": true, "cpu_pct": round1(cpu), "ram_pct": round1(sys.System.Memory.RAM.Used),
		"temp_c": round1(temp), "uptime": int64(sys.System.Uptime),
	}, nil
}

// ---- Config de SSH para reiniciar servicios ----

type homelabCfg struct {
	Host string `json:"host"` // host o IP (p. ej. la IP de Tailscale del Pi)
	User string `json:"user"` // usuario SSH
	Pass string `json:"pass"` // contraseña cifrada (DPAPI en Windows)
}

func homelabCfgPath() string { return filepath.Join(filepath.Dir(configPath()), "homelab.json") }
func loadHomelabCfg() homelabCfg {
	var c homelabCfg
	if b, err := os.ReadFile(homelabCfgPath()); err == nil {
		_ = json.Unmarshal(b, &c)
	}
	return c
}
func saveHomelabCfg(c homelabCfg) {
	if b, err := json.Marshal(c); err == nil {
		_ = os.MkdirAll(filepath.Dir(homelabCfgPath()), 0o755)
		_ = os.WriteFile(homelabCfgPath(), b, 0o644)
	}
}

// Servicios que se pueden reiniciar (lista cerrada: nada de comandos arbitrarios).
var homelabServices = map[string]string{
	"pihole":    "pihole-FTL",
	"tailscale": "tailscaled",
	"tor":       "tor",
}

func (a *App) homelabRoutes(mux *http.ServeMux) {
	// Login del módulo: verifica las credenciales conectando por SSH al Pi.
	mux.HandleFunc("/api/homelab/login", a.guard(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Host string `json:"host"`
			User string `json:"user"`
			Pass string `json:"pass"`
		}
		_ = readBody(r, &req)
		host := strings.TrimSpace(req.Host)
		user := strings.TrimSpace(req.User)
		pass := req.Pass
		saved := loadHomelabCfg()
		if host == "" {
			host = saved.Host
		}
		if user == "" {
			user = saved.User
		}
		if pass == "" && saved.Pass != "" { // permite entrar con la contraseña ya guardada
			pass, _ = unprotect(saved.Pass)
		}
		if host == "" || user == "" || pass == "" {
			writeErrS(w, "introduce host, usuario y contraseña")
			return
		}
		if _, err := sshRun(host, user, pass, "echo draco-ok"); err != nil {
			setHomelabAuthed(false)
			writeErrS(w, "no se pudo conectar con la Raspberry: "+err.Error())
			return
		}
		// Credenciales válidas: se guardan cifradas y se desbloquea el módulo.
		if enc, err := protect(pass); err == nil {
			saveHomelabCfg(homelabCfg{Host: host, User: user, Pass: enc})
		}
		setHomelabAuthed(true)
		writeJSON(w, map[string]any{"ok": true})
	}))
	mux.HandleFunc("/api/homelab/logout", a.guard(func(w http.ResponseWriter, r *http.Request) {
		setHomelabAuthed(false)
		writeJSON(w, map[string]any{"ok": true})
	}))
	mux.HandleFunc("/api/homelab/metrics", a.guard(func(w http.ResponseWriter, r *http.Request) {
		if !homelabAuthed() {
			writeErrS(w, "inicia sesión en Homelab")
			return
		}
		m, err := a.piMetrics()
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, m)
	}))
	mux.HandleFunc("/api/homelab/config", a.guard(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			var req struct {
				Host string `json:"host"`
				User string `json:"user"`
				Pass string `json:"pass"`
			}
			_ = readBody(r, &req)
			c := loadHomelabCfg()
			c.Host = strings.TrimSpace(req.Host)
			c.User = strings.TrimSpace(req.User)
			if req.Pass != "" { // solo se reemplaza si envían una contraseña nueva
				if enc, err := protect(req.Pass); err == nil {
					c.Pass = enc
				}
			}
			saveHomelabCfg(c)
			writeJSON(w, map[string]any{"ok": true})
			return
		}
		c := loadHomelabCfg()
		writeJSON(w, map[string]any{"host": c.Host, "user": c.User, "has_pass": c.Pass != ""})
	}))
	mux.HandleFunc("/api/homelab/restart", a.guard(func(w http.ResponseWriter, r *http.Request) {
		if !homelabAuthed() {
			writeErrS(w, "inicia sesión en Homelab")
			return
		}
		var req struct {
			Service string `json:"service"`
		}
		if err := readBody(r, &req); err != nil {
			writeErrS(w, "petición no válida")
			return
		}
		unit, ok := homelabServices[req.Service]
		if !ok {
			writeErrS(w, "servicio no permitido")
			return
		}
		c := loadHomelabCfg()
		if c.Host == "" || c.User == "" || c.Pass == "" {
			writeErrS(w, "configura primero el acceso SSH (host, usuario y contraseña) en Ajustes")
			return
		}
		pass, _ := unprotect(c.Pass)
		out, err := sshRun(c.Host, c.User, pass, "systemctl restart "+unit)
		if err != nil {
			writeErrS(w, fmt.Sprintf("no se pudo reiniciar: %v. %s", err, strings.TrimSpace(out)))
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	}))
}
