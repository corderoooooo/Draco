// Draco — panel de control del router Sagemcom F@st 5657 + Pi-hole + diagnóstico de red.
// Se ejecuta como servidor local (127.0.0.1) y abre la interfaz en el navegador.
package main

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web/index.html web/launcher.html web/health.html web/audit.html web/feed.html web/homelab.html web/logo.png web/favicon.png web/pihole-theme.css
var webFS embed.FS

const appPort = "127.0.0.1:8787"

// appBuild cambia en cada versión: si hay otra versión abierta, la nueva la sustituye.
const appBuild = "2026-12-10-a7"

type Config struct {
	RouterHost    string `json:"router_host"`
	RouterUser    string `json:"router_user"`
	RouterPass    string `json:"router_pass"` // cifrada con DPAPI en Windows
	RouterAuth    string `json:"router_auth"` // md5 | sha512 | "" (auto)
	PiholeURL     string `json:"pihole_url"`
	PiholePass    string `json:"pihole_pass"` // cifrada con DPAPI en Windows
	ContractedMbs int    `json:"contracted_mbps"`
	WgURL         string `json:"wg_url"` // (ya no se usa) panel de WireGuard
	TorHost       string `json:"tor_host"`
	TorSocksPort  int    `json:"tor_socks_port"`
	TorCtrlPort   int    `json:"tor_ctrl_port"`
	TorCtrlPass   string `json:"tor_ctrl_pass"` // cifrada con DPAPI
	Persist       bool   `json:"persist"`       // false por defecto: no se guarda nada en disco
}

type App struct {
	mu       sync.Mutex
	cfg      Config
	cfgPath  string
	router   *Sagemcom
	pihole   *Pihole
	token    string
	lastPing time.Time
	byeAt    time.Time
	diag     *DiagJob

	kindVal    string // "sagemcom" | "generic"
	kindOK     bool   // true si el driver del router responde
	kindReason string
	kindAt     time.Time

	role     string                 // "launcher" | "hub" | "health"
	addr     string                 // 127.0.0.1:puerto de este proceso
	winKey   string                 // clave del perfil de ventana (el puerto)
	exePath  string                 // ruta del ejecutable (para relanzar módulos)
	children map[string]*os.Process // procesos de módulo lanzados por el launcher
}

// routerKind detecta qué router hay: "sagemcom" si responde su API, o "generic".
// Cachea el resultado unos segundos (el login del router es lento).
func (a *App) routerKind() (kind string, ok bool, reason string) {
	a.mu.Lock()
	if time.Since(a.kindAt) < 20*time.Second && a.kindVal != "" {
		kind, ok, reason = a.kindVal, a.kindOK, a.kindReason
		a.mu.Unlock()
		return
	}
	host := a.cfg.RouterHost
	a.mu.Unlock()

	rt, _ := a.clients()
	vals, errs := rt.GetValues([]string{"Device/DeviceInfo"})
	kind, ok, reason = "generic", false, ""
	if len(vals) > 0 && len(vals[0]) > 0 && (len(errs) == 0 || errs[0] == "") {
		kind, ok = "sagemcom", true
	} else {
		e := ""
		if len(errs) > 0 {
			e = errs[0]
		}
		switch {
		case host == "":
			kind, reason = "generic", "sin router configurado"
		case strings.Contains(e, "contraseña") || strings.Contains(e, "usuario"):
			kind, ok, reason = "sagemcom", false, e // es un Sagemcom, pero con credenciales incorrectas
		case strings.Contains(e, "no se puede conectar"):
			kind, reason = "generic", "el router no respondió a la API de Sagemcom"
		case strings.Contains(e, "/cgi/json-req") || strings.Contains(e, "HTTP"):
			kind, reason = "generic", "el router usa otra API de administración"
		default:
			kind, reason = "generic", "router no compatible con la API de Sagemcom"
		}
	}
	a.mu.Lock()
	a.kindVal, a.kindOK, a.kindReason, a.kindAt = kind, ok, reason, time.Now()
	a.mu.Unlock()
	return
}

func configPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = "."
	}
	return filepath.Join(dir, "Draco", "config.json")
}

// oldConfigPath: configuración de versiones anteriores (cuando la app se llamaba PanelRed).
func oldConfigPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = "."
	}
	return filepath.Join(dir, "PanelRed", "config.json")
}

func (a *App) loadConfig() {
	a.cfg = Config{RouterHost: "192.168.1.1", RouterUser: "admin", PiholeURL: "http://192.168.1.10"}
	b, err := os.ReadFile(a.cfgPath)
	if err != nil {
		// Primera vez con el nombre Draco: recupera la configuración guardada por una versión anterior.
		if ob, oerr := os.ReadFile(oldConfigPath()); oerr == nil {
			b, err = ob, nil
			a.cfg.Persist = true // si tenía configuración guardada, mantenerla guardada
		}
	}
	if err == nil {
		_ = json.Unmarshal(b, &a.cfg)
	}
	if a.cfg.Persist {
		_ = a.saveConfig() // deja la configuración ya en la carpeta nueva
	}
	a.rebuildClients()
}

func (a *App) saveConfig() error {
	// Por defecto (Persist=false) no se escribe nada en disco: la configuración vive
	// solo en memoria mientras la app está abierta, así el .exe se puede compartir tal cual.
	if !a.cfg.Persist {
		_ = os.Remove(a.cfgPath) // borra cualquier dato de red guardado antes
		return nil
	}
	_ = os.MkdirAll(filepath.Dir(a.cfgPath), 0o700)
	b, _ := json.MarshalIndent(a.cfg, "", "  ")
	return os.WriteFile(a.cfgPath, b, 0o600)
}

func (a *App) rebuildClients() {
	if a.router != nil {
		a.router.Logout()
	}
	if a.pihole != nil {
		a.pihole.Logout()
	}
	rp, _ := unprotect(a.cfg.RouterPass)
	pp, _ := unprotect(a.cfg.PiholePass)
	a.router = NewSagemcom(a.cfg.RouterHost, a.cfg.RouterUser, rp, a.cfg.RouterAuth)
	a.router.onMethod = func(m string) {
		a.mu.Lock()
		a.cfg.RouterAuth = m
		_ = a.saveConfig()
		a.mu.Unlock()
	}
	a.pihole = NewPihole(a.cfg.PiholeURL, pp)
	a.kindVal, a.kindAt = "", time.Time{} // fuerza re-detección del router tras cambiar la config
}

func (a *App) clients() (*Sagemcom, *Pihole) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.router, a.pihole
}

// ---------- HTTP helpers ----------

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, err error) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusBadGateway)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}

func readBody(r *http.Request, v any) error {
	b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return err
	}
	if len(b) == 0 {
		return nil
	}
	return json.Unmarshal(b, v)
}

func (a *App) guard(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Token") != a.token {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		h(w, r)
	}
}

func (a *App) routes(role string) *http.ServeMux {
	mux := http.NewServeMux()

	// Sirve una página HTML del módulo, con el token inyectado.
	servePage := func(file string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			b, err := webFS.ReadFile("web/" + file)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			page := strings.Replace(string(b), "__TOKEN__", a.token, 1)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = io.WriteString(w, page)
		}
	}
	// Una sola ventana: el launcher en "/" y cada módulo como página dentro de la misma ventana.
	launcherPage := servePage("launcher.html")
	hubPage := servePage("index.html")
	healthPage := servePage("health.html")
	auditPage := servePage("audit.html")
	feedPage := servePage("feed.html")
	homelabPage := servePage("homelab.html")
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			launcherPage(w, r)
		case "/hub", "/hub/":
			hubPage(w, r)
		case "/health", "/health/":
			healthPage(w, r)
		case "/audit", "/audit/":
			auditPage(w, r)
		case "/feed", "/feed/":
			feedPage(w, r)
		case "/homelab", "/homelab/":
			homelabPage(w, r)
		default:
			http.NotFound(w, r)
		}
	})

	for _, f := range []string{"logo.png", "favicon.png"} {
		name := f
		mux.HandleFunc("/"+name, func(w http.ResponseWriter, r *http.Request) {
			b, _ := webFS.ReadFile("web/" + name)
			w.Header().Set("Content-Type", "image/png")
			w.Header().Set("Cache-Control", "max-age=86400")
			_, _ = w.Write(b)
		})
	}

	mux.HandleFunc("/__instance", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, appBuild)
	})
	// Solo se puede llamar desde otro proceso local: un navegador no puede enviar esta cabecera a otra web sin CORS.
	mux.HandleFunc("/__takeover", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("X-Takeover") != "1" {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		go func() { time.Sleep(200 * time.Millisecond); a.exit() }()
	})

	mux.HandleFunc("/api/ping", a.guard(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		a.lastPing = time.Now()
		a.mu.Unlock()
		writeJSON(w, map[string]any{"ok": true, "platform": platformName()})
	}))

	if role == "hub" || role == "all" { // --- rutas Draco Hub ---
		// Comprobación rápida de Internet (para el Resumen): hace ping a varios destinos y
		// devuelve si hay salida y la latencia. Independiente del router, Pi-hole, etc.
		mux.HandleFunc("/api/internet", a.guard(func(w http.ResponseWriter, r *http.Request) {
			hosts := []string{"1.1.1.1", "8.8.8.8"}
			type res struct {
				host string
				ms   float64
				ok   bool
			}
			ch := make(chan res, len(hosts))
			for _, h := range hosts {
				go func(h string) {
					ms, ok, _ := pingHost(h, 32, false, 1200)
					ch <- res{h, ms, ok}
				}(h)
			}
			best := res{ms: -1}
			for range hosts {
				x := <-ch
				if x.ok && (best.ms < 0 || x.ms < best.ms) {
					best = x
				}
			}
			writeJSON(w, map[string]any{"ok": best.ms >= 0, "ms": best.ms, "host": best.host})
		}))

		// Tipo de router detectado: sagemcom (API completa) o generic (otras marcas).
		mux.HandleFunc("/api/router/kind", a.guard(func(w http.ResponseWriter, r *http.Request) {
			kind, ok, reason := a.routerKind()
			writeJSON(w, map[string]any{"kind": kind, "ok": ok, "reason": reason})
		}))

		// Escaneo de la red local desde el PC, sin usar el router (sirve en cualquier router).
		mux.HandleFunc("/api/net/scan", a.guard(func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, map[string]any{"devices": scanLAN()})
		}))
	} // --- fin rutas Hub (primer bloque) ---

	// La ventana avisa al cerrarse (sendBeacon no admite cabeceras: el token va en la URL).
	mux.HandleFunc("/api/bye", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("t") != a.token {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		a.mu.Lock()
		bye := time.Now()
		a.byeAt = bye
		a.mu.Unlock()
		go func() {
			time.Sleep(8 * time.Second) // si es solo una recarga, llegará un ping nuevo
			a.mu.Lock()
			reloaded := a.lastPing.After(bye)
			a.mu.Unlock()
			if !reloaded {
				a.exit()
			}
		}()
	})

	mux.HandleFunc("/api/quit", a.guard(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]bool{"ok": true})
		go func() { time.Sleep(300 * time.Millisecond); a.exit() }()
	}))

	if role == "hub" || role == "all" { // --- rutas Draco Hub (segundo bloque) ---
		// Borra toda la configuración guardada (de Draco y de la versión anterior) y deja la app en blanco.
		mux.HandleFunc("/api/config/clear", a.guard(func(w http.ResponseWriter, r *http.Request) {
			a.mu.Lock()
			_ = os.Remove(a.cfgPath)
			_ = os.Remove(oldConfigPath())
			a.cfg = Config{RouterHost: "192.168.1.1", RouterUser: "admin", PiholeURL: "http://192.168.1.10"}
			a.rebuildClients()
			a.mu.Unlock()
			writeJSON(w, map[string]bool{"ok": true})
		}))

		// ----- Configuración -----
		mux.HandleFunc("/api/config", a.guard(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				var in struct {
					RouterHost    string `json:"router_host"`
					RouterUser    string `json:"router_user"`
					RouterPass    string `json:"router_pass"`
					PiholeURL     string `json:"pihole_url"`
					PiholePass    string `json:"pihole_pass"`
					ContractedMbs int    `json:"contracted_mbps"`
					WgURL         string `json:"wg_url"`
					TorHost       string `json:"tor_host"`
					TorSocksPort  int    `json:"tor_socks_port"`
					TorCtrlPort   int    `json:"tor_ctrl_port"`
					TorCtrlPass   string `json:"tor_ctrl_pass"`
					Persist       *bool  `json:"persist"`
				}
				if err := readBody(r, &in); err != nil {
					writeErr(w, err)
					return
				}
				a.mu.Lock()
				if in.Persist != nil {
					a.cfg.Persist = *in.Persist
				}
				if in.RouterHost != a.cfg.RouterHost || in.RouterUser != a.cfg.RouterUser || in.RouterPass != "" {
					a.cfg.RouterAuth = "" // volver a detectar el método de cifrado
				}
				a.cfg.RouterHost = strings.TrimSpace(in.RouterHost)
				a.cfg.RouterUser = strings.TrimSpace(in.RouterUser)
				a.cfg.PiholeURL = strings.TrimRight(strings.TrimSpace(in.PiholeURL), "/")
				a.cfg.PiholeURL = strings.TrimSuffix(a.cfg.PiholeURL, "/admin")
				a.cfg.ContractedMbs = in.ContractedMbs
				a.cfg.WgURL = strings.TrimRight(strings.TrimSpace(in.WgURL), "/")
				a.cfg.TorHost = strings.TrimSpace(in.TorHost)
				a.cfg.TorSocksPort = in.TorSocksPort
				a.cfg.TorCtrlPort = in.TorCtrlPort
				if in.TorCtrlPass != "" {
					a.cfg.TorCtrlPass, _ = protect(in.TorCtrlPass)
				}
				if in.RouterPass != "" {
					a.cfg.RouterPass, _ = protect(in.RouterPass)
				}
				if in.PiholePass != "" {
					a.cfg.PiholePass, _ = protect(in.PiholePass)
				}
				err := a.saveConfig()
				a.rebuildClients()
				a.mu.Unlock()
				if err != nil {
					writeErr(w, err)
					return
				}
			}
			a.mu.Lock()
			c := a.cfg
			a.mu.Unlock()
			writeJSON(w, map[string]any{
				"router_host": c.RouterHost, "router_user": c.RouterUser, "router_auth": c.RouterAuth,
				"has_router_pass": c.RouterPass != "", "pihole_url": c.PiholeURL,
				"has_pihole_pass": c.PiholePass != "", "contracted_mbps": c.ContractedMbs,
				"wg_url": c.WgURL, "tor_host": c.TorHost, "tor_socks_port": c.TorSocksPort,
				"tor_ctrl_port": c.TorCtrlPort, "has_tor_pass": c.TorCtrlPass != "",
				"persist": c.Persist, "config_path": a.cfgPath,
			})
		}))

		mux.HandleFunc("/api/tailscale/status", a.guard(func(w http.ResponseWriter, r *http.Request) {
			st, err := tailscaleStatus()
			if err != nil {
				writeErr(w, err)
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_, _ = w.Write(st)
		}))

		mux.HandleFunc("/api/tor/check", a.guard(func(w http.ResponseWriter, r *http.Request) {
			res, err := a.TorCheck()
			if err != nil {
				writeErr(w, err)
				return
			}
			writeJSON(w, res)
		}))
		mux.HandleFunc("/api/tor/control", a.guard(func(w http.ResponseWriter, r *http.Request) {
			res, err := a.TorControl()
			if err != nil {
				writeErr(w, err)
				return
			}
			writeJSON(w, res)
		}))

		// ----- Router -----
		mux.HandleFunc("/api/router/get", a.guard(func(w http.ResponseWriter, r *http.Request) {
			var in struct {
				XPaths []string `json:"xpaths"`
			}
			if err := readBody(r, &in); err != nil {
				writeErr(w, err)
				return
			}
			rt, _ := a.clients()
			vals, errs := rt.GetValues(in.XPaths)
			out := map[string]any{"values": vals, "errors": errs}
			writeJSON(w, out)
		}))
		mux.HandleFunc("/api/router/set", a.guard(func(w http.ResponseWriter, r *http.Request) {
			var in struct {
				XPath string `json:"xpath"`
				Value string `json:"value"`
			}
			if err := readBody(r, &in); err != nil {
				writeErr(w, err)
				return
			}
			rt, _ := a.clients()
			if err := rt.SetValue(in.XPath, in.Value); err != nil {
				writeErr(w, err)
				return
			}
			writeJSON(w, map[string]bool{"ok": true})
		}))
		mux.HandleFunc("/api/router/setmany", a.guard(func(w http.ResponseWriter, r *http.Request) {
			var in struct {
				Items [][2]string `json:"items"`
			}
			if err := readBody(r, &in); err != nil {
				writeErr(w, err)
				return
			}
			rt, _ := a.clients()
			if err := rt.SetValues(in.Items); err != nil {
				writeErr(w, err)
				return
			}
			writeJSON(w, map[string]bool{"ok": true})
		}))
		mux.HandleFunc("/api/router/addchild", a.guard(func(w http.ResponseWriter, r *http.Request) {
			var in struct {
				XPath string          `json:"xpath"`
				Value json.RawMessage `json:"value"`
			}
			if err := readBody(r, &in); err != nil {
				writeErr(w, err)
				return
			}
			rt, _ := a.clients()
			if err := rt.AddChild(in.XPath, in.Value); err != nil {
				writeErr(w, err)
				return
			}
			writeJSON(w, map[string]bool{"ok": true})
		}))
		mux.HandleFunc("/api/router/delchild", a.guard(func(w http.ResponseWriter, r *http.Request) {
			var in struct {
				XPath string `json:"xpath"`
			}
			if err := readBody(r, &in); err != nil {
				writeErr(w, err)
				return
			}
			rt, _ := a.clients()
			if err := rt.DeleteChild(in.XPath); err != nil {
				writeErr(w, err)
				return
			}
			writeJSON(w, map[string]bool{"ok": true})
		}))
		mux.HandleFunc("/api/router/reboot", a.guard(func(w http.ResponseWriter, r *http.Request) {
			rt, _ := a.clients()
			if err := rt.Reboot(); err != nil {
				writeErr(w, err)
				return
			}
			writeJSON(w, map[string]bool{"ok": true})
		}))
		mux.HandleFunc("/api/router/speedtest", a.guard(func(w http.ResponseWriter, r *http.Request) {
			rt, _ := a.clients()
			if err := rt.SpeedTest(); err != nil {
				writeErr(w, err)
				return
			}
			writeJSON(w, map[string]bool{"ok": true})
		}))
		mux.HandleFunc("/api/router/login", a.guard(func(w http.ResponseWriter, r *http.Request) {
			rt, _ := a.clients()
			if err := rt.Login(); err != nil {
				writeErr(w, err)
				return
			}
			writeJSON(w, map[string]any{"ok": true, "method": rt.Method})
		}))

		// ----- Pi-hole -----
		mux.HandleFunc("/api/pihole", a.guard(func(w http.ResponseWriter, r *http.Request) {
			var in struct {
				Method string          `json:"method"`
				Path   string          `json:"path"`
				Body   json.RawMessage `json:"body"`
			}
			if err := readBody(r, &in); err != nil {
				writeErr(w, err)
				return
			}
			_, ph := a.clients()
			res, err := ph.Call(in.Method, in.Path, in.Body)
			if err != nil {
				writeErr(w, err)
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_, _ = w.Write(res)
		}))
		mux.HandleFunc("/api/pihole/info", a.guard(func(w http.ResponseWriter, r *http.Request) {
			_, ph := a.clients()
			if err := ph.Ensure(); err != nil {
				writeErr(w, err)
				return
			}
			writeJSON(w, map[string]any{"version": ph.Version})
		}))

		// ----- Diagnóstico -----
		mux.HandleFunc("/api/diag/start", a.guard(func(w http.ResponseWriter, r *http.Request) {
			var in struct {
				Speed bool `json:"speed"`
			}
			_ = readBody(r, &in)
			a.mu.Lock()
			if a.diag != nil && a.diag.Running() {
				a.mu.Unlock()
				writeErr(w, errors.New("ya hay un diagnóstico en marcha"))
				return
			}
			rt, ph := a.router, a.pihole
			job := NewDiagJob(rt, ph, a.cfg, in.Speed)
			a.diag = job
			a.mu.Unlock()
			go job.Run()
			writeJSON(w, map[string]bool{"ok": true})
		}))
		mux.HandleFunc("/api/diag/status", a.guard(func(w http.ResponseWriter, r *http.Request) {
			a.mu.Lock()
			job := a.diag
			a.mu.Unlock()
			if job == nil {
				writeJSON(w, map[string]any{"state": "idle"})
				return
			}
			writeJSON(w, job.Snapshot())
		}))
	} // --- fin rutas Hub (segundo bloque) ---

	if role == "health" || role == "all" {
		a.healthRoutes(mux)   // módulo Draco Health (/api/health/*)
		a.scheduleRoutes(mux) // tareas programadas (/api/health/schedule)
	}
	if role == "audit" || role == "all" {
		a.auditRoutes(mux) // módulo Draco Audit (/api/audit/*)
	}
	if role == "feed" || role == "all" {
		a.feedRoutes(mux) // módulo Draco Feed (/api/feed/*)
	}
	if role == "homelab" || role == "all" {
		a.homelabRoutes(mux) // módulo Draco Homelab (/api/homelab/*)
	}
	if role == "launcher" || role == "all" {
		a.launcherRoutes(mux) // descubrimiento y arranque de módulos
	}
	return mux
}

// exit cierra la sesión del router/Pi-hole, cierra la ventana de Edge del panel y termina.
func (a *App) exit() {
	a.shutdown()
	a.killChildren() // si es el launcher, mata los procesos de los módulos que arrancó
	if a.role == "launcher" {
		closeAllDracoWindows() // cierra TODAS las ventanas: no queda nada en la barra de tareas
	} else {
		closeAppWindows(a.winKey) // un módulo solo cierra su propia ventana
	}
	os.Exit(0)
}

// killChildren mata los procesos de módulo lanzados por el launcher.
func (a *App) killChildren() {
	a.mu.Lock()
	ch := a.children
	a.children = map[string]*os.Process{}
	a.mu.Unlock()
	for _, p := range ch {
		if p != nil {
			_ = p.Kill()
		}
	}
}

func (a *App) shutdown() {
	rt, ph := a.clients()
	if rt != nil {
		rt.Logout()
	}
	if ph != nil {
		ph.Logout()
	}
}

// defaultPort devuelve el puerto por defecto de cada rol.
func defaultPort(role string) int {
	switch role {
	case "hub":
		return 8790
	case "health":
		return 8791
	default:
		return 8787 // launcher
	}
}

func main() {
	noBrowser := flag.Bool("nobrowser", false, "no abrir ventana ni cerrarse al cerrarla (para pruebas)")
	serve := flag.String("serve", "", "rol del proceso: launcher (por defecto), hub o health")
	managed := flag.Bool("managed", false, "lanzado por el launcher: no abre su propia ventana (lo hace el launcher)")
	portFlag := flag.Int("port", 0, "puerto local; 0 = puerto por defecto del rol")
	runTask := flag.String("run", "", "ejecuta una tarea y sale: clean | defender (para el Programador de Windows)")
	flag.Parse()

	// Modo tarea programada: ejecuta y termina, sin abrir servidor ni ventana.
	if *runTask != "" {
		switch *runTask {
		case "clean":
			runCleanTask()
		case "defender":
			runDefenderTask()
		}
		return
	}

	role := *serve
	if role != "hub" && role != "health" && role != "launcher" {
		role = "all" // normal: un solo proceso con todos los módulos, en una sola ventana
	}
	port := *portFlag
	if port == 0 {
		port = defaultPort(role)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	exe, _ := os.Executable()

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		c := &http.Client{Timeout: 2 * time.Second}
		same := false
		if resp, e := c.Get("http://" + addr + "/__instance"); e == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			same = resp.StatusCode == 200 && strings.TrimSpace(string(b)) == appBuild
		}
		if same {
			// La misma versión ya está abierta: abre otra ventana.
			if openAppWindow("http://"+addr+"/", strconv.Itoa(port)) == nil {
				openBrowser("http://" + addr + "/")
			}
			return
		}
		// Hay una versión distinta (antigua) abierta: se cierra y arranca esta.
		req, _ := http.NewRequest("POST", "http://"+addr+"/__takeover", nil)
		req.Header.Set("X-Takeover", "1")
		if resp, e := c.Do(req); e == nil {
			resp.Body.Close()
		}
		for i := 0; i < 15 && err != nil; i++ {
			if i == 5 {
				killOtherInstances()
			}
			time.Sleep(400 * time.Millisecond)
			ln, err = net.Listen("tcp", addr)
		}
		if err != nil {
			log.Fatalf("el puerto %d está ocupado por otro programa", port)
		}
	}

	tok := make([]byte, 16)
	_, _ = rand.Read(tok)
	app := &App{cfgPath: configPath(), token: hex.EncodeToString(tok),
		role: role, addr: addr, winKey: strconv.Itoa(port), exePath: exe, children: map[string]*os.Process{}}
	app.loadConfig()

	selfOpen := !*noBrowser && !*managed
	watchdog := !*noBrowser
	if selfOpen {
		go func() {
			time.Sleep(300 * time.Millisecond)
			url := "http://" + addr + "/"
			win := openAppWindow(url, strconv.Itoa(port))
			if win == nil {
				openBrowser(url)
				return
			}
			start := time.Now()
			_ = win.Wait()
			if time.Since(start) > 5*time.Second {
				app.exit()
			}
		}()
	}
	if watchdog {
		// Red de seguridad por si no llega la señal de cierre de la ventana (umbral amplio
		// para no confundir una ventana minimizada con un cierre).
		go func() {
			start := time.Now()
			for range time.Tick(15 * time.Second) {
				app.mu.Lock()
				lp := app.lastPing
				app.mu.Unlock()
				if lp.IsZero() && time.Since(start) < 3*time.Minute {
					continue
				}
				if !lp.IsZero() && time.Since(lp) > 5*time.Minute {
					app.exit()
				}
			}
		}()
	}

	if role == "hub" || role == "all" {
		app.startPiholeProxy()
		// Mantiene viva la sesión con el router para que el primer clic tras un rato de
		// inactividad no tenga que volver a hacer el login (lo que más tarda).
		go func() {
			for range time.Tick(100 * time.Second) {
				rt, _ := app.clients()
				if rt != nil && rt.Pass != "" && rt.IsLoggedIn() {
					rt.GetValues([]string{"Device/DeviceInfo/UpTime"})
				}
			}
		}()
	}

	fmt.Printf("Draco [%s] escuchando en http://%s\n", role, addr)
	srv := &http.Server{Handler: app.routes(role), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.Serve(ln))
}
