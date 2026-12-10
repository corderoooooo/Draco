// Draco Audit — auditoría DEFENSIVA de la red propia: descubre dispositivos y sus puertos
// abiertos, identifica el servicio y marca los riesgos con recomendaciones.
// NO explota fallos, ni craquea contraseñas, ni intercepta tráfico. Solo detecta y aconseja.
package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Puertos comunes a comprobar (escaneo TCP connect, no intrusivo).
var auditPorts = map[int]string{
	21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
	111: "RPCbind", 135: "RPC", 139: "NetBIOS", 143: "IMAP", 389: "LDAP", 443: "HTTPS",
	445: "SMB", 465: "SMTPS", 554: "RTSP", 587: "SMTP", 631: "IPP", 993: "IMAPS", 995: "POP3S",
	1433: "MSSQL", 1723: "PPTP", 2323: "Telnet", 3000: "HTTP", 3306: "MySQL", 3389: "RDP",
	5000: "HTTP", 5060: "SIP", 5357: "WSD", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
	7547: "TR-069", 8006: "Proxmox", 8080: "HTTP", 8081: "HTTP", 8123: "Home Assistant",
	8443: "HTTPS", 8888: "HTTP", 9000: "HTTP", 9100: "Impresora", 32400: "Plex", 37777: "Cámara",
	49152: "UPnP",
}

func riskFor(port int, service string) (level, note string) {
	switch port {
	case 23, 2323:
		return "alta", "Telnet envía todo sin cifrar (contraseñas incluidas). Desactívalo y usa SSH."
	case 5900:
		return "alta", "VNC suele ir sin cifrar. Protégelo con contraseña y accede solo por túnel (VPN/SSH)."
	case 6379:
		return "alta", "Redis a menudo viene sin contraseña. No lo expongas en la red; limítalo a localhost."
	case 21:
		return "media", "FTP va sin cifrar. Usa SFTP o FTPS en su lugar."
	case 135, 139, 445:
		return "media", "Compartición de Windows expuesta. Desactiva SMBv1 y limita quién puede acceder."
	case 3389:
		return "media", "Escritorio remoto (RDP) accesible. Usa contraseña fuerte + NLA, o ciérralo si no lo usas."
	case 1433, 3306, 5432:
		return "media", "Base de datos accesible desde la red. Limítala a localhost o a IPs concretas."
	case 1723:
		return "media", "PPTP es una VPN obsoleta e insegura. Usa WireGuard/Tailscale."
	case 7547:
		return "baja", "Gestión remota del operador (TR-069). Es normal en el router; vigílalo si no lo esperas."
	case 9100:
		return "baja", "Impresora en red. Evita exponerla a Internet."
	case 554, 37777:
		return "baja", "Cámara/vídeo. Cambia la contraseña por defecto y no la expongas fuera de casa."
	case 1900, 49152, 5357:
		return "baja", "Descubrimiento/UPnP. Si no lo usas, desactívalo en el router."
	case 22:
		return "info", "SSH. Mejor con claves y deshabilitando el login por contraseña."
	case 80, 443, 3000, 5000, 8006, 8080, 8081, 8123, 8443, 8888, 9000, 32400, 631:
		return "info", "Panel/servicio web. Usa HTTPS y una contraseña fuerte."
	}
	return "info", service + " abierto."
}

type CVE struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Desc     string `json:"desc"`
	Severity string `json:"severity"`
	URL      string `json:"url"`
}

// cvesForPort: CVE asociadas al servicio. Cuando hay banner con la versión, se afina
// (p. ej. solo marca el backdoor de vsftpd si la versión es la 2.3.4). Draco no explota nada.
func cvesForPort(port int, banner string) []CVE {
	b := strings.ToLower(banner)
	switch port {
	case 139, 445:
		return []CVE{
			{"CVE-2017-0144", "EternalBlue", "Ejecución remota de código en SMBv1; lo usó el ransomware WannaCry. Afecta a Windows sin el parche MS17-010.", "Crítica (8.8)", "https://nvd.nist.gov/vuln/detail/CVE-2017-0144"},
			{"CVE-2020-0796", "SMBGhost", "Ejecución remota de código en SMBv3 (Windows 10 / Server 1903-1909).", "Crítica (10.0)", "https://nvd.nist.gov/vuln/detail/CVE-2020-0796"},
		}
	case 3389:
		return []CVE{
			{"CVE-2019-0708", "BlueKeep", "Ejecución remota de código en Escritorio remoto (RDP) sin autenticación. Windows 7/XP/Server 2008.", "Crítica (9.8)", "https://nvd.nist.gov/vuln/detail/CVE-2019-0708"},
		}
	case 1900, 5357, 49152:
		return []CVE{
			{"CVE-2020-12695", "CallStranger", "Fallo en UPnP (SUBSCRIBE) que permite filtrar datos de la red y amplificar ataques DDoS.", "Alta", "https://nvd.nist.gov/vuln/detail/CVE-2020-12695"},
		}
	case 21:
		if strings.Contains(b, "vsftpd") && strings.Contains(b, "2.3.4") {
			return []CVE{{"CVE-2011-2523", "vsftpd 2.3.4 backdoor", "Esta versión de vsftpd lleva una puerta trasera que abre un shell en el puerto 6200. Actualiza vsftpd de inmediato.", "Crítica (9.8)", "https://nvd.nist.gov/vuln/detail/CVE-2011-2523"}}
		}
	case 5900:
		return []CVE{{"CVE-2006-2369", "RealVNC 4.1.1 — bypass de autenticación", "Si el servidor es RealVNC 4.1.1, se puede entrar sin contraseña. Comprueba la versión y actualiza; usa siempre contraseña.", "Alta", "https://nvd.nist.gov/vuln/detail/CVE-2006-2369"}}
	}
	return nil
}

var httpPorts = map[int]bool{80: true, 3000: true, 5000: true, 8006: true, 8080: true, 8081: true, 8123: true, 8888: true, 9000: true, 32400: true, 631: true}

// grabBanner lee lo que anuncia el servicio (versión), sin enviar comandos de ataque.
func grabBanner(ip string, port int) string {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, itoa(port)), 700*time.Millisecond)
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(900 * time.Millisecond))
	if httpPorts[port] {
		fmt.Fprintf(conn, "HEAD / HTTP/1.0\r\nHost: %s\r\nUser-Agent: DracoAudit\r\n\r\n", ip)
	}
	buf := make([]byte, 600)
	n, _ := conn.Read(buf)
	if n <= 0 {
		return ""
	}
	raw := string(buf[:n])
	if httpPorts[port] {
		for _, line := range strings.Split(raw, "\n") {
			if strings.HasPrefix(strings.ToLower(line), "server:") {
				return cleanBanner(line[len("server:"):])
			}
		}
		return ""
	}
	return cleanBanner(raw)
}

func cleanBanner(s string) string {
	var out []rune
	for _, r := range s {
		if r >= 32 && r < 127 {
			out = append(out, r)
		} else if r == '\n' || r == '\r' || r == '\t' {
			out = append(out, ' ')
		}
	}
	res := strings.TrimSpace(strings.Join(strings.Fields(string(out)), " "))
	if len(res) > 120 {
		res = res[:120] + "…"
	}
	return res
}

type AuditPort struct {
	Port    int    `json:"port"`
	Service string `json:"service"`
	Risk    string `json:"risk"`
	Note    string `json:"note"`
	Banner  string `json:"banner"`
	CVEs    []CVE  `json:"cves"`
}
type AuditHost struct {
	IP    string      `json:"ip"`
	MAC   string      `json:"mac"`
	Host  string      `json:"host"`
	Self  bool        `json:"self"`
	Ports []AuditPort `json:"ports"`
}

type AuditChanges struct {
	FirstRun   bool             `json:"first_run"`
	NewDevices []map[string]any `json:"new_devices"`
	NewPorts   []map[string]any `json:"new_ports"`
}

type auditJob struct {
	mu      sync.Mutex
	running bool
	done    bool
	started time.Time
	total   int
	scanned int
	hosts   []AuditHost
	summary map[string]int
	changes AuditChanges
}

var auditState auditJob

// ---- Historial: compara con el análisis anterior ----

type snapHost struct {
	MAC   string `json:"mac"`
	Host  string `json:"host"`
	Ports []int  `json:"ports"`
}

func auditSnapPath() string { return filepath.Join(filepath.Dir(configPath()), "audit-last.json") }

func loadAuditSnap() map[string]snapHost {
	m := map[string]snapHost{}
	if b, err := os.ReadFile(auditSnapPath()); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}
func saveAuditSnap(hosts []AuditHost) {
	m := map[string]snapHost{}
	for _, h := range hosts {
		ports := []int{}
		for _, p := range h.Ports {
			ports = append(ports, p.Port)
		}
		m[h.IP] = snapHost{MAC: h.MAC, Host: h.Host, Ports: ports}
	}
	if b, err := json.Marshal(m); err == nil {
		_ = os.MkdirAll(filepath.Dir(auditSnapPath()), 0o755)
		_ = os.WriteFile(auditSnapPath(), b, 0o644)
	}
}

// ---- Historial de informes ----

type auditReport struct {
	TS      int64          `json:"ts"`
	Hosts   []AuditHost    `json:"hosts"`
	Summary map[string]int `json:"summary"`
	Changes AuditChanges   `json:"changes"`
}

func auditHistPath() string { return filepath.Join(filepath.Dir(configPath()), "audit-history.json") }

func loadAuditHistory() []auditReport {
	var h []auditReport
	if b, err := os.ReadFile(auditHistPath()); err == nil {
		_ = json.Unmarshal(b, &h)
	}
	return h
}

func appendAuditHistory(r auditReport) {
	h := append([]auditReport{r}, loadAuditHistory()...)
	if len(h) > 20 {
		h = h[:20]
	}
	if b, err := json.Marshal(h); err == nil {
		_ = os.MkdirAll(filepath.Dir(auditHistPath()), 0o755)
		_ = os.WriteFile(auditHistPath(), b, 0o644)
	}
}

func computeChanges(hosts []AuditHost) AuditChanges {
	prev := loadAuditSnap()
	ch := AuditChanges{}
	if len(prev) == 0 {
		ch.FirstRun = true
		return ch
	}
	for _, h := range hosts {
		p, existed := prev[h.IP]
		if !existed {
			ch.NewDevices = append(ch.NewDevices, map[string]any{"ip": h.IP, "mac": h.MAC, "host": h.Host})
			continue
		}
		had := map[int]bool{}
		for _, pp := range p.Ports {
			had[pp] = true
		}
		for _, port := range h.Ports {
			if !had[port.Port] {
				ch.NewPorts = append(ch.NewPorts, map[string]any{"ip": h.IP, "host": h.Host, "port": port.Port, "service": port.Service})
			}
		}
	}
	return ch
}

func scanPorts(ip string) []AuditPort {
	ports := make([]int, 0, len(auditPorts))
	for p := range auditPorts {
		ports = append(ports, p)
	}
	var mu sync.Mutex
	var open []AuditPort
	sem := make(chan struct{}, 40)
	var wg sync.WaitGroup
	for _, p := range ports {
		wg.Add(1)
		sem <- struct{}{}
		go func(p int) {
			defer wg.Done()
			defer func() { <-sem }()
			conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, itoa(p)), 500*time.Millisecond)
			if err != nil {
				return
			}
			conn.Close()
			svc := auditPorts[p]
			lvl, note := riskFor(p, svc)
			banner := grabBanner(ip, p)
			mu.Lock()
			open = append(open, AuditPort{Port: p, Service: svc, Risk: lvl, Note: note, Banner: banner, CVEs: cvesForPort(p, banner)})
			mu.Unlock()
		}(p)
	}
	wg.Wait()
	sort.Slice(open, func(i, j int) bool { return open[i].Port < open[j].Port })
	return open
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	b := [6]byte{}
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func startAudit() {
	auditState.mu.Lock()
	if auditState.running {
		auditState.mu.Unlock()
		return
	}
	auditState.running = true
	auditState.done = false
	auditState.started = time.Now()
	auditState.hosts = nil
	auditState.scanned = 0
	auditState.total = 0
	auditState.summary = map[string]int{"alta": 0, "media": 0, "baja": 0, "info": 0}
	auditState.changes = AuditChanges{}
	auditState.mu.Unlock()

	go func() {
		devs := scanLAN()
		auditState.mu.Lock()
		auditState.total = len(devs)
		auditState.mu.Unlock()
		for _, d := range devs {
			ports := scanPorts(d.IP)
			h := AuditHost{IP: d.IP, MAC: d.MAC, Host: d.Host, Self: d.Self, Ports: ports}
			auditState.mu.Lock()
			auditState.hosts = append(auditState.hosts, h)
			auditState.scanned++
			for _, p := range ports {
				auditState.summary[p.Risk]++
			}
			auditState.mu.Unlock()
		}
		auditState.mu.Lock()
		// ordena: primero los que tienen más riesgo
		sort.Slice(auditState.hosts, func(i, j int) bool {
			return riskScore(auditState.hosts[i]) > riskScore(auditState.hosts[j])
		})
		hostsCopy := auditState.hosts
		auditState.mu.Unlock()
		// compara con el análisis anterior y guarda el nuevo
		changes := computeChanges(hostsCopy)
		saveAuditSnap(hostsCopy)
		auditState.mu.Lock()
		summ := auditState.summary
		auditState.changes = changes
		auditState.running = false
		auditState.done = true
		auditState.mu.Unlock()
		appendAuditHistory(auditReport{TS: time.Now().Unix(), Hosts: hostsCopy, Summary: summ, Changes: changes})
	}()
}

func riskScore(h AuditHost) int {
	s := 0
	for _, p := range h.Ports {
		switch p.Risk {
		case "alta":
			s += 100
		case "media":
			s += 10
		case "baja":
			s += 2
		default:
			s++
		}
	}
	return s
}

func (a *App) auditRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/audit/start", a.guard(func(w http.ResponseWriter, r *http.Request) {
		startAudit()
		writeJSON(w, map[string]any{"ok": true})
	}))
	mux.HandleFunc("/api/audit/history", a.guard(func(w http.ResponseWriter, r *http.Request) {
		h := loadAuditHistory()
		list := make([]map[string]any, 0, len(h))
		for _, rep := range h {
			list = append(list, map[string]any{"ts": rep.TS, "devices": len(rep.Hosts), "summary": rep.Summary})
		}
		writeJSON(w, map[string]any{"history": list})
	}))
	mux.HandleFunc("/api/audit/history/item", a.guard(func(w http.ResponseWriter, r *http.Request) {
		ts := r.URL.Query().Get("ts")
		for _, rep := range loadAuditHistory() {
			if fmt.Sprintf("%d", rep.TS) == ts {
				writeJSON(w, map[string]any{"done": true, "hosts": rep.Hosts, "summary": rep.Summary, "changes": rep.Changes})
				return
			}
		}
		writeErrS(w, "informe no encontrado")
	}))
	mux.HandleFunc("/api/audit/status", a.guard(func(w http.ResponseWriter, r *http.Request) {
		auditState.mu.Lock()
		defer auditState.mu.Unlock()
		writeJSON(w, map[string]any{
			"running": auditState.running, "done": auditState.done,
			"total": auditState.total, "scanned": auditState.scanned,
			"hosts": auditState.hosts, "summary": auditState.summary,
			"changes": auditState.changes,
			"elapsed": int(time.Since(auditState.started).Seconds()),
		})
	}))
}
