//go:build windows

package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

func platformName() string { return "windows" }

func hiddenCmd(name string, args ...string) *exec.Cmd {
	c := exec.Command(name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	return c
}

func openBrowser(url string) {
	_ = hiddenCmd("rundll32", "url.dll,FileProtocolHandler", url).Start()
}

// ---------- DPAPI: cifra las contraseñas con tu usuario de Windows ----------

type dataBlob struct {
	cbData uint32
	pbData *byte
}

var (
	crypt32                = syscall.NewLazyDLL("crypt32.dll")
	kernel32               = syscall.NewLazyDLL("kernel32.dll")
	procCryptProtectData   = crypt32.NewProc("CryptProtectData")
	procCryptUnprotectData = crypt32.NewProc("CryptUnprotectData")
	procLocalFree          = kernel32.NewProc("LocalFree")
)

func blobOf(b []byte) *dataBlob {
	if len(b) == 0 {
		return &dataBlob{}
	}
	return &dataBlob{cbData: uint32(len(b)), pbData: &b[0]}
}

func (b *dataBlob) bytes() []byte {
	out := make([]byte, b.cbData)
	copy(out, unsafe.Slice(b.pbData, b.cbData))
	return out
}

func protect(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	var out dataBlob
	r, _, err := procCryptProtectData.Call(uintptr(unsafe.Pointer(blobOf([]byte(s)))), 0, 0, 0, 0, 1, uintptr(unsafe.Pointer(&out)))
	if r == 0 {
		return "", err
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	return "dpapi:" + base64.StdEncoding.EncodeToString(out.bytes()), nil
}

func unprotect(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	if !strings.HasPrefix(s, "dpapi:") {
		return "", errors.New("formato desconocido")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, "dpapi:"))
	if err != nil {
		return "", err
	}
	var out dataBlob
	r, _, e := procCryptUnprotectData.Call(uintptr(unsafe.Pointer(blobOf(raw))), 0, 0, 0, 0, 1, uintptr(unsafe.Pointer(&out)))
	if r == 0 {
		return "", e
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	return string(out.bytes()), nil
}

// ---------- Ping ICMP nativo (no necesita permisos de administrador) ----------

var (
	iphlpapi            = syscall.NewLazyDLL("iphlpapi.dll")
	procIcmpCreateFile  = iphlpapi.NewProc("IcmpCreateFile")
	procIcmpSendEcho    = iphlpapi.NewProc("IcmpSendEcho")
	procIcmpCloseHandle = iphlpapi.NewProc("IcmpCloseHandle")
)

type ipOptionInfo struct {
	Ttl         uint8
	Tos         uint8
	Flags       uint8
	OptionsSize uint8
	OptionsData uintptr
}

type icmpEchoReply struct {
	Address       uint32
	Status        uint32
	RoundTripTime uint32
	DataSize      uint16
	Reserved      uint16
	Data          uintptr
	Options       ipOptionInfo
}

func pingHost(host string, size int, df bool, timeoutMs int) (float64, bool, error) {
	ip := net.ParseIP(host)
	if ip == nil {
		ips, err := net.LookupIP(host)
		if err != nil || len(ips) == 0 {
			return 0, false, errors.New("no se puede resolver " + host)
		}
		ip = ips[0]
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return 0, false, errors.New("solo IPv4")
	}
	h, _, err := procIcmpCreateFile.Call()
	if h == 0 || h == ^uintptr(0) {
		return 0, false, err
	}
	defer procIcmpCloseHandle.Call(h)

	data := make([]byte, size)
	for i := range data {
		data[i] = byte('a' + i%23)
	}
	opts := ipOptionInfo{Ttl: 128}
	if df {
		opts.Flags = 0x02
	}
	replySize := int(unsafe.Sizeof(icmpEchoReply{})) + size + 8 + 64
	reply := make([]byte, replySize)
	addr := uint32(ip4[0]) | uint32(ip4[1])<<8 | uint32(ip4[2])<<16 | uint32(ip4[3])<<24
	var dp uintptr
	if size > 0 {
		dp = uintptr(unsafe.Pointer(&data[0]))
	}
	start := time.Now()
	n, _, _ := procIcmpSendEcho.Call(h, uintptr(addr), dp, uintptr(size),
		uintptr(unsafe.Pointer(&opts)), uintptr(unsafe.Pointer(&reply[0])), uintptr(replySize), uintptr(timeoutMs))
	el := float64(time.Since(start).Microseconds()) / 1000
	if n == 0 {
		return 0, false, errors.New("sin respuesta")
	}
	r := (*icmpEchoReply)(unsafe.Pointer(&reply[0]))
	if r.Status != 0 {
		return 0, false, errors.New("ICMP estado " + strconv.Itoa(int(r.Status)))
	}
	rtt := float64(r.RoundTripTime)
	if rtt == 0 && el < 1 { // resolución sub-milisegundo con el reloj local
		rtt = el
	}
	return rtt, true, nil
}

// ---------- Programador de tareas de Windows (schtasks) ----------

func registerSchedTask(name, exe, args, sc string, every int) error {
	tr := "\"" + exe + "\" " + args
	a := []string{"/Create", "/F", "/TN", name, "/TR", tr, "/SC", sc}
	if every > 0 {
		a = append(a, "/MO", fmt.Sprintf("%d", every))
	}
	if sc == "DAILY" {
		a = append(a, "/ST", "03:30")
	}
	out, err := hiddenCmd("schtasks", a...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func removeSchedTask(name string) error {
	return hiddenCmd("schtasks", "/Delete", "/F", "/TN", name).Run()
}

// ---------- Tabla ARP (vecinos IPv4) vía PowerShell, independiente del idioma ----------

const psNeighbors = `[Console]::OutputEncoding=[Text.Encoding]::UTF8
$r = @(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue |
  Where-Object { $_.State -ne 'Unreachable' -and $_.State -ne 'Incomplete' -and $_.LinkLayerAddress } |
  ForEach-Object { [pscustomobject]@{ ip=[string]$_.IPAddress; mac=[string]$_.LinkLayerAddress } })
ConvertTo-Json -InputObject $r -Depth 3 -Compress`

func arpTable() map[string]string {
	out := map[string]string{}
	b, err := hiddenCmd("powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", psNeighbors).Output()
	if err == nil {
		s := strings.TrimPrefix(strings.TrimSpace(string(b)), "\xef\xbb\xbf")
		var raw []struct{ IP, MAC string }
		if json.Unmarshal([]byte(s), &raw) == nil {
			for _, e := range raw {
				if e.IP != "" && e.MAC != "" {
					out[e.IP] = e.MAC
				}
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	// Reserva: salida de "arp -a".
	if b, err := hiddenCmd("arp", "-a").Output(); err == nil {
		re := regexp.MustCompile(`(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2})`)
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			out[m[1]] = m[2]
		}
	}
	return out
}

// ---------- Adaptadores (PowerShell → JSON, independiente del idioma) ----------

const psAdapters = `[Console]::OutputEncoding=[Text.Encoding]::UTF8
$r = @(Get-NetIPConfiguration | Where-Object { $_.NetAdapter.Status -eq 'Up' } | ForEach-Object {
  [pscustomobject]@{
    alias = [string]$_.InterfaceAlias
    desc = [string]$_.InterfaceDescription
    ipv4 = (@($_.IPv4Address | ForEach-Object { $_.IPAddress }) -join ',')
    ipv6 = (@($_.IPv6Address | ForEach-Object { $_.IPAddress }) -join ',')
    gateway = (@($_.IPv4DefaultGateway | ForEach-Object { $_.NextHop }) -join ',')
    dns = (@($_.DNSServer | ForEach-Object { $_.ServerAddresses } | Where-Object { $_ }) -join ',')
    link_speed = [string]$_.NetAdapter.LinkSpeed
    media = [string]$_.NetAdapter.PhysicalMediaType
  }
})
ConvertTo-Json -InputObject $r -Depth 4 -Compress`

func localNetInfo() ([]Adapter, error) {
	out, err := hiddenCmd("powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", psAdapters).Output()
	if err != nil {
		return nil, errors.New("no se pudo leer la configuración de red (PowerShell)")
	}
	var raw []struct {
		Alias, Desc, Ipv4, Ipv6, Gateway, Dns, Media string
		LinkSpeed                                    string `json:"link_speed"`
	}
	s := strings.TrimSpace(string(out))
	s = strings.TrimPrefix(s, "\ufeff")
	if err := json.Unmarshal([]byte(s), &raw); err != nil {
		return nil, errors.New("salida de PowerShell no válida")
	}
	var res []Adapter
	for _, a := range raw {
		ad := Adapter{Alias: a.Alias, Desc: a.Desc, IPv4: a.Ipv4, IPv6: a.Ipv6, LinkSpeed: a.LinkSpeed, Media: a.Media}
		if gws := strings.Split(a.Gateway, ","); gws[0] != "" {
			ad.Gateway = gws[0]
		}
		for _, d := range strings.Split(a.Dns, ",") {
			if d = strings.TrimSpace(d); d != "" {
				ad.DNS = append(ad.DNS, d)
			}
		}
		lm := strings.ToLower(a.Media + " " + a.Alias + " " + a.Desc)
		ad.Wireless = strings.Contains(lm, "802.11") || strings.Contains(lm, "wireless") || strings.Contains(lm, "wi-fi") || strings.Contains(lm, "wlan")
		res = append(res, ad)
	}
	// Primero los que tienen puerta de enlace y no son virtuales.
	for i := 1; i < len(res); i++ {
		for k := i; k > 0 && score(res[k]) > score(res[k-1]); k-- {
			res[k], res[k-1] = res[k-1], res[k]
		}
	}
	return res, nil
}

func score(a Adapter) int {
	s := 0
	if a.Gateway != "" {
		s += 10
	}
	l := strings.ToLower(a.Desc + a.Alias)
	if strings.Contains(l, "virtual") || strings.Contains(l, "vethernet") || strings.Contains(l, "vpn") || strings.Contains(l, "tap-") || strings.Contains(l, "wintun") {
		s -= 5
	}
	return s
}

// ---------- Wi-Fi (netsh, en inglés o español) ----------

func netsh(args ...string) (string, error) {
	c := hiddenCmd("cmd")
	c.SysProcAttr.CmdLine = `cmd /d /c "chcp 65001 >nul && netsh ` + strings.Join(args, " ") + `"`
	out, err := c.Output()
	return string(out), err
}

var kvRe = regexp.MustCompile(`^\s*([^:]+?)\s*:\s*(.*?)\s*$`)
var numRe = regexp.MustCompile(`[\d.,]+`)

func keyIs(k string, opts ...string) bool {
	k = strings.ToLower(k)
	for _, o := range opts {
		if k == o || strings.HasPrefix(k, o) {
			return true
		}
	}
	return false
}

func firstNum(s string) float64 {
	m := numRe.FindString(s)
	f, _ := strconv.ParseFloat(strings.ReplaceAll(m, ",", "."), 64)
	return f
}

func bandFromChannel(ch int) string {
	if ch == 0 {
		return ""
	}
	if ch <= 14 {
		return "2.4 GHz"
	}
	return "5 GHz"
}

func wifiInfo() (*WifiInfo, error) {
	out, err := netsh("wlan", "show", "interfaces")
	if err != nil {
		return nil, err
	}
	wi := &WifiInfo{}
	for _, line := range strings.Split(out, "\n") {
		m := kvRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		k, v := strings.ToLower(m[1]), m[2]
		switch {
		case k == "ssid":
			wi.SSID = v
		case k == "bssid" || k == "ap bssid":
			wi.BSSID = v
		case keyIs(k, "state", "estado"):
			lv := strings.ToLower(v)
			wi.Connected = strings.Contains(lv, "connected") && !strings.Contains(lv, "disconnected") || lv == "conectado"
		case keyIs(k, "radio type", "tipo de radio"):
			wi.Radio = v
		case k == "band" || k == "banda":
			wi.Band = v
		case k == "channel" || k == "canal":
			wi.Channel = int(firstNum(v))
		case keyIs(k, "signal", "señal", "senal"):
			wi.Signal = int(firstNum(v))
		case keyIs(k, "receive rate", "velocidad de recepción", "velocidad de recepcion"):
			wi.RxMbps = firstNum(v)
		case keyIs(k, "transmit rate", "velocidad de transmisión", "velocidad de transmision"):
			wi.TxMbps = firstNum(v)
		}
	}
	if wi.Band == "" {
		wi.Band = bandFromChannel(wi.Channel)
	}
	if wi.SSID == "" {
		wi.Connected = false
	}
	return wi, nil
}

var ssidRe = regexp.MustCompile(`^SSID \d+\s*:\s*(.*)$`)
var bssidRe = regexp.MustCompile(`^\s*BSSID \d+\s*:\s*(.*)$`)

func wifiScan() ([]WifiNet, error) {
	out, err := netsh("wlan", "show", "networks", "mode=bssid")
	if err != nil {
		return nil, err
	}
	var nets []WifiNet
	ssid := ""
	var cur *WifiNet
	flush := func() {
		if cur != nil {
			if cur.Band == "" {
				cur.Band = bandFromChannel(cur.Channel)
			}
			nets = append(nets, *cur)
			cur = nil
		}
	}
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		if m := ssidRe.FindStringSubmatch(line); m != nil {
			flush()
			ssid = strings.TrimSpace(m[1])
			continue
		}
		if m := bssidRe.FindStringSubmatch(line); m != nil {
			flush()
			cur = &WifiNet{SSID: ssid, BSSID: strings.TrimSpace(m[1])}
			continue
		}
		if cur == nil {
			continue
		}
		m := kvRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		k, v := strings.ToLower(m[1]), m[2]
		switch {
		case keyIs(k, "signal", "señal", "senal"):
			cur.Signal = int(firstNum(v))
		case k == "channel" || k == "canal":
			cur.Channel = int(firstNum(v))
		case k == "band" || k == "banda":
			cur.Band = v
		}
	}
	flush()
	return nets, nil
}

// openAppWindow abre el panel en una ventana propia de Microsoft Edge (modo aplicación),
// sin pestañas ni barra de direcciones. Devuelve nil si Edge no está instalado.
func openAppWindow(url, key string) *exec.Cmd {
	var candidates []string
	for _, env := range []string{"ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"} {
		if base := os.Getenv(env); base != "" {
			candidates = append(candidates, filepath.Join(base, "Microsoft", "Edge", "Application", "msedge.exe"))
		}
	}
	if key == "" {
		key = "app"
	}
	// Perfil propio por módulo: así cada ventana es independiente y se puede cerrar sola.
	profile := filepath.Join(os.Getenv("LOCALAPPDATA"), "Draco", "ventana-"+key)
	for _, exe := range candidates {
		if _, err := os.Stat(exe); err != nil {
			continue
		}
		c := exec.Command(exe, "--app="+url, "--user-data-dir="+profile, "--window-size=1400,900",
			"--no-first-run", "--no-default-browser-check", "--disable-background-mode",
			"--disable-features=Translate,msEdgeStartupBoost", "--disable-extensions")
		if err := c.Start(); err != nil {
			continue
		}
		return c
	}
	return nil
}

// killOtherInstances cierra versiones antiguas del panel que no saben cerrarse solas.
func killOtherInstances() {
	self, err := os.Executable()
	if err != nil {
		return
	}
	name := filepath.Base(self)
	_ = hiddenCmd("taskkill", "/F", "/FI", "IMAGENAME eq "+name, "/FI", "PID ne "+strconv.Itoa(os.Getpid())).Run()
}

// closeAppWindows cierra los procesos de Edge que usan el perfil propio del panel
// (no toca el Edge normal del usuario).
func closeAppWindows(key string) {
	if key == "" {
		key = "app"
	}
	// Cierra solo la ventana de ESTE módulo (su perfil), no las de los demás ni el Edge normal.
	ps := `Get-CimInstance Win32_Process -Filter "Name='msedge.exe'" | Where-Object { $_.CommandLine -like '*Draco\ventana-` + key + `*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }`
	_ = hiddenCmd("powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps).Run()
}

// closeAllDracoWindows cierra TODAS las ventanas de Draco (cualquier módulo). La usa el
// launcher al salir, para no dejar ninguna ventana ni proceso en la barra de tareas.
func closeAllDracoWindows() {
	ps := `Get-CimInstance Win32_Process -Filter "Name='msedge.exe'" | Where-Object { $_.CommandLine -like '*Draco\ventana-*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }`
	_ = hiddenCmd("powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps).Run()
}

// tailscaleCmd localiza el ejecutable de Tailscale en Windows y prepara el comando sin ventana.
func tailscaleCmd(args ...string) *exec.Cmd {
	candidates := []string{
		filepath.Join(os.Getenv("ProgramFiles"), "Tailscale", "tailscale.exe"),
		filepath.Join(os.Getenv("ProgramData"), "chocolatey", "bin", "tailscale.exe"),
		"tailscale",
	}
	exe := "tailscale"
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			exe = c
			break
		}
	}
	return hiddenCmd(exe, args...)
}
