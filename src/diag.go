package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ---------- Tipos compartidos con el código de cada plataforma ----------

type Adapter struct {
	Alias     string   `json:"alias"`
	Desc      string   `json:"desc"`
	IPv4      string   `json:"ipv4"`
	IPv6      string   `json:"ipv6"`
	Gateway   string   `json:"gateway"`
	DNS       []string `json:"dns"`
	LinkSpeed string   `json:"link_speed"`
	Media     string   `json:"media"`
	Wireless  bool     `json:"wireless"`
}

type WifiInfo struct {
	Connected bool    `json:"connected"`
	SSID      string  `json:"ssid"`
	BSSID     string  `json:"bssid"`
	Radio     string  `json:"radio"`
	Band      string  `json:"band"`
	Channel   int     `json:"channel"`
	Signal    int     `json:"signal"`
	RxMbps    float64 `json:"rx_mbps"`
	TxMbps    float64 `json:"tx_mbps"`
	Raw       string  `json:"raw,omitempty"`
}

type WifiNet struct {
	SSID    string `json:"ssid"`
	BSSID   string `json:"bssid"`
	Signal  int    `json:"signal"`
	Channel int    `json:"channel"`
	Band    string `json:"band"`
}

type PingStats struct {
	Host   string  `json:"host"`
	Label  string  `json:"label"`
	Sent   int     `json:"sent"`
	Lost   int     `json:"lost"`
	Loss   float64 `json:"loss"`
	Avg    float64 `json:"avg"`
	Min    float64 `json:"min"`
	Max    float64 `json:"max"`
	Jitter float64 `json:"jitter"`
	Error  string  `json:"error,omitempty"`
}

type Finding struct {
	Sev    string `json:"sev"` // alto | medio | bajo | ok | info
	Area   string `json:"area"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Fix    string `json:"fix"`
}

// ---------- Trabajo de diagnóstico ----------

type DiagJob struct {
	mu       sync.Mutex
	state    string
	step     string
	progress int
	results  map[string]any
	findings []Finding
	started  time.Time
	finished time.Time

	speed bool
	rt    *Sagemcom
	ph    *Pihole
	cfg   Config
}

func NewDiagJob(rt *Sagemcom, ph *Pihole, cfg Config, speed bool) *DiagJob {
	return &DiagJob{state: "running", results: map[string]any{}, rt: rt, ph: ph, cfg: cfg, speed: speed, started: time.Now()}
}

func (j *DiagJob) Running() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.state == "running"
}

func (j *DiagJob) set(step string, pct int) {
	j.mu.Lock()
	j.step, j.progress = step, pct
	j.mu.Unlock()
}

func (j *DiagJob) put(k string, v any) {
	j.mu.Lock()
	j.results[k] = v
	j.mu.Unlock()
}

func (j *DiagJob) Snapshot() map[string]any {
	j.mu.Lock()
	defer j.mu.Unlock()
	b, _ := json.Marshal(j.results)
	var r map[string]any
	_ = json.Unmarshal(b, &r)
	return map[string]any{"state": j.state, "step": j.step, "progress": j.progress,
		"results": r, "findings": j.findings, "started": j.started, "finished": j.finished}
}

func pingStats(host, label string, count int) PingStats {
	ps := PingStats{Host: host, Label: label}
	var rtts []float64
	for i := 0; i < count; i++ {
		ps.Sent++
		ms, ok, err := pingHost(host, 32, false, 1000)
		if err != nil && i == 0 && !ok {
			ps.Error = err.Error()
		}
		if ok {
			rtts = append(rtts, ms)
		} else {
			ps.Lost++
		}
		time.Sleep(120 * time.Millisecond)
	}
	if ps.Sent > 0 {
		ps.Loss = 100 * float64(ps.Lost) / float64(ps.Sent)
	}
	if len(rtts) > 0 {
		ps.Error = ""
		ps.Min, ps.Max = rtts[0], rtts[0]
		sum := 0.0
		for i, r := range rtts {
			sum += r
			ps.Min = math.Min(ps.Min, r)
			ps.Max = math.Max(ps.Max, r)
			if i > 0 {
				ps.Jitter += math.Abs(r - rtts[i-1])
			}
		}
		ps.Avg = sum / float64(len(rtts))
		if len(rtts) > 1 {
			ps.Jitter /= float64(len(rtts) - 1)
		}
	}
	return ps
}

func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	return s[len(s)/2]
}

func hostOf(u string) string {
	pu, err := url.Parse(u)
	if err != nil || pu.Hostname() == "" {
		return strings.TrimPrefix(strings.TrimPrefix(u, "http://"), "https://")
	}
	return pu.Hostname()
}

func (j *DiagJob) Run() {
	defer func() {
		if r := recover(); r != nil {
			j.mu.Lock()
			j.findings = append(j.findings, Finding{Sev: "medio", Area: "App", Title: "El diagnóstico falló a medias", Detail: fmt.Sprint(r)})
			j.mu.Unlock()
		}
		j.mu.Lock()
		j.state, j.step, j.progress, j.finished = "done", "Terminado", 100, time.Now()
		j.mu.Unlock()
	}()

	piholeIP := hostOf(j.cfg.PiholeURL)

	// 1. Adaptadores
	j.set("Leyendo la configuración de red del PC", 3)
	adapters, err := localNetInfo()
	if err != nil {
		j.put("adapters_error", err.Error())
	}
	j.put("adapters", adapters)
	var primary *Adapter
	for i := range adapters {
		if adapters[i].Gateway != "" {
			primary = &adapters[i]
			break
		}
	}
	gw := j.cfg.RouterHost
	if primary != nil && primary.Gateway != "" {
		gw = primary.Gateway
	}
	j.put("gateway", gw)

	// 2. Wi-Fi
	j.set("Analizando el Wi-Fi", 10)
	wi, werr := wifiInfo()
	if werr == nil && wi != nil {
		j.put("wifi", wi)
	}
	nets, _ := wifiScan()
	j.put("wifi_scan", nets)

	// 3. Latencia
	j.set("Midiendo latencia con el router", 18)
	pings := []PingStats{pingStats(gw, "Router", 25)}
	j.put("ping", pings)
	if piholeIP != "" {
		j.set("Midiendo latencia con el Pi-hole", 28)
		pings = append(pings, pingStats(piholeIP, "Pi-hole", 15))
		j.put("ping", pings)
	}
	j.set("Midiendo latencia a Internet", 36)
	cf, gg := pingStats("1.1.1.1", "Internet (Cloudflare)", 25), pingStats("8.8.8.8", "Internet (Google)", 25)
	pings = append(pings, cf, gg)
	j.put("ping", pings)
	inet := "1.1.1.1"
	if cf.Avg == 0 && gg.Avg > 0 {
		inet = "8.8.8.8"
	}
	j.put("inet_ref", inet)

	// 4. MTU
	j.set("Comprobando el MTU", 45)
	lo, hi := 1200, 1472
	if _, ok, _ := pingHost(inet, lo, true, 1000); !ok {
		lo = 0 // sin respuesta: no se puede medir
	} else if _, ok, _ := pingHost(inet, hi, true, 1000); ok {
		lo = hi
	} else {
		for lo < hi-1 {
			mid := (lo + hi) / 2
			if _, ok, _ := pingHost(inet, mid, true, 1000); ok {
				lo = mid
			} else {
				hi = mid
			}
		}
	}
	if lo > 0 {
		j.put("mtu", lo+28)
	}

	// 5. DNS
	j.set("Probando los servidores DNS", 52)
	domains := []string{"wikipedia.org", "github.com", "elpais.com", "bbc.co.uk", "stackoverflow.com", "amazon.es", "marca.com", "openstreetmap.org"}
	servers := []struct{ ip, label string }{{piholeIP, "Pi-hole"}, {gw, "Router"}, {"1.1.1.1", "Cloudflare"}, {"8.8.8.8", "Google"}}
	type dnsRow struct {
		Label    string  `json:"label"`
		IP       string  `json:"ip"`
		First    float64 `json:"first_ms"`
		Cached   float64 `json:"cached_ms"`
		Failures int     `json:"failures"`
		BlocksAd bool    `json:"blocks_ads"`
	}
	var dnsRows []dnsRow
	for _, s := range servers {
		if s.ip == "" {
			continue
		}
		row := dnsRow{Label: s.label, IP: s.ip}
		var first, second []float64
		for _, d := range domains {
			r := dnsQueryA(s.ip, d, 2*time.Second)
			if r.Error != "" && r.Ms == 0 {
				row.Failures++
				continue
			}
			first = append(first, r.Ms)
		}
		for _, d := range domains {
			r := dnsQueryA(s.ip, d, 2*time.Second)
			if r.Ms > 0 {
				second = append(second, r.Ms)
			}
		}
		row.First, row.Cached = median(first), median(second)
		ad := dnsQueryA(s.ip, "doubleclick.net", 2*time.Second)
		row.BlocksAd = ad.Error == "" && ad.Blocked
		dnsRows = append(dnsRows, row)
	}
	j.put("dns", dnsRows)

	// DNS que usa realmente este PC
	type sysDNS struct {
		Server   string `json:"server"`
		Adapter  string `json:"adapter"`
		IPv6     bool   `json:"ipv6"`
		Reach    bool   `json:"reachable"`
		BlocksAd bool   `json:"blocks_ads"`
	}
	var sd []sysDNS
	for _, a := range adapters {
		if a.Gateway == "" {
			continue
		}
		for _, s := range a.DNS {
			r := dnsQueryA(s, "doubleclick.net", 2*time.Second)
			sd = append(sd, sysDNS{Server: s, Adapter: a.Alias, IPv6: strings.Contains(s, ":"),
				Reach: r.Error == "" || r.Ms > 0, BlocksAd: (r.Error == "" || r.Ms > 0) && r.Blocked})
		}
	}
	j.put("system_dns", sd)
	if addrs, err := net.LookupHost("doubleclick.net"); err != nil {
		if de, ok := err.(*net.DNSError); ok && de.IsNotFound {
			j.put("system_blocks_ads", true)
		}
	} else {
		sysBlocked := true
		for _, a := range addrs {
			if a != "0.0.0.0" && a != "::" && a != "127.0.0.1" {
				sysBlocked = false
			}
		}
		j.put("system_blocks_ads", sysBlocked)
	}

	// 6. Velocidad y bufferbloat
	if j.speed {
		j.set("Test de velocidad (descarga) + latencia bajo carga", 60)
		down, loaded, srv, why := speedDown(10*time.Second, inet)
		j.put("speed_down_mbps", down)
		j.put("speed_server", srv)
		if down == 0 {
			if why == "" {
				why = "la descarga se cortó antes de medir nada"
			}
			j.put("speed_down_error", why)
		}
		j.put("loaded_ping", loaded)
		j.set("Test de velocidad (subida)", 72)
		if up, loadedUp, ok := speedUp(10*time.Second, inet); ok {
			j.put("speed_up_mbps", up)
			j.put("loaded_ping_up", loadedUp)
		} else {
			j.put("speed_up_note", "No se pudo medir la subida (el servidor de Cloudflare no es accesible desde tu conexión)")
		}
	}

	// 7. Router
	j.set("Consultando el router", 82)
	if j.rt != nil && j.rt.Pass != "" {
		xps := []string{"Device/DeviceInfo", "Device/Hosts/Hosts", "Device/WiFi/Radios", "Device/WiFi/SSIDs", "Device/DHCPv4/Server/Pools"}
		vals, errs := j.rt.GetValues(xps)
		rd := map[string]any{}
		for i, x := range xps {
			if errs[i] != "" {
				rd[x+"#error"] = errs[i]
				continue
			}
			var v any
			_ = json.Unmarshal(vals[i], &v)
			rd[x] = v
		}
		j.put("router", rd)
	} else {
		j.put("router_skipped", "Sin contraseña del router configurada")
	}

	// 8. Pi-hole
	j.set("Consultando el Pi-hole", 90)
	if j.ph != nil && j.ph.Base != "" {
		pd := map[string]any{}
		for _, p := range []string{"/stats/summary", "/dns/blocking", "/stats/upstreams", "/stats/top_clients?count=100", "/info/system", "/info/sensors", "/info/version", "/config/dns/upstreams"} {
			b, err := j.ph.Call("GET", p, nil)
			if err != nil {
				pd[p+"#error"] = err.Error()
				continue
			}
			var v any
			_ = json.Unmarshal(b, &v)
			pd[p] = v
		}
		pd["version"] = j.ph.Version
		j.put("pihole", pd)
	}

	j.set("Analizando resultados", 97)
	f := analyze(j.Snapshot()["results"].(map[string]any), j.cfg, piholeIP)
	j.mu.Lock()
	j.findings = f
	j.mu.Unlock()
}

// ---------- Test de velocidad (Cloudflare) ----------

func loadedPinger(ctx context.Context, host string) func() PingStats {
	var mu sync.Mutex
	var rtts []float64
	lost, sent := 0, 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			ms, ok, _ := pingHost(host, 32, false, 1500)
			mu.Lock()
			sent++
			if ok {
				rtts = append(rtts, ms)
			} else {
				lost++
			}
			mu.Unlock()
			time.Sleep(200 * time.Millisecond)
		}
	}()
	return func() PingStats {
		<-done
		ps := PingStats{Host: host, Label: "Bajo carga", Sent: sent, Lost: lost}
		if sent > 0 {
			ps.Loss = 100 * float64(lost) / float64(sent)
		}
		if len(rtts) > 0 {
			sort.Float64s(rtts)
			ps.Min, ps.Max = rtts[0], rtts[len(rtts)-1]
			s := 0.0
			for _, r := range rtts {
				s += r
			}
			ps.Avg = s / float64(len(rtts))
		}
		return ps
	}
}

var downURLs = []string{
	"https://speed.cloudflare.com/__down?bytes=200000000",
	"https://fsn1-speed.hetzner.com/1GB.bin",
	"https://nbg1-speed.hetzner.com/1GB.bin",
	"https://proof.ovh.net/files/1Gb.dat",
	"http://speedtest.tele2.net/1GB.zip",
	"http://ipv4.download.thinkbroadband.com/1GB.zip",
}

// pickDownURL prueba cada servidor descargando ~2 s y se queda con el primero que de verdad envía datos.
func pickDownURL() (string, string) {
	var fails []string
	for _, u := range downURLs {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0 Draco")
		resp, err := http.DefaultClient.Do(req)
		host := u
		if pu, e := url.Parse(u); e == nil {
			host = pu.Hostname()
		}
		if err != nil {
			fails = append(fails, host+": sin conexión")
			cancel()
			continue
		}
		if resp.StatusCode != 200 && resp.StatusCode != 206 {
			fails = append(fails, fmt.Sprintf("%s: HTTP %d", host, resp.StatusCode))
			resp.Body.Close()
			cancel()
			continue
		}
		buf := make([]byte, 64<<10)
		var got int64
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && got < 2<<20 {
			n, e := resp.Body.Read(buf)
			got += int64(n)
			if e != nil {
				break
			}
		}
		resp.Body.Close()
		cancel()
		if got >= 256<<10 {
			return u, ""
		}
		fails = append(fails, host+": no envía datos")
	}
	return "", strings.Join(fails, " · ")
}

func speedDown(d time.Duration, pingTarget string) (float64, PingStats, string, string) {
	u, why := pickDownURL()
	if u == "" {
		return 0, PingStats{}, "", why
	}
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	wait := loadedPinger(ctx, pingTarget)
	var total int64
	var wg sync.WaitGroup
	start := time.Now()
	client := &http.Client{}
	for w := 0; w < 6; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 64<<10)
			for ctx.Err() == nil {
				req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
				req.Header.Set("User-Agent", "Mozilla/5.0 Draco")
				resp, err := client.Do(req)
				if err != nil {
					return
				}
				for {
					n, err := resp.Body.Read(buf)
					atomic.AddInt64(&total, int64(n))
					if err != nil {
						break
					}
				}
				resp.Body.Close()
			}
		}()
	}
	wg.Wait()
	el := time.Since(start).Seconds()
	cancel()
	host := u
	if pu, err := url.Parse(u); err == nil {
		host = pu.Hostname()
	}
	return math.Round(float64(total)*8/el/1e6*10) / 10, wait(), host, ""
}

type countingReader struct {
	ctx   context.Context
	left  int
	total *int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	if c.ctx.Err() != nil || c.left <= 0 {
		return 0, io.EOF
	}
	n := len(p)
	if n > c.left {
		n = c.left
	}
	_, _ = rand.Read(p[:n])
	c.left -= n
	atomic.AddInt64(c.total, int64(n))
	return n, nil
}

func speedUp(d time.Duration, pingTarget string) (float64, PingStats, bool) {
	probe, err := (&http.Client{Timeout: 4 * time.Second}).Post("https://speed.cloudflare.com/__up", "application/octet-stream", strings.NewReader("x"))
	if err != nil {
		return 0, PingStats{}, false
	}
	probe.Body.Close()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	wait := loadedPinger(ctx, pingTarget)
	var total int64
	var wg sync.WaitGroup
	start := time.Now()
	client := &http.Client{}
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				body := &countingReader{ctx: ctx, left: 25 << 20, total: &total}
				req, _ := http.NewRequestWithContext(ctx, "POST", "https://speed.cloudflare.com/__up", body)
				req.ContentLength = -1
				resp, err := client.Do(req)
				if err != nil {
					return
				}
				resp.Body.Close()
			}
		}()
	}
	wg.Wait()
	el := time.Since(start).Seconds()
	cancel()
	return math.Round(float64(total)*8/el/1e6*10) / 10, wait(), true
}
