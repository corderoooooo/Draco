// Draco Feed — novedades de ciberseguridad: noticias, CVE recientes, vulnerabilidades
// activamente explotadas (CISA KEV) y consejos. Lee fuentes públicas en tiempo real.
package main

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// ---- utilidades ----

var feedClient = &http.Client{Timeout: 12 * time.Second}
var tagRe = regexp.MustCompile(`<[^>]*>`)

func httpGetBytes(url string) ([]byte, error) {
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("User-Agent", "DracoFeed/1.0 (+local)")
	req.Header.Set("Accept", "application/json, application/xml, text/xml, */*")
	resp, err := feedClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 4<<20))
}

func stripHTML(s string) string {
	s = tagRe.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, "&nbsp;", " ")
	s = strings.ReplaceAll(s, "&amp;", "&")
	s = strings.ReplaceAll(s, "&#39;", "'")
	s = strings.ReplaceAll(s, "&quot;", "\"")
	s = strings.TrimSpace(strings.Join(strings.Fields(s), " "))
	if len(s) > 240 {
		s = s[:240] + "…"
	}
	return s
}

// caché sencilla por clave
type cacheEntry struct {
	at   time.Time
	data any
}

var feedCache = map[string]cacheEntry{}
var feedMu sync.Mutex

func cached(key string, ttl time.Duration, build func() (any, error)) (any, error) {
	feedMu.Lock()
	e, ok := feedCache[key]
	feedMu.Unlock()
	if ok && time.Since(e.at) < ttl {
		return e.data, nil
	}
	d, err := build()
	if err != nil {
		if ok {
			return e.data, nil // si falla, devuelve lo último que funcionó
		}
		return nil, err
	}
	feedMu.Lock()
	feedCache[key] = cacheEntry{time.Now(), d}
	feedMu.Unlock()
	return d, nil
}

// ---- Noticias (RSS) ----

type NewsItem struct {
	Title   string `json:"title"`
	Link    string `json:"link"`
	Source  string `json:"source"`
	Date    string `json:"date"`
	Summary string `json:"summary"`
	ts      time.Time
}

type rssDoc struct {
	Items []struct {
		Title   string `xml:"title"`
		Link    string `xml:"link"`
		PubDate string `xml:"pubDate"`
		Desc    string `xml:"description"`
	} `xml:"channel>item"`
}

func parseRSS(b []byte, source string) []NewsItem {
	var doc rssDoc
	if xml.Unmarshal(b, &doc) != nil {
		return nil
	}
	out := []NewsItem{}
	for _, it := range doc.Items {
		ts := parseDate(it.PubDate)
		out = append(out, NewsItem{
			Title: strings.TrimSpace(it.Title), Link: strings.TrimSpace(it.Link),
			Source: source, Date: ts.Format("02/01/2006"), Summary: stripHTML(it.Desc), ts: ts,
		})
	}
	return out
}

func parseDate(s string) time.Time {
	for _, f := range []string{time.RFC1123Z, time.RFC1123, "Mon, 2 Jan 2006 15:04:05 -0700", time.RFC3339} {
		if t, err := time.Parse(f, strings.TrimSpace(s)); err == nil {
			return t
		}
	}
	return time.Time{}
}

var newsFeeds = []struct{ url, name string }{
	{"https://feeds.feedburner.com/TheHackersNews", "The Hacker News"},
	{"https://www.bleepingcomputer.com/feed/", "BleepingComputer"},
	{"https://krebsonsecurity.com/feed/", "Krebs on Security"},
}

func fetchNews() ([]NewsItem, error) {
	var all []NewsItem
	var mu sync.Mutex
	var wg sync.WaitGroup
	errs := 0
	for _, f := range newsFeeds {
		wg.Add(1)
		go func(url, name string) {
			defer wg.Done()
			b, err := httpGetBytes(url)
			if err != nil {
				mu.Lock()
				errs++
				mu.Unlock()
				return
			}
			items := parseRSS(b, name)
			mu.Lock()
			all = append(all, items...)
			mu.Unlock()
		}(f.url, f.name)
	}
	wg.Wait()
	if len(all) == 0 {
		return nil, fmt.Errorf("no se pudieron cargar las noticias")
	}
	sort.Slice(all, func(i, j int) bool { return all[i].ts.After(all[j].ts) })
	if len(all) > 30 {
		all = all[:30]
	}
	return all, nil
}

// ---- CISA KEV (vulnerabilidades activamente explotadas) ----

type KevItem struct {
	CVE     string `json:"cve"`
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
	Name    string `json:"name"`
	Added   string `json:"added"`
	Action  string `json:"action"`
	Due     string `json:"due"`
}

func parseKEV(b []byte) []KevItem {
	var doc struct {
		Vulnerabilities []struct {
			CveID             string `json:"cveID"`
			VendorProject     string `json:"vendorProject"`
			Product           string `json:"product"`
			VulnerabilityName string `json:"vulnerabilityName"`
			DateAdded         string `json:"dateAdded"`
			RequiredAction    string `json:"requiredAction"`
			DueDate           string `json:"dueDate"`
		} `json:"vulnerabilities"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return nil
	}
	out := []KevItem{}
	for _, v := range doc.Vulnerabilities {
		out = append(out, KevItem{v.CveID, v.VendorProject, v.Product, v.VulnerabilityName, v.DateAdded, v.RequiredAction, v.DueDate})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Added > out[j].Added })
	if len(out) > 25 {
		out = out[:25]
	}
	return out
}

func fetchKEV() ([]KevItem, error) {
	b, err := httpGetBytes("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
	if err != nil {
		return nil, err
	}
	k := parseKEV(b)
	if len(k) == 0 {
		return nil, fmt.Errorf("no se pudo cargar la lista de CISA")
	}
	return k, nil
}

func getKEV() ([]KevItem, error) {
	d, err := cached("kev", 60*time.Minute, func() (any, error) { return fetchKEV() })
	if err != nil {
		return nil, err
	}
	k, _ := d.([]KevItem)
	return k, nil
}

// ---- Marcador "ya visto" para avisar de nuevas KEV en el launcher ----

type feedState struct {
	KevSeen string `json:"kev_seen"`
}

func feedStatePath() string { return filepath.Join(filepath.Dir(configPath()), "feed.json") }

func loadFeedState() feedState {
	var s feedState
	if b, err := os.ReadFile(feedStatePath()); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}
func saveFeedState(s feedState) {
	if b, err := json.Marshal(s); err == nil {
		_ = os.MkdirAll(filepath.Dir(feedStatePath()), 0o755)
		_ = os.WriteFile(feedStatePath(), b, 0o644)
	}
}

// kevNewCount: cuántas KEV se han añadido desde la última vez que el usuario miró.
func kevNewCount() int {
	k, err := getKEV()
	if err != nil || len(k) == 0 {
		return 0
	}
	seen := loadFeedState().KevSeen
	if seen == "" { // primera vez: no alarmamos, solo fijamos el marcador
		saveFeedState(feedState{KevSeen: k[0].Added})
		return 0
	}
	n := 0
	for _, v := range k {
		if v.Added > seen {
			n++
		}
	}
	return n
}

func markKevSeen(k []KevItem) {
	if len(k) > 0 {
		saveFeedState(feedState{KevSeen: k[0].Added})
	}
}

var cveIDRe = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// ---- CVE recientes (NVD) ----

type CveItem struct {
	ID        string  `json:"id"`
	Summary   string  `json:"summary"`
	Score     float64 `json:"score"`
	Severity  string  `json:"severity"`
	Published string  `json:"published"`
}

func parseNVD(b []byte) []CveItem {
	var doc struct {
		Vulnerabilities []struct {
			Cve struct {
				ID           string `json:"id"`
				Published    string `json:"published"`
				Descriptions []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"descriptions"`
				Metrics struct {
					V31 []struct {
						CvssData struct {
							BaseScore    float64 `json:"baseScore"`
							BaseSeverity string  `json:"baseSeverity"`
						} `json:"cvssData"`
					} `json:"cvssMetricV31"`
				} `json:"metrics"`
			} `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return nil
	}
	out := []CveItem{}
	for _, v := range doc.Vulnerabilities {
		desc := ""
		for _, d := range v.Cve.Descriptions {
			if d.Lang == "en" {
				desc = d.Value
				break
			}
		}
		c := CveItem{ID: v.Cve.ID, Summary: truncate(desc, 240), Published: shortDate(v.Cve.Published)}
		if len(v.Cve.Metrics.V31) > 0 {
			c.Score = v.Cve.Metrics.V31[0].CvssData.BaseScore
			c.Severity = v.Cve.Metrics.V31[0].CvssData.BaseSeverity
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Published > out[j].Published })
	return out
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
func shortDate(s string) string {
	if t, err := time.Parse("2006-01-02T15:04:05.000", s); err == nil {
		return t.Format("02/01/2006")
	}
	if len(s) >= 10 {
		return s[:10]
	}
	return s
}

func fetchCVEs() ([]CveItem, error) {
	end := time.Now().UTC()
	start := end.Add(-7 * 24 * time.Hour)
	url := fmt.Sprintf("https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=%s&pubEndDate=%s&resultsPerPage=40",
		start.Format("2006-01-02T15:04:05.000"), end.Format("2006-01-02T15:04:05.000"))
	b, err := httpGetBytes(url)
	if err != nil {
		return nil, err
	}
	c := parseNVD(b)
	if len(c) == 0 {
		return nil, fmt.Errorf("no se pudieron cargar los CVE recientes")
	}
	if len(c) > 30 {
		c = c[:30]
	}
	return c, nil
}

// ---- Consejos de seguridad (sin red) ----

func securityTips() []string {
	return []string{
		"Activa la verificación en dos pasos (2FA) en tus cuentas importantes; una app de códigos es mejor que el SMS.",
		"Usa un gestor de contraseñas y una contraseña distinta y larga para cada servicio.",
		"Mantén el sistema y los programas actualizados: la mayoría de ataques aprovechan fallos ya parcheados.",
		"Haz copias de seguridad siguiendo la regla 3-2-1: 3 copias, en 2 soportes, 1 fuera de casa.",
		"Desconfía de enlaces y adjuntos no esperados aunque parezcan de alguien conocido.",
		"No expongas servicios (RDP, SMB, bases de datos) a Internet; usa una VPN como Tailscale.",
		"Cambia las contraseñas por defecto del router, cámaras y dispositivos IoT.",
		"Revisa los permisos de las apps del móvil y quita los que no necesiten.",
		"Cifra el disco del portátil (BitLocker) por si lo pierdes o te lo roban.",
		"Separa los dispositivos IoT en una red Wi-Fi de invitados.",
	}
}

func (a *App) feedRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/feed/news", a.guard(func(w http.ResponseWriter, r *http.Request) {
		d, err := cached("news", 15*time.Minute, func() (any, error) { return fetchNews() })
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, map[string]any{"items": d})
	}))
	mux.HandleFunc("/api/feed/kev", a.guard(func(w http.ResponseWriter, r *http.Request) {
		k, err := getKEV()
		if err != nil {
			writeErr(w, err)
			return
		}
		markKevSeen(k) // al mirar la lista, se quita el aviso del launcher
		writeJSON(w, map[string]any{"items": k})
	}))

	// Estado para el launcher: nº de nuevas vulnerabilidades explotadas desde la última visita.
	mux.HandleFunc("/api/feed/status", a.guard(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"kev_new": kevNewCount()})
	}))

	// Búsqueda de un CVE por su identificador.
	mux.HandleFunc("/api/feed/cve", a.guard(func(w http.ResponseWriter, r *http.Request) {
		id := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("id")))
		if !cveIDRe.MatchString(id) {
			writeErrS(w, "Formato de CVE no válido (ejemplo: CVE-2024-3094)")
			return
		}
		b, err := httpGetBytes("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=" + id)
		if err != nil {
			writeErr(w, err)
			return
		}
		items := parseNVD(b)
		if len(items) == 0 {
			writeErrS(w, "No se encontró ningún CVE con ese identificador")
			return
		}
		writeJSON(w, map[string]any{"item": items[0]})
	}))
	mux.HandleFunc("/api/feed/cves", a.guard(func(w http.ResponseWriter, r *http.Request) {
		d, err := cached("cves", 30*time.Minute, func() (any, error) { return fetchCVEs() })
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, map[string]any{"items": d})
	}))
	mux.HandleFunc("/api/feed/tips", a.guard(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"items": securityTips()})
	}))
}
