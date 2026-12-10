package main

// Cliente Pi-hole: API REST de v6 (/api) y API antigua de v5 (/admin/api.php).
// Las respuestas de v5 se traducen al formato de v6 para que la interfaz sea única.

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Pihole struct {
	Base, Pass string
	Version    int // 5 o 6

	mu     sync.Mutex
	sid    string
	token5 string
	client *http.Client
}

func insecureTLS() *tls.Config { return &tls.Config{InsecureSkipVerify: true} } // Pi-hole usa un certificado autofirmado en la LAN

func NewPihole(base, pass string) *Pihole {
	return &Pihole{Base: strings.TrimRight(base, "/"), Pass: pass, client: &http.Client{
		Timeout:   20 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, // Pi-hole v6 usa certificado autofirmado en la LAN
	}}
}

func (p *Pihole) Ensure() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ensureLocked()
}

func (p *Pihole) ensureLocked() error {
	if p.Base == "" {
		return errors.New("falta configurar la dirección del Pi-hole (pestaña Ajustes)")
	}
	if p.Version == 0 {
		if err := p.detect(); err != nil {
			return err
		}
	}
	if p.Version == 6 && p.sid == "" {
		return p.login6()
	}
	if p.Version == 5 && p.token5 == "" {
		h1 := sha256.Sum256([]byte(p.Pass))
		h2 := sha256.Sum256([]byte(hex.EncodeToString(h1[:])))
		p.token5 = hex.EncodeToString(h2[:])
	}
	return nil
}

func (p *Pihole) detect() error {
	resp, err := p.client.Get(p.Base + "/api/auth")
	if err != nil {
		return fmt.Errorf("no se puede conectar con el Pi-hole (%s): %v", p.Base, err)
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	resp.Body.Close()
	if (resp.StatusCode == 200 || resp.StatusCode == 401) && json.Valid(b) {
		p.Version = 6
		return nil
	}
	resp, err = p.client.Get(p.Base + "/admin/api.php?versions")
	if err == nil {
		b, _ = io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		resp.Body.Close()
		if resp.StatusCode == 200 && json.Valid(b) {
			p.Version = 5
			return nil
		}
	}
	return errors.New("no se reconoce un Pi-hole en esa dirección")
}

func (p *Pihole) login6() error {
	body, _ := json.Marshal(map[string]string{"password": p.Pass})
	resp, err := p.client.Post(p.Base+"/api/auth", "application/json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("no se puede conectar con el Pi-hole: %v", err)
	}
	defer resp.Body.Close()
	var r struct {
		Session struct {
			Valid   bool   `json:"valid"`
			Totp    bool   `json:"totp"`
			Sid     string `json:"sid"`
			Message string `json:"message"`
		} `json:"session"`
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&r)
	if resp.StatusCode == 429 {
		return errors.New("el Pi-hole ha alcanzado el máximo de sesiones; espera unos minutos o cierra sesiones en Ajustes > Web interface/API")
	}
	if !r.Session.Valid {
		if r.Session.Totp {
			return errors.New("tu Pi-hole tiene 2FA: crea una 'contraseña de aplicación' en Pi-hole (Ajustes > Web interface/API) y úsala aquí")
		}
		return errors.New("contraseña del Pi-hole incorrecta")
	}
	p.sid = r.Session.Sid
	if p.sid == "" { // Pi-hole sin contraseña
		p.sid = "-"
	}
	return nil
}

func (p *Pihole) Logout() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.Version == 6 && p.sid != "" && p.sid != "-" {
		req, _ := http.NewRequest("DELETE", p.Base+"/api/auth", nil)
		req.Header.Set("X-FTL-SID", p.sid)
		if resp, err := p.client.Do(req); err == nil {
			resp.Body.Close()
		}
	}
	p.sid = ""
}

// Call recibe rutas de estilo v6 (p. ej. "/stats/summary").
func (p *Pihole) Call(method, path string, body json.RawMessage) ([]byte, error) {
	if method == "" {
		method = "GET"
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.ensureLocked(); err != nil {
		return nil, err
	}
	if p.Version == 5 {
		return p.call5(method, path, body)
	}
	for attempt := 0; attempt < 2; attempt++ {
		var rd io.Reader
		if len(body) > 0 && string(body) != "null" {
			rd = bytes.NewReader(body)
		}
		req, _ := http.NewRequest(method, p.Base+"/api"+path, rd)
		req.Header.Set("Content-Type", "application/json")
		if p.sid != "-" {
			req.Header.Set("X-FTL-SID", p.sid)
		}
		resp, err := p.client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("Pi-hole no responde: %v", err)
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if resp.StatusCode == 401 && attempt == 0 {
			p.sid = ""
			if err := p.login6(); err != nil {
				return nil, err
			}
			continue
		}
		if resp.StatusCode >= 400 {
			var e struct {
				Error struct {
					Message string `json:"message"`
					Hint    any    `json:"hint"`
				} `json:"error"`
			}
			_ = json.Unmarshal(b, &e)
			if e.Error.Message != "" {
				return nil, fmt.Errorf("Pi-hole: %s", e.Error.Message)
			}
			return nil, fmt.Errorf("Pi-hole respondió HTTP %d", resp.StatusCode)
		}
		if !json.Valid(b) { // p. ej. salida de texto de gravity
			b, _ = json.Marshal(map[string]string{"text": string(b)})
		}
		return b, nil
	}
	return nil, errors.New("no se pudo autenticar en Pi-hole")
}

// ---------- Traducción para Pi-hole v5 ----------

func (p *Pihole) get5(q string) (map[string]any, error) {
	u := p.Base + "/admin/api.php?" + q + "&auth=" + p.token5
	resp, err := p.client.Get(u)
	if err != nil {
		return nil, fmt.Errorf("Pi-hole no responde: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		if strings.TrimSpace(string(b)) == "[]" {
			return nil, errors.New("contraseña del Pi-hole incorrecta")
		}
		return nil, errors.New("respuesta no válida del Pi-hole v5")
	}
	return m, nil
}

func num(v any) float64 {
	switch t := v.(type) {
	case float64:
		return t
	case string:
		f, _ := strconv.ParseFloat(strings.ReplaceAll(t, ",", ""), 64)
		return f
	}
	return 0
}

func sortedPairs(m map[string]any) []struct {
	K string
	V float64
} {
	out := []struct {
		K string
		V float64
	}{}
	for k, v := range m {
		out = append(out, struct {
			K string
			V float64
		}{k, num(v)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].V > out[j].V })
	return out
}

var list5 = map[string]string{"allow/exact": "white", "deny/exact": "black", "allow/regex": "regex_white", "deny/regex": "regex_black"}

func (p *Pihole) call5(method, path string, body json.RawMessage) ([]byte, error) {
	u, _ := url.Parse(path)
	q := u.Query()
	count := q.Get("count")
	if count == "" {
		count = "10"
	}
	var out any
	switch {
	case u.Path == "/stats/summary":
		m, err := p.get5("summaryRaw")
		if err != nil {
			return nil, err
		}
		gl := 0.0
		if g, ok := m["gravity_last_updated"].(map[string]any); ok {
			gl = num(g["absolute"])
		}
		out = map[string]any{
			"queries": map[string]any{"total": num(m["dns_queries_today"]), "blocked": num(m["ads_blocked_today"]),
				"percent_blocked": num(m["ads_percentage_today"]), "unique_domains": num(m["unique_domains"]),
				"forwarded": num(m["queries_forwarded"]), "cached": num(m["queries_cached"])},
			"clients": map[string]any{"active": num(m["unique_clients"]), "total": num(m["clients_ever_seen"])},
			"gravity": map[string]any{"domains_being_blocked": num(m["domains_being_blocked"]), "last_update": gl},
		}
	case u.Path == "/dns/blocking" && method == "GET":
		m, err := p.get5("status")
		if err != nil {
			return nil, err
		}
		out = map[string]any{"blocking": m["status"], "timer": nil}
	case u.Path == "/dns/blocking":
		var in struct {
			Blocking bool     `json:"blocking"`
			Timer    *float64 `json:"timer"`
		}
		_ = json.Unmarshal(body, &in)
		qs := "enable"
		if !in.Blocking {
			qs = "disable"
			if in.Timer != nil {
				qs = fmt.Sprintf("disable=%d", int(*in.Timer))
			}
		}
		m, err := p.get5(qs)
		if err != nil {
			return nil, err
		}
		out = map[string]any{"blocking": m["status"]}
	case u.Path == "/stats/top_domains":
		m, err := p.get5("topItems=" + count)
		if err != nil {
			return nil, err
		}
		key := "top_queries"
		if q.Get("blocked") == "true" {
			key = "top_ads"
		}
		src, _ := m[key].(map[string]any)
		list := []map[string]any{}
		for _, kv := range sortedPairs(src) {
			list = append(list, map[string]any{"domain": kv.K, "count": kv.V})
		}
		out = map[string]any{"domains": list}
	case u.Path == "/stats/top_clients":
		m, err := p.get5("getQuerySources=" + count)
		if err != nil {
			return nil, err
		}
		src, _ := m["top_sources"].(map[string]any)
		list := []map[string]any{}
		for _, kv := range sortedPairs(src) {
			name, ip := "", kv.K
			if i := strings.Index(kv.K, "|"); i >= 0 {
				name, ip = kv.K[:i], kv.K[i+1:]
			}
			list = append(list, map[string]any{"name": name, "ip": ip, "count": kv.V})
		}
		out = map[string]any{"clients": list}
	case u.Path == "/stats/upstreams":
		m, err := p.get5("getForwardDestinations")
		if err != nil {
			return nil, err
		}
		src, _ := m["forward_destinations"].(map[string]any)
		list := []map[string]any{}
		for _, kv := range sortedPairs(src) {
			name, ip := "", kv.K
			if i := strings.Index(kv.K, "|"); i >= 0 {
				name, ip = kv.K[:i], kv.K[i+1:]
			}
			list = append(list, map[string]any{"name": name, "ip": ip, "count": kv.V, "unit": "%"})
		}
		out = map[string]any{"upstreams": list}
	case u.Path == "/queries":
		n := q.Get("length")
		if n == "" {
			n = "100"
		}
		m, err := p.get5("getAllQueries=" + n)
		if err != nil {
			return nil, err
		}
		rows, _ := m["data"].([]any)
		status := map[string]string{"1": "GRAVITY", "2": "FORWARDED", "3": "CACHE", "4": "REGEX", "5": "DENYLIST",
			"6": "EXTERNAL_BLOCKED_IP", "7": "EXTERNAL_BLOCKED_NULL", "8": "EXTERNAL_BLOCKED_NXRA", "9": "GRAVITY_CNAME",
			"10": "REGEX_CNAME", "11": "DENYLIST_CNAME", "12": "RETRIED", "14": "IN_PROGRESS", "15": "DBBUSY", "16": "SPECIAL_DOMAIN", "17": "CACHE_STALE"}
		list := []map[string]any{}
		for i := len(rows) - 1; i >= 0; i-- {
			r, ok := rows[i].([]any)
			if !ok || len(r) < 5 {
				continue
			}
			st := status[fmt.Sprint(r[4])]
			if st == "" {
				st = fmt.Sprint(r[4])
			}
			list = append(list, map[string]any{"time": num(r[0]), "type": r[1], "domain": r[2],
				"client": map[string]any{"ip": r[3], "name": ""}, "status": st})
		}
		out = map[string]any{"queries": list}
	case u.Path == "/history":
		m, err := p.get5("overTimeData10mins")
		if err != nil {
			return nil, err
		}
		d, _ := m["domains_over_time"].(map[string]any)
		a, _ := m["ads_over_time"].(map[string]any)
		keys := make([]string, 0, len(d))
		for k := range d {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return num(keys[i]) < num(keys[j]) })
		list := []map[string]any{}
		for _, k := range keys {
			list = append(list, map[string]any{"timestamp": num(k), "total": num(d[k]), "blocked": num(a[k])})
		}
		out = map[string]any{"history": list}
	case u.Path == "/domains" && method == "GET":
		list := []map[string]any{}
		for tk, l := range list5 {
			m, err := p.get5("list=" + l)
			if err != nil {
				return nil, err
			}
			parts := strings.SplitN(tk, "/", 2)
			rows, _ := m["data"].([]any)
			for _, r := range rows {
				if rm, ok := r.(map[string]any); ok {
					list = append(list, map[string]any{"domain": rm["domain"], "type": parts[0], "kind": parts[1],
						"enabled": num(rm["enabled"]) == 1, "comment": rm["comment"]})
				}
			}
		}
		out = map[string]any{"domains": list}
	case strings.HasPrefix(u.Path, "/domains/"):
		parts := strings.SplitN(strings.TrimPrefix(u.Path, "/domains/"), "/", 3)
		if len(parts) < 2 {
			return nil, errors.New("ruta no válida")
		}
		l := list5[parts[0]+"/"+parts[1]]
		var dom string
		if method == "DELETE" && len(parts) == 3 {
			dom, _ = url.PathUnescape(parts[2])
			if _, err := p.get5("list=" + l + "&sub=" + url.QueryEscape(dom)); err != nil {
				return nil, err
			}
		} else {
			var in struct {
				Domain string `json:"domain"`
			}
			_ = json.Unmarshal(body, &in)
			if _, err := p.get5("list=" + l + "&add=" + url.QueryEscape(in.Domain)); err != nil {
				return nil, err
			}
		}
		out = map[string]any{"ok": true}
	default:
		return nil, errors.New("esta función solo está disponible en Pi-hole v6 (actualiza tu Pi-hole con 'pihole -up')")
	}
	return json.Marshal(out)
}
