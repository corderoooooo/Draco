package main

// Intermediarios locales para mostrar webs de otros equipos (Pi-hole, WireGuard) dentro del panel.
// Esas webs prohíben mostrarse dentro de otra página (X-Frame-Options); aquí se quita esa cabecera
// solo para 127.0.0.1, así que nada cambia para el resto de la red.

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	piProxyAddr  = "127.0.0.1:8788"
	vpnProxyAddr = "127.0.0.1:8789"
)

// buildProxy crea un proxy inverso que apunta a lo que devuelva target en cada momento.
// Si injectTheme es true, añade el tema negro/rojo del panel a las páginas HTML.
func buildProxy(selfAddr string, target func() *url.URL, injectTheme bool, failName string) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Director: func(r *http.Request) {
			t := target()
			r.URL.Scheme, r.URL.Host, r.Host = t.Scheme, t.Host, t.Host
			r.Header.Del("Origin")
			if injectTheme {
				r.Header.Del("Accept-Encoding") // HTML sin comprimir para poder añadirle el tema
			}
			if ref := r.Header.Get("Referer"); ref != "" {
				r.Header.Set("Referer", strings.Replace(ref, "http://"+selfAddr, t.Scheme+"://"+t.Host, 1))
			}
		},
		Transport: &http.Transport{
			Proxy:               nil,
			DialContext:         (&net.Dialer{Timeout: 8 * time.Second}).DialContext,
			TLSClientConfig:     insecureTLS(),
			TLSHandshakeTimeout: 8 * time.Second,
		},
		ModifyResponse: func(resp *http.Response) error {
			if injectTheme && strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") && resp.Header.Get("Content-Encoding") == "" {
				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil {
					return err
				}
				tag := []byte(`<link rel="stylesheet" href="/__panel/theme.css">`)
				if i := bytes.LastIndex(bytes.ToLower(body), []byte("</head>")); i >= 0 {
					body = append(body[:i], append(tag, body[i:]...)...)
				} else {
					body = append(body, tag...)
				}
				resp.Body = io.NopCloser(bytes.NewReader(body))
				resp.ContentLength = int64(len(body))
				resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
				resp.Header.Del("ETag")
			}
			resp.Header.Del("X-Frame-Options")
			resp.Header.Del("Content-Security-Policy")
			t := target()
			if loc := resp.Header.Get("Location"); loc != "" {
				for _, pre := range []string{"http://" + t.Host, "https://" + t.Host, "http://" + t.Hostname(), "https://" + t.Hostname()} {
					if strings.HasPrefix(loc, pre) {
						resp.Header.Set("Location", "http://"+selfAddr+strings.TrimPrefix(loc, pre))
						break
					}
				}
			}
			// Las cookies se guardan para 127.0.0.1 (sin dominio ni "Secure")
			if cs := resp.Header.Values("Set-Cookie"); len(cs) > 0 {
				resp.Header.Del("Set-Cookie")
				for _, c := range cs {
					parts := strings.Split(c, ";")
					keep := parts[:1]
					for _, p := range parts[1:] {
						pl := strings.ToLower(strings.TrimSpace(p))
						if strings.HasPrefix(pl, "domain=") || pl == "secure" || strings.HasPrefix(pl, "samesite=none") {
							continue
						}
						keep = append(keep, p)
					}
					resp.Header.Add("Set-Cookie", strings.Join(keep, ";"))
				}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`<body style="background:#050505;color:#f2f2f2;font-family:Segoe UI,sans-serif;padding:40px">
<h2 style="color:#e10600">No se puede conectar con ` + failName + `</h2><p>` + err.Error() + `</p><p>Revisa la dirección en Ajustes.</p></body>`))
		},
	}
}

func (a *App) startPiholeProxy() {
	target := func() *url.URL {
		a.mu.Lock()
		base := a.cfg.PiholeURL
		a.mu.Unlock()
		u, err := url.Parse(base)
		if err != nil || u.Host == "" {
			u, _ = url.Parse("http://192.168.1.10")
		}
		return u
	}
	proxy := buildProxy(piProxyAddr, target, true, "el Pi-hole")
	logoRe := regexp.MustCompile(`(?i)/img/(logo[^/]*\.(svg|png)|favicons?/[^/]+\.(png|ico|svg))$`)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serve := func(name, ctype string) {
			b, _ := webFS.ReadFile("web/" + name)
			w.Header().Set("Content-Type", ctype)
			w.Header().Set("Cache-Control", "no-cache")
			_, _ = w.Write(b)
		}
		switch {
		case r.URL.Path == "/__panel/theme.css":
			serve("pihole-theme.css", "text/css; charset=utf-8")
		case r.URL.Path == "/__panel/logo.png":
			serve("logo.png", "image/png")
		case strings.HasSuffix(strings.ToLower(r.URL.Path), "favicon.ico") || (logoRe.MatchString(r.URL.Path) && strings.Contains(strings.ToLower(r.URL.Path), "favicon")):
			serve("favicon.png", "image/png")
		case logoRe.MatchString(r.URL.Path):
			serve("logo.png", "image/png") // logo de Pi-hole -> logo rojo del panel
		default:
			proxy.ServeHTTP(w, r)
		}
	})
	go func() {
		srv := &http.Server{Addr: piProxyAddr, Handler: handler, ReadHeaderTimeout: 10 * time.Second}
		_ = srv.ListenAndServe()
	}()
}

// startVpnProxy sirve el panel de WireGuard (wg-easy) de la Raspberry dentro de Draco.
func (a *App) startVpnProxy() {
	target := func() *url.URL {
		a.mu.Lock()
		base := a.cfg.WgURL
		a.mu.Unlock()
		u, err := url.Parse(base)
		if err != nil || u.Host == "" {
			u, _ = url.Parse("http://192.168.1.10:51821")
		}
		return u
	}
	proxy := buildProxy(vpnProxyAddr, target, false, "la VPN")
	go func() {
		srv := &http.Server{Addr: vpnProxyAddr, Handler: proxy, ReadHeaderTimeout: 10 * time.Second}
		_ = srv.ListenAndServe()
	}()
}
