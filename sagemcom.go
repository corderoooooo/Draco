package main

// Cliente para la API interna JSON-REQ de los routers Sagemcom F@st (5657 incluido).
// Protocolo basado en la librería abierta python-sagemcom-api.

import (
	"bytes"
	"crypto/md5"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const sgEndpoint = "/cgi/json-req"

var errInvalidSession = errors.New("sesión del router caducada")

type Sagemcom struct {
	Host, User, Pass, Method string

	mu          sync.Mutex
	passHash    string
	sessionID   json.Number
	serverNonce string
	reqID       int64
	loggedIn    bool
	client      *http.Client
	onMethod    func(string)
}

func NewSagemcom(host, user, pass, method string) *Sagemcom {
	return &Sagemcom{
		Host: host, User: user, Pass: pass, Method: method,
		client: &http.Client{Timeout: 15 * time.Second},
	}
}

func (s *Sagemcom) hash(v string) string {
	switch s.Method {
	case "md5":
		h := md5.Sum([]byte(v))
		return hex.EncodeToString(h[:])
	case "sha512":
		h := sha512.Sum512([]byte(v))
		return hex.EncodeToString(h[:])
	}
	return v
}

// quote imita urllib.parse.quote(xpath, "/=[]'@\"").
func sgQuote(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			strings.IndexByte("_.-~/=[]'@\"", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func (s *Sagemcom) resetSession() {
	s.sessionID = "0"
	s.serverNonce = ""
	s.reqID = -1
	s.loggedIn = false
}

type sgReply struct {
	Reply struct {
		Error struct {
			Description string `json:"description"`
		} `json:"error"`
		Actions []struct {
			Error struct {
				Description string `json:"description"`
			} `json:"error"`
			Callbacks []struct {
				Result struct {
					Description string `json:"description"`
				} `json:"result"`
				XPath      string          `json:"xpath"`
				Parameters json.RawMessage `json:"parameters"`
			} `json:"callbacks"`
		} `json:"actions"`
	} `json:"reply"`
}

func friendlySgError(desc string) string {
	switch desc {
	case "XMO_AUTHENTICATION_ERR":
		return "usuario o contraseña del router incorrectos"
	case "XMO_LOGIN_RETRY_ERR":
		return "el router ha bloqueado el acceso temporalmente por demasiados intentos; espera unos minutos"
	case "XMO_MAX_SESSION_COUNT_ERR":
		return "el router tiene demasiadas sesiones abiertas; cierra la web del router en el navegador o espera unos minutos"
	case "XMO_ACCESS_RESTRICTION_ERR":
		return "este usuario no tiene permiso para esa opción (el operador la tiene bloqueada)"
	case "XMO_NON_WRITABLE_PARAMETER_ERR":
		return "ese parámetro es de solo lectura en tu router"
	case "XMO_UNKNOWN_PATH_ERR", "XMO_INVALID_PATH_ERR":
		return "esa ruta no existe en este router"
	}
	return desc
}

func (s *Sagemcom) rawRequest(actions []map[string]any, priority bool) (*sgReply, error) {
	s.reqID++
	cnonce := rand.Int63n(500000)
	cred := s.hash(s.User + ":" + s.serverNonce + ":" + s.passHash)
	auth := s.hash(fmt.Sprintf("%s:%d:%d:JSON:%s", cred, s.reqID, cnonce, sgEndpoint))

	sid := s.sessionID
	if sid == "" {
		sid = "0"
	}
	payload := map[string]any{"request": map[string]any{
		"id": s.reqID, "session-id": sid, "priority": priority,
		"actions": actions, "cnonce": cnonce, "auth-key": auth,
	}}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
	form := url.Values{"req": {strings.TrimSpace(buf.String())}}

	req, _ := http.NewRequest("POST", "http://"+s.Host+sgEndpoint, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "Draco")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("no se puede conectar con el router (%s): %v", s.Host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return nil, errors.New("el router no expone la API /cgi/json-req (firmware con API distinta)")
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("el router respondió HTTP %d", resp.StatusCode)
	}
	var rep sgReply
	dec := json.NewDecoder(resp.Body)
	dec.UseNumber()
	if err := dec.Decode(&rep); err != nil {
		return nil, fmt.Errorf("respuesta del router no válida: %v", err)
	}
	d := rep.Reply.Error.Description
	if d == "XMO_INVALID_SESSION_ERR" {
		s.resetSession()
		return nil, errInvalidSession
	}
	if d != "" && d != "XMO_REQUEST_NO_ERR" && d != "Ok" && d != "XMO_REQUEST_ACTION_ERR" {
		return nil, errors.New(friendlySgError(d))
	}
	return &rep, nil
}

func (s *Sagemcom) loginWith(method string) error {
	s.Method = method
	s.passHash = s.hash(s.Pass)
	s.resetSession()
	action := map[string]any{
		"id": 0, "method": "logIn",
		"parameters": map[string]any{
			"user": s.User, "persistent": true,
			"session-options": map[string]any{
				"nss":                         []map[string]string{{"name": "gtw", "uri": "http://sagemcom.com/gateway-data"}},
				"language":                    "ident",
				"context-flags":               map[string]bool{"get-content-name": true, "local-time": true},
				"capability-depth":            2,
				"capability-flags":            map[string]bool{"name": true, "default-value": false, "restriction": true, "description": false},
				"time-format":                 "ISO_8601",
				"write-only-string":           "_XMO_WRITE_ONLY_",
				"undefined-write-only-string": "_XMO_UNDEFINED_WRITE_ONLY_",
			},
		},
	}
	rep, err := s.rawRequest([]map[string]any{action}, true)
	if err != nil {
		return err
	}
	if len(rep.Reply.Actions) == 0 {
		return errors.New("respuesta de login vacía")
	}
	a := rep.Reply.Actions[0]
	if a.Error.Description != "" && a.Error.Description != "XMO_NO_ERR" {
		return errors.New(friendlySgError(a.Error.Description))
	}
	if len(a.Callbacks) == 0 {
		return errors.New("login rechazado")
	}
	var p struct {
		ID    json.Number `json:"id"`
		Nonce any         `json:"nonce"`
	}
	dec := json.NewDecoder(bytes.NewReader(a.Callbacks[0].Parameters))
	dec.UseNumber()
	if err := dec.Decode(&p); err != nil || p.ID == "" || p.Nonce == nil {
		return errors.New(friendlySgError("XMO_AUTHENTICATION_ERR"))
	}
	s.sessionID = p.ID
	s.serverNonce = fmt.Sprint(p.Nonce)
	s.loggedIn = true
	return nil
}

// Login detecta automáticamente el cifrado (MD5 o SHA512) si no se conoce.
func (s *Sagemcom) Login() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loginLocked()
}

func (s *Sagemcom) loginLocked() error {
	if s.Host == "" || s.Pass == "" {
		return errors.New("falta configurar la IP y la contraseña del router (pestaña Ajustes)")
	}
	if s.Method != "" {
		return s.loginWith(s.Method)
	}
	var lastErr error
	for _, m := range []string{"md5", "sha512"} {
		err := s.loginWith(m)
		if err == nil {
			if s.onMethod != nil {
				go s.onMethod(m)
			}
			return nil
		}
		lastErr = err
		if strings.Contains(err.Error(), "bloqueado") || strings.Contains(err.Error(), "conectar") {
			break
		}
	}
	s.Method = ""
	return lastErr
}

// call ejecuta acciones con login automático y un reintento si la sesión caduca.
func (s *Sagemcom) call(actions []map[string]any) (*sgReply, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for attempt := 0; attempt < 2; attempt++ {
		if !s.loggedIn {
			if err := s.loginLocked(); err != nil {
				return nil, err
			}
		}
		rep, err := s.rawRequest(actions, false)
		if err == errInvalidSession {
			continue
		}
		return rep, err
	}
	return nil, errInvalidSession
}

func actionErr(rep *sgReply, i int) error {
	if i >= len(rep.Reply.Actions) {
		return errors.New("sin respuesta")
	}
	a := rep.Reply.Actions[i]
	if a.Error.Description != "" && a.Error.Description != "XMO_NO_ERR" {
		return errors.New(friendlySgError(a.Error.Description))
	}
	for _, cb := range a.Callbacks {
		if d := cb.Result.Description; d != "" && d != "XMO_NO_ERR" {
			return errors.New(friendlySgError(d))
		}
	}
	return nil
}

// GetValues lee varias rutas XPath de una vez. Devuelve valores y errores por posición.
func (s *Sagemcom) GetValues(xpaths []string) ([]json.RawMessage, []string) {
	vals := make([]json.RawMessage, len(xpaths))
	errs := make([]string, len(xpaths))
	if len(xpaths) == 0 {
		return vals, errs
	}
	actions := make([]map[string]any, len(xpaths))
	for i, xp := range xpaths {
		actions[i] = map[string]any{"id": i, "method": "getValue", "xpath": sgQuote(xp),
			"options": map[string]any{"capability-flags": map[string]bool{"interface": true}}}
	}
	rep, err := s.call(actions)
	if err != nil {
		for i := range errs {
			errs[i] = err.Error()
		}
		return vals, errs
	}
	for i := range xpaths {
		if e := actionErr(rep, i); e != nil {
			errs[i] = e.Error()
			continue
		}
		if len(rep.Reply.Actions[i].Callbacks) == 0 {
			errs[i] = "sin datos"
			continue
		}
		var p struct {
			Value json.RawMessage `json:"value"`
		}
		_ = json.Unmarshal(rep.Reply.Actions[i].Callbacks[0].Parameters, &p)
		vals[i] = p.Value
	}
	return vals, errs
}

func (s *Sagemcom) SetValue(xpath, value string) error {
	rep, err := s.call([]map[string]any{{
		"id": 0, "method": "setValue", "xpath": sgQuote(xpath),
		"parameters": map[string]string{"value": value}, "options": map[string]any{},
	}})
	if err != nil {
		return err
	}
	return actionErr(rep, 0)
}

// SetValues escribe varios parámetros en una sola petición.
func (s *Sagemcom) SetValues(items [][2]string) error {
	actions := make([]map[string]any, len(items))
	for i, it := range items {
		actions[i] = map[string]any{"id": i, "method": "setValue", "xpath": sgQuote(it[0]),
			"parameters": map[string]string{"value": it[1]}, "options": map[string]any{}}
	}
	rep, err := s.call(actions)
	if err != nil {
		return err
	}
	for i := range items {
		if e := actionErr(rep, i); e != nil {
			return fmt.Errorf("%s: %v", items[i][0], e)
		}
	}
	return nil
}

// AddChild añade un elemento a una lista (p. ej. una MAC al filtro del Wi-Fi).
func (s *Sagemcom) AddChild(xpath string, value json.RawMessage) error {
	var v any
	if err := json.Unmarshal(value, &v); err != nil {
		return err
	}
	rep, err := s.call([]map[string]any{{"id": 0, "method": "addChild", "xpath": sgQuote(xpath), "parameters": map[string]any{"value": v}}})
	if err != nil {
		return err
	}
	return actionErr(rep, 0)
}

// DeleteChild borra un elemento de una lista.
func (s *Sagemcom) DeleteChild(xpath string) error {
	rep, err := s.call([]map[string]any{{"id": 0, "method": "deleteChild", "xpath": sgQuote(xpath)}})
	if err != nil {
		return err
	}
	return actionErr(rep, 0)
}

func (s *Sagemcom) Reboot() error {
	rep, err := s.call([]map[string]any{{
		"id": 0, "method": "reboot", "xpath": "Device", "parameters": map[string]string{"source": "GUI"},
	}})
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.resetSession()
	s.mu.Unlock()
	return actionErr(rep, 0)
}

func (s *Sagemcom) SpeedTest() error {
	rep, err := s.call([]map[string]any{{
		"id": 0, "method": "speedTestClient", "xpath": "Device/IP/Diagnostics/SpeedTest",
		"parameters": map[string]bool{"BlockTraffic": false},
	}})
	if err != nil {
		return err
	}
	return actionErr(rep, 0)
}

// IsLoggedIn indica si hay sesión activa (con bloqueo, sin carreras de datos).
func (s *Sagemcom) IsLoggedIn() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loggedIn
}

func (s *Sagemcom) Logout() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.loggedIn {
		return
	}
	_, _ = s.rawRequest([]map[string]any{{"id": 0, "method": "logOut"}}, false)
	s.resetSession()
}
