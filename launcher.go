// Launcher de Draco: muestra los módulos integrados y los arranca como procesos
// independientes (el mismo Draco.exe ejecutado con -serve), cada uno en su ventana.
package main

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"time"
)

type ModuleManifest struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Desc  string `json:"desc"`
	Icon  string `json:"icon"`
	Badge string `json:"badge"`
	Role  string `json:"role"`
	Port  int    `json:"port"`
}

// builtinModules: los módulos que trae Draco. Para añadir uno nuevo se amplía esta lista
// (y su código) y se recompila.
func builtinModules() []ModuleManifest {
	return []ModuleManifest{
		{ID: "hub", Name: "Draco Hub", Icon: "🛰️", Badge: "", Role: "hub", Port: 8790,
			Desc: "Panel de red: router, Pi‑hole, dispositivos, VPN (Tailscale), Tor y diagnóstico."},
		{ID: "health", Name: "Draco Health", Icon: "🩺", Badge: "", Role: "health", Port: 8791,
			Desc: "Rendimiento y seguridad del PC: limpieza, inicio, procesos y antivirus."},
		{ID: "audit", Name: "Draco Audit", Icon: "🛡️", Badge: "", Role: "audit", Port: 8792,
			Desc: "Auditoría defensiva de tu red: dispositivos, puertos abiertos y recomendaciones de seguridad."},
		{ID: "feed", Name: "Draco Feed", Icon: "📰", Badge: "", Role: "feed", Port: 8793,
			Desc: "Novedades de ciberseguridad: noticias, CVE recientes, vulnerabilidades explotadas y consejos."},
		{ID: "homelab", Name: "Draco Homelab", Icon: "🍓", Badge: "", Role: "homelab", Port: 8794,
			Desc: "Panel de tu Raspberry: CPU, RAM y temperatura en vivo, estado de servicios y reinicio por SSH."},
	}
}

func (a *App) findModule(id string) *ModuleManifest {
	for _, m := range builtinModules() {
		if m.ID == id {
			mm := m
			return &mm
		}
	}
	return nil
}

// launchModule arranca (o reutiliza) el proceso del módulo y abre su ventana.
func (a *App) launchModule(m *ModuleManifest) error {
	url := fmt.Sprintf("http://127.0.0.1:%d/", m.Port)
	// ¿Ya está en marcha esta misma versión? Entonces solo abrimos otra ventana.
	c := &http.Client{Timeout: 1500 * time.Millisecond}
	if resp, e := c.Get(url + "__instance"); e == nil {
		resp.Body.Close()
		if resp.StatusCode == 200 {
			openAppWindow(url, strconv.Itoa(m.Port))
			return nil
		}
	}
	// El propio Draco.exe se relanza en el rol del módulo.
	cmd := exec.Command(a.exePath, "-serve", m.Role, "-port", strconv.Itoa(m.Port))
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("no se pudo arrancar el módulo: %v", err)
	}
	a.mu.Lock()
	if a.children == nil {
		a.children = map[string]*os.Process{}
	}
	a.children[m.ID] = cmd.Process
	a.mu.Unlock()
	return nil
}

func (a *App) launcherRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/modules", a.guard(func(w http.ResponseWriter, r *http.Request) {
		mods := builtinModules()
		view := make([]map[string]any, 0, len(mods))
		for _, m := range mods {
			view = append(view, map[string]any{"id": m.ID, "name": m.Name, "desc": m.Desc, "icon": m.Icon, "badge": m.Badge})
		}
		writeJSON(w, map[string]any{"modules": view})
	}))
	mux.HandleFunc("/api/launch", a.guard(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID string `json:"id"`
		}
		if err := readBody(r, &req); err != nil {
			writeErrS(w, "petición no válida")
			return
		}
		m := a.findModule(req.ID)
		if m == nil {
			writeErrS(w, "módulo no encontrado")
			return
		}
		if err := a.launchModule(m); err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	}))
}
