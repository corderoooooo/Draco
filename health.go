// Draco Health — módulo de rendimiento y seguridad del PC.
// La lógica común (limpieza de temporales, estado del análisis) vive aquí;
// las operaciones propias del sistema están en health_windows.go / health_other.go.
package main

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// ---- Tipos compartidos con la interfaz ----

type DiskInfo struct {
	Drive   string  `json:"drive"`
	TotalGB float64 `json:"total_gb"`
	FreeGB  float64 `json:"free_gb"`
	UsedPct float64 `json:"used_pct"`
}
type MemInfo struct {
	TotalGB float64 `json:"total_gb"`
	UsedGB  float64 `json:"used_gb"`
	UsedPct float64 `json:"used_pct"`
}
type PerfInfo struct {
	CPUPct        float64   `json:"cpu_pct"`
	CPUName       string    `json:"cpu_name"`
	Cores         []float64 `json:"cores"`
	RAM           MemInfo   `json:"ram"`
	GPUPct        float64   `json:"gpu_pct"`
	GPUName       string    `json:"gpu_name"`
	GPUMemUsedMB  float64   `json:"gpu_mem_used_mb"`
	GPUMemTotalMB float64   `json:"gpu_mem_total_mb"`
	CPUTempC      float64   `json:"cpu_temp_c"` // 0 si no disponible
}
type CleanCat struct {
	ID    string   `json:"id"`
	Name  string   `json:"name"`
	Desc  string   `json:"desc"`
	Paths []string `json:"-"`
	Admin bool     `json:"admin"` // puede necesitar permisos de administrador
}
type CleanScanRow struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Desc  string `json:"desc"`
	Admin bool   `json:"admin"`
	Bytes int64  `json:"bytes"`
	Count int    `json:"count"`
}
type StartupItem struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Command  string `json:"command"`
	Location string `json:"location"`
	Enabled  bool   `json:"enabled"`
}
type ProcInfo struct {
	PID   int     `json:"pid"`
	Name  string  `json:"name"`
	MemMB float64 `json:"mem_mb"`
	CPU   float64 `json:"cpu"`
}
type DefenderStatus struct {
	Available  bool     `json:"available"`
	RealTime   bool     `json:"realtime"`
	LastQuick  string   `json:"last_quick"`
	LastFull   string   `json:"last_full"`
	SigVersion string   `json:"sig_version"`
	SigAgeDays int      `json:"sig_age_days"`
	Threats    []string `json:"threats"`
	Note       string   `json:"note"`
}
type FwProfile struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}
type SecurityExtra struct {
	Firewall   []FwProfile `json:"firewall"`
	RealTime   bool        `json:"realtime"`
	Bitlocker  string      `json:"bitlocker"`
	SmartScr   string      `json:"smartscreen"`
	UAC        bool        `json:"uac"`
	DefenderOK bool        `json:"defender_ok"`
}

// ---- Estado del análisis antivirus (en curso) ----

type scanState struct {
	mu      sync.Mutex
	running bool
	kind    string
	started time.Time
	done    bool
	found   int
	output  string
	err     string
}

var antiScan scanState

// ---- Limpieza: recorrer y sumar / borrar ----

func dirUsage(dir string) (bytes int64, count int) {
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return 0, 0
	}
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if p == dir {
			return nil
		}
		if !d.IsDir() {
			if fi, e := d.Info(); e == nil {
				bytes += fi.Size()
				count++
			}
		}
		return nil
	})
	return
}

// cleanDir borra el CONTENIDO de dir (no el propio dir). Salta lo que esté en uso.
func cleanDir(dir string) (freed int64, removed int, failed int) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		full := filepath.Join(dir, e.Name())
		var sz int64
		if e.IsDir() {
			sz, _ = dirUsage(full)
		} else if fi, err := e.Info(); err == nil {
			sz = fi.Size()
		}
		if err := os.RemoveAll(full); err != nil {
			failed++
			continue
		}
		freed += sz
		removed++
	}
	return
}

func catByID(id string) *CleanCat {
	for _, c := range cleanCategories() {
		if c.ID == id {
			cc := c
			return &cc
		}
	}
	return nil
}

// ---- Rutas HTTP del módulo ----

func (a *App) healthRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/health/overview", a.guard(func(w http.ResponseWriter, r *http.Request) {
		disks := healthDiskInfo()
		mem := healthMemInfo()
		// temporales acumulados (suma rápida de todas las categorías)
		var tmp int64
		for _, c := range cleanCategories() {
			for _, p := range c.Paths {
				b, _ := dirUsage(p)
				tmp += b
			}
		}
		def := defenderStatus()
		fw := firewallStatus()
		startup := healthStartup()
		fwOK := true
		for _, p := range fw {
			if !p.Enabled {
				fwOK = false
			}
		}
		// Puntuación de salud sencilla (0-100).
		score := 100
		for _, d := range disks {
			if d.UsedPct > 90 {
				score -= 15
			} else if d.UsedPct > 80 {
				score -= 7
			}
		}
		if mem.UsedPct > 90 {
			score -= 10
		}
		if tmp > 5<<30 {
			score -= 10
		} else if tmp > 1<<30 {
			score -= 4
		}
		if def.Available && !def.RealTime {
			score -= 20
		}
		if def.Available && def.SigAgeDays > 7 {
			score -= 8
		}
		if !fwOK {
			score -= 12
		}
		if len(startup) > 12 {
			score -= 6
		}
		if score < 0 {
			score = 0
		}
		writeJSON(w, map[string]any{
			"score": score, "disks": disks, "mem": mem,
			"temp_bytes": tmp, "defender": def, "firewall": fw,
			"firewall_ok": fwOK, "startup_count": len(startup),
		})
	}))

	mux.HandleFunc("/api/health/clean/scan", a.guard(func(w http.ResponseWriter, r *http.Request) {
		cats := cleanCategories()
		rows := make([]CleanScanRow, 0, len(cats))
		var mu sync.Mutex
		var wg sync.WaitGroup
		for _, c := range cats {
			wg.Add(1)
			go func(c CleanCat) {
				defer wg.Done()
				var b int64
				var n int
				for _, p := range c.Paths {
					bb, nn := dirUsage(p)
					b += bb
					n += nn
				}
				mu.Lock()
				rows = append(rows, CleanScanRow{c.ID, c.Name, c.Desc, c.Admin, b, n})
				mu.Unlock()
			}(c)
		}
		wg.Wait()
		sort.Slice(rows, func(i, j int) bool { return rows[i].Bytes > rows[j].Bytes })
		writeJSON(w, map[string]any{"categories": rows})
	}))

	mux.HandleFunc("/api/health/clean/run", a.guard(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Categories []string `json:"categories"`
		}
		if err := readBody(r, &req); err != nil {
			writeErrS(w, "petición no válida")
			return
		}
		var totalFreed int64
		var totalRemoved, totalFailed int
		results := []map[string]any{}
		for _, id := range req.Categories {
			c := catByID(id)
			if c == nil {
				continue
			}
			var freed int64
			var removed, failed int
			for _, p := range c.Paths {
				f, rm, fl := cleanDir(p)
				freed += f
				removed += rm
				failed += fl
			}
			totalFreed += freed
			totalRemoved += removed
			totalFailed += failed
			results = append(results, map[string]any{"id": id, "name": c.Name, "freed": freed, "removed": removed, "failed": failed})
		}
		writeJSON(w, map[string]any{"freed": totalFreed, "removed": totalRemoved, "failed": totalFailed, "results": results})
	}))

	mux.HandleFunc("/api/health/startup", a.guard(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"items": healthStartup()})
	}))
	mux.HandleFunc("/api/health/startup/toggle", a.guard(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     string `json:"id"`
			Enable bool   `json:"enable"`
		}
		if err := readBody(r, &req); err != nil {
			writeErrS(w, "petición no válida")
			return
		}
		if err := healthStartupToggle(req.ID, req.Enable); err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	}))

	mux.HandleFunc("/api/health/processes", a.guard(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"processes": healthProcesses()})
	}))
	mux.HandleFunc("/api/health/process/kill", a.guard(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			PID int `json:"pid"`
		}
		if err := readBody(r, &req); err != nil {
			writeErrS(w, "petición no válida")
			return
		}
		if err := healthKill(req.PID); err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	}))

	mux.HandleFunc("/api/health/defender", a.guard(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"status": defenderStatus()})
	}))
	mux.HandleFunc("/api/health/defender/update", a.guard(func(w http.ResponseWriter, r *http.Request) {
		if err := defenderUpdate(); err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	}))
	mux.HandleFunc("/api/health/defender/scan", a.guard(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Kind string `json:"kind"` // quick | full
		}
		_ = readBody(r, &req)
		antiScan.mu.Lock()
		if antiScan.running {
			antiScan.mu.Unlock()
			writeErrS(w, "ya hay un análisis en curso")
			return
		}
		antiScan.running = true
		antiScan.kind = req.Kind
		antiScan.started = time.Now()
		antiScan.done = false
		antiScan.found = 0
		antiScan.output = ""
		antiScan.err = ""
		antiScan.mu.Unlock()
		go func(kind string) {
			found, out, err := defenderScan(kind)
			antiScan.mu.Lock()
			antiScan.running = false
			antiScan.done = true
			antiScan.found = found
			antiScan.output = out
			if err != nil {
				antiScan.err = err.Error()
			}
			antiScan.mu.Unlock()
		}(req.Kind)
		writeJSON(w, map[string]any{"ok": true})
	}))
	mux.HandleFunc("/api/health/defender/scan/status", a.guard(func(w http.ResponseWriter, r *http.Request) {
		antiScan.mu.Lock()
		defer antiScan.mu.Unlock()
		writeJSON(w, map[string]any{
			"running": antiScan.running, "done": antiScan.done, "kind": antiScan.kind,
			"found": antiScan.found, "output": antiScan.output, "error": antiScan.err,
			"elapsed": int(time.Since(antiScan.started).Seconds()),
		})
	}))

	mux.HandleFunc("/api/health/perf", a.guard(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"perf": healthPerf()})
	}))

	mux.HandleFunc("/api/health/hardware", a.guard(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"hw": healthHardware()})
	}))

	mux.HandleFunc("/api/health/security", a.guard(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"security": securityExtra()})
	}))

	mux.HandleFunc("/api/health/flushdns", a.guard(func(w http.ResponseWriter, r *http.Request) {
		if err := flushDNS(); err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	}))
	mux.HandleFunc("/api/health/emptybin", a.guard(func(w http.ResponseWriter, r *http.Request) {
		freed, err := emptyRecycleBin()
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "freed": freed})
	}))
}

func writeErrS(w http.ResponseWriter, s string) { writeErr(w, errors.New(s)) }
