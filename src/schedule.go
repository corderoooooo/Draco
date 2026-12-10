// Tareas programadas de Draco. Al activarlas se registran en el Programador de tareas de
// Windows, así que se ejecutan aunque Draco esté cerrado (lanzan "Draco.exe -run <tarea>").
package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type scheduleState struct {
	CleanEnabled    bool      `json:"clean_enabled"`
	CleanHours      int       `json:"clean_hours"`
	DefenderEnabled bool      `json:"defender_enabled"`
	DefenderDays    int       `json:"defender_days"`
	LastClean       time.Time `json:"last_clean"`
	LastCleanMsg    string    `json:"last_clean_msg"`
	LastDefender    time.Time `json:"last_defender"`
	LastDefenderMsg string    `json:"last_defender_msg"`
}

const taskClean = "DracoLimpieza"
const taskDefender = "DracoAnalisisDefender"

var schedMu sync.Mutex

func schedulePath() string { return filepath.Join(filepath.Dir(configPath()), "schedule.json") }

func loadSchedule() scheduleState {
	s := scheduleState{CleanHours: 24, DefenderDays: 7}
	if b, err := os.ReadFile(schedulePath()); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	if s.CleanHours <= 0 {
		s.CleanHours = 24
	}
	if s.DefenderDays <= 0 {
		s.DefenderDays = 7
	}
	return s
}
func saveSchedule(s scheduleState) {
	if b, err := json.Marshal(s); err == nil {
		_ = os.MkdirAll(filepath.Dir(schedulePath()), 0o755)
		_ = os.WriteFile(schedulePath(), b, 0o644)
	}
}

func humanBytes(n int64) string {
	f := float64(n)
	u := []string{"B", "KB", "MB", "GB", "TB"}
	i := 0
	for f >= 1024 && i < len(u)-1 {
		f /= 1024
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%d %s", n, u[i])
	}
	return fmt.Sprintf("%.1f %s", f, u[i])
}

// runCleanTask y runDefenderTask se ejecutan desde "Draco.exe -run <tarea>".
func runCleanTask() {
	var freed int64
	var removed, failed int
	for _, c := range cleanCategories() {
		for _, p := range c.Paths {
			f, rm, fl := cleanDir(p)
			freed += f
			removed += rm
			failed += fl
		}
	}
	schedMu.Lock()
	s := loadSchedule()
	s.LastClean = time.Now()
	s.LastCleanMsg = fmt.Sprintf("%s liberados (%d elementos) · %s", humanBytes(freed), removed, s.LastClean.Format("02/01 15:04"))
	saveSchedule(s)
	schedMu.Unlock()
}

func runDefenderTask() {
	found, _, err := defenderScan("quick")
	schedMu.Lock()
	s := loadSchedule()
	s.LastDefender = time.Now()
	switch {
	case err != nil:
		s.LastDefenderMsg = "error: " + err.Error()
	case found > 0:
		s.LastDefenderMsg = fmt.Sprintf("%d amenazas · %s", found, s.LastDefender.Format("02/01 15:04"))
	default:
		s.LastDefenderMsg = "sin amenazas · " + s.LastDefender.Format("02/01 15:04")
	}
	saveSchedule(s)
	schedMu.Unlock()
}

func (a *App) scheduleRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/health/schedule", a.guard(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			var req scheduleState
			if err := readBody(r, &req); err != nil {
				writeErrS(w, "petición no válida")
				return
			}
			schedMu.Lock()
			cur := loadSchedule()
			cur.CleanEnabled = req.CleanEnabled
			cur.DefenderEnabled = req.DefenderEnabled
			if req.CleanHours > 0 {
				cur.CleanHours = req.CleanHours
			}
			if req.DefenderDays > 0 {
				cur.DefenderDays = req.DefenderDays
			}
			saveSchedule(cur)
			schedMu.Unlock()
			if err := a.applyScheduleChecked(cur); err != nil {
				writeErrS(w, err.Error())
				return
			}
			writeJSON(w, map[string]any{"ok": true})
			return
		}
		writeJSON(w, loadSchedule())
	}))
}

// applyScheduleChecked aplica y devuelve error si el Programador de Windows falla.
func (a *App) applyScheduleChecked(s scheduleState) error {
	exe := a.exePath
	if exe == "" {
		exe, _ = os.Executable()
	}
	var err error
	if s.CleanEnabled {
		err = registerSchedTask(taskClean, exe, "-run clean", "HOURLY", s.CleanHours)
	} else {
		removeSchedTask(taskClean)
	}
	if err == nil && s.DefenderEnabled {
		err = registerSchedTask(taskDefender, exe, "-run defender", "DAILY", s.DefenderDays)
	} else if !s.DefenderEnabled {
		removeSchedTask(taskDefender)
	}
	if err != nil {
		return fmt.Errorf("no se pudo registrar la tarea en Windows: %v", err)
	}
	return nil
}
