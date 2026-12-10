//go:build !windows

package main

// Implementación de prueba de Draco Health fuera de Windows (datos de ejemplo).

import (
	"os"
	"path/filepath"
	"time"
)

func healthDiskInfo() []DiskInfo {
	return []DiskInfo{
		{Drive: "C:", TotalGB: 476.9, FreeGB: 112.3, UsedPct: 76.5},
		{Drive: "D:", TotalGB: 931.5, FreeGB: 640.0, UsedPct: 31.3},
	}
}
func healthMemInfo() MemInfo { return MemInfo{TotalGB: 16.0, UsedGB: 9.8, UsedPct: 61.0} }

func cleanCategories() []CleanCat {
	tmp := os.TempDir()
	return []CleanCat{
		{ID: "usertemp", Name: "Temporales del usuario", Desc: "Archivos temporales de tus programas", Paths: []string{filepath.Join(tmp, "draco-demo")}},
		{ID: "wintemp", Name: "Temporales de Windows", Desc: "Carpeta Temp del sistema", Paths: []string{"/tmp/draco-demo2"}, Admin: true},
	}
}
func healthStartup() []StartupItem {
	return []StartupItem{
		{ID: "run|Steam", Name: "Steam", Command: "C:\\Steam\\steam.exe -silent", Location: "HKCU Run", Enabled: true},
		{ID: "run|OneDrive", Name: "OneDrive", Command: "C:\\...\\OneDrive.exe /background", Location: "HKCU Run", Enabled: true},
		{ID: "run|Spotify", Name: "Spotify", Command: "C:\\...\\Spotify.exe", Location: "HKCU Run", Enabled: false},
	}
}
func healthStartupToggle(id string, enable bool) error { return nil }

func healthProcesses() []ProcInfo {
	return []ProcInfo{
		{PID: 1234, Name: "chrome.exe", MemMB: 1820.4, CPU: 6.2},
		{PID: 2200, Name: "Code.exe", MemMB: 940.1, CPU: 3.1},
		{PID: 55, Name: "explorer.exe", MemMB: 180.0, CPU: 0.4},
	}
}
func healthKill(pid int) error { return nil }

func defenderStatus() DefenderStatus {
	return DefenderStatus{Available: true, RealTime: true, LastQuick: "hace 2 días", LastFull: "hace 20 días",
		SigVersion: "1.405.1234.0", SigAgeDays: 1, Threats: nil, Note: "(demo)"}
}
func defenderUpdate() error { return nil }
func defenderScan(kind string) (int, string, error) {
	time.Sleep(3 * time.Second)
	return 0, "Análisis de demostración completado. Sin amenazas.", nil
}
func firewallStatus() []FwProfile {
	return []FwProfile{{"Dominio", true}, {"Privado", true}, {"Público", true}}
}
func securityExtra() SecurityExtra {
	return SecurityExtra{Firewall: firewallStatus(), RealTime: true, Bitlocker: "Activado (C:)", SmartScr: "Activado", UAC: true, DefenderOK: true}
}
func healthHardware() map[string]any {
	return map[string]any{
		"sys": map[string]any{"man": "ASUS (demo)", "model": "System Product Name", "name": "DESKTOP-DEMO"},
		"os":  map[string]any{"name": "Windows 11 Pro (demo)", "ver": "10.0.22631", "arch": "64 bits"},
		"cpu": []any{map[string]any{"name": "Intel Core i7-12700", "cores": 12, "threads": 20, "mhz": 2100}},
		"gpu": []any{map[string]any{"name": "NVIDIA GeForce RTX 3060", "vram": 12884901888.0, "driver": "31.0.15.3623"}},
		"mem": []any{
			map[string]any{"slot": "DIMM A1", "size": 8589934592.0, "speed": 3200, "man": "Corsair", "part": "CMK16"},
			map[string]any{"slot": "DIMM B1", "size": 8589934592.0, "speed": 3200, "man": "Corsair", "part": "CMK16"},
		},
		"board": map[string]any{"man": "ASUSTeK", "product": "PRIME B660M", "bios": "American Megatrends 2003"},
		"disk":  []any{map[string]any{"model": "Samsung SSD 980 1TB", "size": 1000204886016.0, "iface": "SCSI"}},
		"net":   []any{map[string]any{"name": "Realtek Gaming GbE", "mac": "AA:BB:CC:DD:EE:FF", "speed": 1000000000.0}},
		"snd":   []any{"Realtek High Definition Audio"},
	}
}

func flushDNS() error                 { return nil }
func emptyRecycleBin() (int64, error) { return 0, nil }

func round1(f float64) float64 { return float64(int(f*10+0.5)) / 10 }
func clamp01(f float64) float64 {
	if f < 0 {
		return 0
	}
	if f > 100 {
		return 100
	}
	return f
}
func healthPerf() PerfInfo {
	// Valores que varían un poco en cada llamada para ver moverse las gráficas en la demo.
	j := func(base, amp float64) float64 {
		return base + amp*(float64(time.Now().UnixNano()%1000)/1000.0-0.5)
	}
	cores := []float64{}
	for i := 0; i < 8; i++ {
		cores = append(cores, round1(clamp01(j(28, 50))))
	}
	return PerfInfo{
		CPUPct: round1(clamp01(j(32, 30))), CPUName: "Intel Core i7-12700 (demo)", Cores: cores,
		RAM:    MemInfo{TotalGB: 16, UsedGB: round1(j(9.5, 1.2)), UsedPct: round1(clamp01(j(60, 10)))},
		GPUPct: round1(clamp01(j(22, 40))), GPUName: "NVIDIA GeForce RTX 3060 (demo)",
		GPUMemUsedMB: round1(j(2600, 600)), GPUMemTotalMB: 12288, CPUTempC: round1(j(52, 8)),
	}
}
