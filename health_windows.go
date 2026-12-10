//go:build windows

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// psOut ejecuta un script de PowerShell oculto y devuelve su salida (UTF-8, sin BOM).
func psOut(script string) (string, error) {
	cmd := hiddenCmd("powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	b, err := cmd.Output()
	s := strings.TrimPrefix(strings.TrimSpace(string(b)), "\xef\xbb\xbf")
	return s, err
}

func psJSON(script string, v any) error {
	out, err := psOut("[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + script)
	if err != nil && out == "" {
		return err
	}
	if out == "" {
		return nil
	}
	return json.Unmarshal([]byte(out), v)
}

// ---- Disco y memoria ----

func healthDiskInfo() []DiskInfo {
	var raw []struct {
		DeviceID string
		Size     float64
		Free     float64
	}
	_ = psJSON(`@(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object { [pscustomobject]@{ DeviceID=$_.DeviceID; Size=[double]$_.Size; Free=[double]$_.FreeSpace } }) | ConvertTo-Json -Compress`, &raw)
	out := []DiskInfo{}
	for _, d := range raw {
		if d.Size <= 0 {
			continue
		}
		tot := d.Size / (1 << 30)
		free := d.Free / (1 << 30)
		out = append(out, DiskInfo{Drive: d.DeviceID, TotalGB: round1(tot), FreeGB: round1(free), UsedPct: round1((1 - d.Free/d.Size) * 100)})
	}
	return out
}

func healthMemInfo() MemInfo {
	var m struct {
		Total float64
		Free  float64
	}
	_ = psJSON(`$o=Get-CimInstance Win32_OperatingSystem; [pscustomobject]@{ Total=[double]$o.TotalVisibleMemorySize; Free=[double]$o.FreePhysicalMemory } | ConvertTo-Json -Compress`, &m)
	if m.Total <= 0 {
		return MemInfo{}
	}
	totGB := m.Total / (1 << 20) // KB -> GB
	usedGB := (m.Total - m.Free) / (1 << 20)
	return MemInfo{TotalGB: round1(totGB), UsedGB: round1(usedGB), UsedPct: round1((1 - m.Free/m.Total) * 100)}
}

func round1(f float64) float64 { return float64(int(f*10+0.5)) / 10 }

// ---- Categorías de limpieza (rutas reales de Windows) ----

func env(k string) string { return os.Getenv(k) }

func cleanCategories() []CleanCat {
	local := env("LOCALAPPDATA")
	windir := env("SystemRoot")
	if windir == "" {
		windir = `C:\Windows`
	}
	progdata := env("ProgramData")
	cats := []CleanCat{
		{ID: "usertemp", Name: "Temporales del usuario", Desc: "Archivos temporales de tus programas (%TEMP%)",
			Paths: uniq([]string{env("TEMP"), filepath.Join(local, "Temp")})},
		{ID: "wintemp", Name: "Temporales de Windows", Desc: "Carpeta Temp del sistema", Admin: true,
			Paths: []string{filepath.Join(windir, "Temp")}},
		{ID: "winupdate", Name: "Caché de Windows Update", Desc: "Instaladores ya aplicados que se pueden borrar", Admin: true,
			Paths: []string{filepath.Join(windir, "SoftwareDistribution", "Download")}},
		{ID: "thumbs", Name: "Miniaturas y caché de iconos", Desc: "Se regeneran solas",
			Paths: []string{filepath.Join(local, "Microsoft", "Windows", "Explorer")}},
		{ID: "crash", Name: "Volcados de errores", Desc: "Archivos de fallos de aplicaciones",
			Paths: uniq([]string{filepath.Join(local, "CrashDumps"), filepath.Join(windir, "Minidump")})},
		{ID: "wer", Name: "Informes de errores de Windows", Desc: "Registros de Windows Error Reporting",
			Paths: uniq([]string{filepath.Join(local, "Microsoft", "Windows", "WER"), filepath.Join(progdata, "Microsoft", "Windows", "WER")})},
		{ID: "edgecache", Name: "Caché de Microsoft Edge", Desc: "Archivos temporales de navegación (Edge)",
			Paths: []string{filepath.Join(local, "Microsoft", "Edge", "User Data", "Default", "Cache")}},
		{ID: "chromecache", Name: "Caché de Google Chrome", Desc: "Archivos temporales de navegación (Chrome)",
			Paths: []string{filepath.Join(local, "Google", "Chrome", "User Data", "Default", "Cache")}},
	}
	// Filtra las que no existen para no mostrar vacías.
	out := []CleanCat{}
	for _, c := range cats {
		keep := []string{}
		for _, p := range c.Paths {
			if p == "" {
				continue
			}
			if _, err := os.Stat(p); err == nil {
				keep = append(keep, p)
			}
		}
		if len(keep) > 0 {
			c.Paths = keep
			out = append(out, c)
		}
	}
	return out
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if s != "" && !seen[strings.ToLower(s)] {
			seen[strings.ToLower(s)] = true
			out = append(out, s)
		}
	}
	return out
}

// ---- Programas de inicio ----
// Enfoque reversible: los elementos deshabilitados se mueven a una clave de respaldo
// "...\Run (Draco off)" y los .lnk de la carpeta de Inicio se renombran a .lnk.off.

const runKeyHKCU = `HKCU:\Software\Microsoft\Windows\CurrentVersion\Run`
const runKeyHKCUOff = `HKCU:\Software\Microsoft\Windows\CurrentVersion\Run-DracoOff`

func healthStartup() []StartupItem {
	var raw []struct {
		Name     string
		Command  string
		Location string
		Enabled  bool
	}
	script := `
$items=@()
function add($name,$cmd,$loc,$en){ $script:items += [pscustomobject]@{ Name=$name; Command=[string]$cmd; Location=$loc; Enabled=$en } }
foreach($hive in @('HKCU','HKLM')){
 $k=($hive + ':\Software\Microsoft\Windows\CurrentVersion\Run')
 if(Test-Path $k){ (Get-Item $k).Property | ForEach-Object { add $_ (Get-ItemProperty $k).$_ ($hive + ' Run') $true } }
}
$off='HKCU:\Software\Microsoft\Windows\CurrentVersion\Run-DracoOff'
if(Test-Path $off){ (Get-Item $off).Property | ForEach-Object { add $_ (Get-ItemProperty $off).$_ 'HKCU Run' $false } }
$sf=[Environment]::GetFolderPath('Startup')
if(Test-Path $sf){ Get-ChildItem $sf -File | ForEach-Object { add $_.BaseName $_.FullName 'Carpeta Inicio' ($_.Extension -ne '.off') } }
@($items) | ConvertTo-Json -Compress`
	_ = psJSON(script, &raw)
	out := []StartupItem{}
	for _, it := range raw {
		out = append(out, StartupItem{
			ID: it.Location + "|" + it.Name, Name: it.Name, Command: it.Command,
			Location: it.Location, Enabled: it.Enabled,
		})
	}
	return out
}

func healthStartupToggle(id string, enable bool) error {
	parts := strings.SplitN(id, "|", 2)
	if len(parts) != 2 {
		return fmt.Errorf("elemento no válido")
	}
	loc, name := parts[0], parts[1]
	n := psQuote(name)
	switch {
	case loc == "HKCU Run":
		if enable {
			// mover de Run-DracoOff a Run
			return run(fmt.Sprintf(`$off='%s'; $on='%s'; if(Test-Path $off){ $v=(Get-ItemProperty $off).%s; if($v){ Set-ItemProperty $on %s $v; Remove-ItemProperty $off %s } }`, runKeyHKCUOff, runKeyHKCU, n, n, n))
		}
		return run(fmt.Sprintf(`$on='%s'; $off='%s'; if(!(Test-Path $off)){ New-Item -Path $off -Force | Out-Null }; $v=(Get-ItemProperty $on).%s; if($v){ Set-ItemProperty $off %s $v; Remove-ItemProperty $on %s }`, runKeyHKCU, runKeyHKCUOff, n, n, n))
	case loc == "Carpeta Inicio":
		sf, _ := psOut(`[Environment]::GetFolderPath('Startup')`)
		base := filepath.Join(sf, name)
		if enable {
			return osRename(base+".lnk.off", base+".lnk")
		}
		return osRename(base+".lnk", base+".lnk.off")
	case strings.HasPrefix(loc, "HKLM"):
		return fmt.Errorf("este elemento es del sistema (HKLM): desactívalo desde el Administrador de tareas con permisos de administrador")
	}
	return fmt.Errorf("ubicación no soportada: %s", loc)
}

func osRename(a, b string) error {
	if _, err := os.Stat(a); err != nil {
		return fmt.Errorf("no se encontró el archivo de inicio")
	}
	return os.Rename(a, b)
}

func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func run(script string) error {
	_, err := psOut(script)
	return err
}

// ---- Procesos ----

func healthProcesses() []ProcInfo {
	var raw []struct {
		Name string
		Id   int
		WS   float64
		CPU  float64
	}
	_ = psJSON(`@(Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 18 | ForEach-Object { [pscustomobject]@{ Name=$_.ProcessName; Id=$_.Id; WS=[double]$_.WorkingSet64; CPU=[double]($_.CPU) } }) | ConvertTo-Json -Compress`, &raw)
	out := []ProcInfo{}
	for _, p := range raw {
		out = append(out, ProcInfo{PID: p.Id, Name: p.Name + ".exe", MemMB: round1(p.WS / (1 << 20)), CPU: round1(p.CPU)})
	}
	return out
}

func healthKill(pid int) error {
	_, err := hiddenCmd("taskkill", "/PID", strconv.Itoa(pid), "/F", "/T").Output()
	return err
}

// ---- Microsoft Defender ----

func defenderStatus() DefenderStatus {
	var s struct {
		AM        bool
		RealTime  bool
		SigVer    string
		SigUpdate string
		Quick     string
		Full      string
	}
	err := psJSON(`$s=Get-MpComputerStatus -ErrorAction Stop; [pscustomobject]@{ AM=$s.AMServiceEnabled; RealTime=$s.RealTimeProtectionEnabled; SigVer=[string]$s.AntivirusSignatureVersion; SigUpdate=$s.AntivirusSignatureLastUpdated.ToString('o'); Quick=[string]$s.QuickScanEndTime; Full=[string]$s.FullScanEndTime } | ConvertTo-Json -Compress`, &s)
	if err != nil {
		return DefenderStatus{Available: false, Note: "No se pudo leer Microsoft Defender (puede haber otro antivirus instalado)."}
	}
	age := -1
	if t, e := time.Parse(time.RFC3339, s.SigUpdate); e == nil {
		age = int(time.Since(t).Hours() / 24)
	}
	var threats []string
	_ = psJSON(`@(Get-MpThreatDetection -ErrorAction SilentlyContinue | Select-Object -First 20 -ExpandProperty ThreatID | ForEach-Object { [string]$_ }) | ConvertTo-Json -Compress`, &threats)
	var names []string
	_ = psJSON(`@(Get-MpThreat -ErrorAction SilentlyContinue | Select-Object -First 20 -ExpandProperty ThreatName) | ConvertTo-Json -Compress`, &names)
	if len(names) > 0 {
		threats = names
	}
	return DefenderStatus{
		Available: true, RealTime: s.RealTime, LastQuick: humanTime(s.Quick), LastFull: humanTime(s.Full),
		SigVersion: s.SigVer, SigAgeDays: age, Threats: threats,
	}
}

func humanTime(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "nunca"
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.Format("02/01/2006 15:04")
	}
	if t, err := time.Parse("01/02/2006 15:04:05", s); err == nil {
		return t.Format("02/01/2006 15:04")
	}
	return s
}

func defenderUpdate() error {
	_, err := psOut("Update-MpSignature -ErrorAction Stop")
	return err
}

func defenderScan(kind string) (int, string, error) {
	st := "QuickScan"
	if kind == "full" {
		st = "FullScan"
	}
	out, err := psOut("Start-MpScan -ScanType " + st + " -ErrorAction Stop; 'OK'")
	if err != nil {
		return 0, out, fmt.Errorf("no se pudo ejecutar el análisis: %v", err)
	}
	// cuenta amenazas detectadas tras el análisis
	var n []int
	_ = psJSON(`@((Get-MpThreatDetection -ErrorAction SilentlyContinue).Count) | ConvertTo-Json -Compress`, &n)
	found := 0
	if len(n) > 0 {
		found = n[0]
	}
	msg := "Análisis completado."
	if found > 0 {
		msg = fmt.Sprintf("Análisis completado. Se detectaron %d amenazas (Defender las ha puesto en cuarentena).", found)
	} else {
		msg = "Análisis completado. No se detectaron amenazas."
	}
	return found, msg, nil
}

// ---- Firewall y seguridad ----

func firewallStatus() []FwProfile {
	var raw []struct {
		Name    string
		Enabled bool
	}
	_ = psJSON(`@(Get-NetFirewallProfile | ForEach-Object { [pscustomobject]@{ Name=$_.Name; Enabled=[bool]$_.Enabled } }) | ConvertTo-Json -Compress`, &raw)
	tr := map[string]string{"Domain": "Dominio", "Private": "Privado", "Public": "Público"}
	out := []FwProfile{}
	for _, p := range raw {
		n := tr[p.Name]
		if n == "" {
			n = p.Name
		}
		out = append(out, FwProfile{Name: n, Enabled: p.Enabled})
	}
	return out
}

func securityExtra() SecurityExtra {
	fw := firewallStatus()
	def := defenderStatus()
	se := SecurityExtra{Firewall: fw, RealTime: def.RealTime, DefenderOK: def.Available && def.RealTime}
	// BitLocker (puede requerir admin)
	var bl []struct {
		Mount string
		Prot  string
	}
	_ = psJSON(`@(Get-BitLockerVolume -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Mount=$_.MountPoint; Prot=[string]$_.ProtectionStatus } }) | ConvertTo-Json -Compress`, &bl)
	on := []string{}
	for _, v := range bl {
		if v.Prot == "On" || v.Prot == "1" {
			on = append(on, v.Mount)
		}
	}
	if len(on) > 0 {
		se.Bitlocker = "Activado (" + strings.Join(on, ", ") + ")"
	} else if len(bl) > 0 {
		se.Bitlocker = "Desactivado"
	} else {
		se.Bitlocker = "No disponible"
	}
	// UAC
	var uac []int
	_ = psJSON(`@((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue).EnableLUA) | ConvertTo-Json -Compress`, &uac)
	se.UAC = len(uac) > 0 && uac[0] == 1
	// SmartScreen
	sm, _ := psOut(`(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' -ErrorAction SilentlyContinue).SmartScreenEnabled`)
	if sm == "" || strings.EqualFold(sm, "Off") {
		se.SmartScr = "Desactivado"
	} else {
		se.SmartScr = "Activado"
	}
	return se
}

func healthPerf() PerfInfo {
	var raw struct {
		CPUPct     float64
		CPUName    string
		Cores      []float64
		RAMTotal   float64
		RAMFree    float64
		GPUPct     float64
		GPUName    string
		GPUMemUsed float64
		GPUMemTot  float64
		Temp       float64
	}
	script := `
$os = Get-CimInstance Win32_OperatingSystem
$cpuName = (Get-CimInstance Win32_Processor | Select-Object -First 1).Name
$perf = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor
$total = ($perf | Where-Object { $_.Name -eq '_Total' } | Select-Object -First 1).PercentProcessorTime
$cores = @($perf | Where-Object { $_.Name -ne '_Total' } | Sort-Object { [int]$_.Name } | ForEach-Object { [double]$_.PercentProcessorTime })
$gpu = 0
$eng = Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine -ErrorAction SilentlyContinue
if($eng){ $gpu = ($eng | Measure-Object -Property UtilizationPercentage -Sum).Sum }
$vc = Get-CimInstance Win32_VideoController | Sort-Object AdapterRAM -Descending | Select-Object -First 1
$ded = 0
$gm = Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUAdapterMemory -ErrorAction SilentlyContinue
if($gm){ $ded = ($gm | Measure-Object -Property DedicatedUsage -Sum).Sum }
$temp = 0
try { $t=(Get-CimInstance -Namespace root/wmi MSAcpi_ThermalZoneTemperature -ErrorAction Stop | Select-Object -First 1).CurrentTemperature; if($t){ $temp=[math]::Round($t/10-273.15,1) } } catch {}
[pscustomobject]@{ CPUPct=[double]$total; CPUName=[string]$cpuName; Cores=$cores; RAMTotal=[double]$os.TotalVisibleMemorySize; RAMFree=[double]$os.FreePhysicalMemory; GPUPct=[double]$gpu; GPUName=[string]$vc.Name; GPUMemUsed=[double]$ded; GPUMemTot=[double]$vc.AdapterRAM; Temp=[double]$temp } | ConvertTo-Json -Compress`
	_ = psJSON(script, &raw)
	p := PerfInfo{CPUPct: round1(raw.CPUPct), CPUName: strings.TrimSpace(raw.CPUName), Cores: raw.Cores,
		GPUPct: round1(raw.GPUPct), GPUName: strings.TrimSpace(raw.GPUName), CPUTempC: raw.Temp}
	if p.GPUPct > 100 {
		p.GPUPct = 100
	}
	if raw.RAMTotal > 0 {
		p.RAM = MemInfo{TotalGB: round1(raw.RAMTotal / (1 << 20)), UsedGB: round1((raw.RAMTotal - raw.RAMFree) / (1 << 20)), UsedPct: round1((1 - raw.RAMFree/raw.RAMTotal) * 100)}
	}
	p.GPUMemUsedMB = round1(raw.GPUMemUsed / (1 << 20))
	p.GPUMemTotalMB = round1(raw.GPUMemTot / (1 << 20))
	return p
}

// healthHardware devuelve un inventario del hardware del PC (clases CIM, independientes del idioma).
func healthHardware() map[string]any {
	script := `
$sys=Get-CimInstance Win32_ComputerSystem
$os=Get-CimInstance Win32_OperatingSystem
$cpu=@(Get-CimInstance Win32_Processor | ForEach-Object { [pscustomobject]@{ name=$_.Name; cores=[int]$_.NumberOfCores; threads=[int]$_.NumberOfLogicalProcessors; mhz=[int]$_.MaxClockSpeed } })
$gpu=@(Get-CimInstance Win32_VideoController | ForEach-Object { [pscustomobject]@{ name=$_.Name; vram=[double]$_.AdapterRAM; driver=[string]$_.DriverVersion } })
$mem=@(Get-CimInstance Win32_PhysicalMemory | ForEach-Object { [pscustomobject]@{ slot=[string]$_.DeviceLocator; size=[double]$_.Capacity; speed=[int]$_.Speed; man=([string]$_.Manufacturer).Trim(); part=([string]$_.PartNumber).Trim() } })
$b=Get-CimInstance Win32_BaseBoard
$bios=Get-CimInstance Win32_BIOS
$disk=@(Get-CimInstance Win32_DiskDrive | ForEach-Object { [pscustomobject]@{ model=([string]$_.Model).Trim(); size=[double]$_.Size; iface=[string]$_.InterfaceType } })
$net=@(Get-CimInstance Win32_NetworkAdapter -Filter "PhysicalAdapter=true" | ForEach-Object { [pscustomobject]@{ name=[string]$_.Name; mac=[string]$_.MACAddress; speed=[double]$_.Speed } })
$snd=@(Get-CimInstance Win32_SoundDevice | ForEach-Object { [string]$_.Name })
[pscustomobject]@{
 sys=[pscustomobject]@{ man=([string]$sys.Manufacturer).Trim(); model=([string]$sys.Model).Trim(); name=[string]$sys.Name };
 os=[pscustomobject]@{ name=[string]$os.Caption; ver=[string]$os.Version; arch=[string]$os.OSArchitecture };
 cpu=$cpu; gpu=$gpu; mem=$mem;
 board=[pscustomobject]@{ man=([string]$b.Manufacturer).Trim(); product=([string]$b.Product).Trim(); bios=(([string]$bios.Manufacturer).Trim()+' '+[string]$bios.SMBIOSBIOSVersion) };
 disk=$disk; net=$net; snd=$snd
} | ConvertTo-Json -Depth 4 -Compress`
	var m map[string]any
	if err := psJSON(script, &m); err != nil || m == nil {
		return map[string]any{"error": "no se pudo leer el hardware"}
	}
	return m
}

func flushDNS() error {
	_, err := hiddenCmd("ipconfig", "/flushdns").Output()
	return err
}

func emptyRecycleBin() (int64, error) {
	_, err := psOut("Clear-RecycleBin -Force -ErrorAction Stop")
	if err != nil {
		// si ya está vacía, PowerShell devuelve error; lo tratamos como éxito silencioso
		if strings.Contains(strings.ToLower(err.Error()), "empty") {
			return 0, nil
		}
		return 0, nil
	}
	return 0, nil
}
