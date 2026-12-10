//go:build !windows

package main

// Implementación mínima para probar la app fuera de Windows.

import (
	"encoding/base64"
	"errors"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

func platformName() string { return "other" }

func openBrowser(url string) { _ = exec.Command("xdg-open", url).Start() }

func protect(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	return "b64:" + base64.StdEncoding.EncodeToString([]byte(s)), nil
}

func unprotect(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, "b64:"))
	return string(b), err
}

var timeRe = regexp.MustCompile(`time[=<]([\d.]+)`)

func pingHost(host string, size int, df bool, timeoutMs int) (float64, bool, error) {
	args := []string{"-c1", "-W", strconv.Itoa((timeoutMs + 999) / 1000), "-s", strconv.Itoa(size)}
	if df {
		args = append(args, "-M", "do")
	}
	out, err := exec.Command("ping", append(args, host)...).CombinedOutput()
	m := timeRe.FindSubmatch(out)
	if err != nil || m == nil {
		return 0, false, errors.New("sin respuesta")
	}
	f, _ := strconv.ParseFloat(string(m[1]), 64)
	return f, true, nil
}

func localNetInfo() ([]Adapter, error) {
	ifs, _ := net.Interfaces()
	var res []Adapter
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		a := Adapter{Alias: i.Name, Desc: i.Name}
		addrs, _ := i.Addrs()
		for _, ad := range addrs {
			if ipn, ok := ad.(*net.IPNet); ok && ipn.IP.To4() != nil {
				a.IPv4 = ipn.IP.String()
			}
		}
		res = append(res, a)
	}
	return res, nil
}

var neighRe = regexp.MustCompile(`^(\d+\.\d+\.\d+\.\d+)\s+.*\blladdr\s+([0-9a-fA-F:]{17})`)

func arpTable() map[string]string {
	out := map[string]string{}
	b, err := exec.Command("ip", "neigh", "show").CombinedOutput()
	if err != nil {
		b, _ = exec.Command("arp", "-an").CombinedOutput()
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.Contains(line, "FAILED") || strings.Contains(line, "INCOMPLETE") {
			continue
		}
		if m := neighRe.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			out[m[1]] = m[2]
		}
	}
	return out
}

func wifiInfo() (*WifiInfo, error) { return nil, errors.New("solo Windows") }
func wifiScan() ([]WifiNet, error) { return nil, errors.New("solo Windows") }

func hiddenCmd(name string, args ...string) *exec.Cmd { return exec.Command(name, args...) }
func registerSchedTask(name, exe, args, sc string, every int) error {
	return errors.New("solo Windows")
}
func removeSchedTask(name string) error       { return nil }
func openAppWindow(url, key string) *exec.Cmd { return nil }

func killOtherInstances() {}

func closeAppWindows(key string) {}
func closeAllDracoWindows()      {}

func tailscaleCmd(args ...string) *exec.Cmd { return exec.Command("tailscale", args...) }
