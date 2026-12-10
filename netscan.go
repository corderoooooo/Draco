package main

import (
	"context"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// ScanDev es un dispositivo detectado en la red local sin usar el router.
type ScanDev struct {
	IP     string `json:"ip"`
	MAC    string `json:"mac"`
	Host   string `json:"host"`
	Online bool   `json:"online"`
	Self   bool   `json:"self"`
}

func normMACGo(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, "-", ":")
	return s
}

func isZeroMAC(m string) bool {
	return m == "" || m == "00:00:00:00:00:00" || m == "FF:FF:FF:FF:FF:FF"
}

// localIPv4Nets devuelve las redes IPv4 privadas (recortadas a /24) en las que escanear,
// más la IP propia de cada una.
func localIPv4Nets() (nets []*net.IPNet, selfIPs map[string]bool) {
	selfIPs = map[string]bool{}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipn.IP.To4()
			if ip4 == nil || !ip4.IsPrivate() {
				continue
			}
			selfIPs[ip4.String()] = true
			ones, _ := ipn.Mask.Size()
			// Recorta a /24 como mucho para no barrer miles de direcciones.
			mask := ipn.Mask
			if ones < 24 {
				mask = net.CIDRMask(24, 32)
			}
			n := &net.IPNet{IP: ip4.Mask(mask), Mask: mask}
			dup := false
			for _, e := range nets {
				if e.IP.Equal(n.IP) {
					dup = true
					break
				}
			}
			if !dup {
				nets = append(nets, n)
			}
		}
	}
	return
}

func hostsOf(n *net.IPNet) []string {
	var out []string
	ip := n.IP.Mask(n.Mask).To4()
	if ip == nil {
		return out
	}
	base := uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
	ones, _ := n.Mask.Size()
	count := uint32(1) << uint(32-ones)
	if count > 256 {
		count = 256
	}
	for i := uint32(1); i < count-1; i++ {
		a := base + i
		out = append(out, net.IPv4(byte(a>>24), byte(a>>16), byte(a>>8), byte(a)).String())
	}
	return out
}

// scanLAN hace un barrido de ping de la red local para poblar la tabla ARP, la lee y
// resuelve nombres. No necesita el router ni permisos de administrador.
func scanLAN() []ScanDev {
	nets, selfIPs := localIPv4Nets()
	var targets []string
	for _, n := range nets {
		targets = append(targets, hostsOf(n)...)
	}

	// Barrido de ping concurrente (puebla la cache ARP del sistema).
	online := sync.Map{}
	sem := make(chan struct{}, 96)
	var wg sync.WaitGroup
	for _, ip := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(ip string) {
			defer wg.Done()
			defer func() { <-sem }()
			if _, ok, _ := pingHost(ip, 16, false, 500); ok {
				online.Store(ip, true)
			}
		}(ip)
	}
	wg.Wait()
	time.Sleep(150 * time.Millisecond) // deja que el SO asiente la tabla ARP

	arp := arpTable() // ip -> mac (por SO)
	devs := map[string]*ScanDev{}
	for ip, mac := range arp {
		mac = normMACGo(mac)
		if isZeroMAC(mac) || net.ParseIP(ip).To4() == nil {
			continue
		}
		_, on := online.Load(ip)
		devs[ip] = &ScanDev{IP: ip, MAC: mac, Online: on}
	}
	// Añade las IP propias del PC aunque no estén en ARP.
	for ip := range selfIPs {
		if devs[ip] == nil {
			devs[ip] = &ScanDev{IP: ip, Online: true}
		}
		devs[ip].Self = true
		devs[ip].Online = true
	}

	// Resolución inversa de nombres, best-effort y en paralelo.
	var rwg sync.WaitGroup
	var mu sync.Mutex
	res := &net.Resolver{}
	for _, d := range devs {
		rwg.Add(1)
		go func(d *ScanDev) {
			defer rwg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
			defer cancel()
			names, err := res.LookupAddr(ctx, d.IP)
			if err == nil && len(names) > 0 {
				mu.Lock()
				d.Host = strings.TrimSuffix(strings.TrimSuffix(names[0], "."), ".local")
				mu.Unlock()
			}
		}(d)
	}
	rwg.Wait()

	out := make([]ScanDev, 0, len(devs))
	for _, d := range devs {
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Online != out[j].Online {
			return out[i].Online
		}
		return ipLess(out[i].IP, out[j].IP)
	})
	return out
}

func ipLess(a, b string) bool {
	a4, b4 := net.ParseIP(a).To4(), net.ParseIP(b).To4()
	if a4 == nil || b4 == nil {
		return a < b
	}
	for i := 0; i < 4; i++ {
		if a4[i] != b4[i] {
			return a4[i] < b4[i]
		}
	}
	return false
}
