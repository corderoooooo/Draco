package main

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"time"
)

type DNSResult struct {
	Server  string   `json:"server"`
	Name    string   `json:"name"`
	Ms      float64  `json:"ms"`
	Rcode   int      `json:"rcode"`
	Addrs   []string `json:"addrs"`
	Blocked bool     `json:"blocked"`
	Error   string   `json:"error,omitempty"`
}

// dnsQueryA hace una consulta A por UDP directamente a un servidor concreto.
func dnsQueryA(server, name string, timeout time.Duration) DNSResult {
	res := DNSResult{Server: server, Name: name}
	host := server
	if strings.Contains(server, ":") && !strings.HasPrefix(server, "[") {
		host = "[" + server + "]"
	}
	conn, err := net.DialTimeout("udp", host+":53", timeout)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer conn.Close()

	var idb [2]byte
	_, _ = rand.Read(idb[:])
	msg := []byte{idb[0], idb[1], 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0, 0, 1, 0, 1)

	start := time.Now()
	_ = conn.SetDeadline(start.Add(timeout))
	if _, err := conn.Write(msg); err != nil {
		res.Error = err.Error()
		return res
	}
	buf := make([]byte, 1500)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			res.Error = "sin respuesta (timeout)"
			return res
		}
		if n < 12 || buf[0] != idb[0] || buf[1] != idb[1] {
			continue
		}
		res.Ms = float64(time.Since(start).Microseconds()) / 1000
		res.Rcode = int(buf[3] & 0x0f)
		addrs, perr := parseA(buf[:n])
		if perr != nil {
			res.Error = perr.Error()
		}
		res.Addrs = addrs
		break
	}
	res.Blocked = res.Rcode == 3 || len(res.Addrs) == 0
	for _, a := range res.Addrs {
		if a == "0.0.0.0" || a == "127.0.0.1" {
			res.Blocked = true
		}
	}
	return res
}

func skipName(b []byte, off int) (int, error) {
	for {
		if off >= len(b) {
			return 0, errors.New("paquete DNS truncado")
		}
		l := int(b[off])
		if l == 0 {
			return off + 1, nil
		}
		if l&0xC0 == 0xC0 {
			return off + 2, nil
		}
		off += 1 + l
	}
}

func parseA(b []byte) ([]string, error) {
	qd := int(binary.BigEndian.Uint16(b[4:6]))
	an := int(binary.BigEndian.Uint16(b[6:8]))
	off := 12
	var err error
	for i := 0; i < qd; i++ {
		if off, err = skipName(b, off); err != nil {
			return nil, err
		}
		off += 4
	}
	var out []string
	for i := 0; i < an; i++ {
		if off, err = skipName(b, off); err != nil {
			return out, err
		}
		if off+10 > len(b) {
			return out, errors.New("respuesta truncada")
		}
		typ := binary.BigEndian.Uint16(b[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(b[off+8 : off+10]))
		off += 10
		if off+rdlen > len(b) {
			return out, errors.New("respuesta truncada")
		}
		if typ == 1 && rdlen == 4 {
			out = append(out, net.IP(b[off:off+4]).String())
		}
		off += rdlen
	}
	return out, nil
}
