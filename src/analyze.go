package main

import (
	"fmt"
	"math"
	"strings"
	"time"
)

// ---------- Utilidades para JSON genérico (claves sin distinguir mayúsculas ni '_') ----------

func nk(k string) string { return strings.ToLower(strings.ReplaceAll(k, "_", "")) }

func gf(v any, keys ...string) any {
	for _, k := range keys {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		var found any
		for mk, mv := range m {
			if nk(mk) == nk(k) {
				found = mv
				break
			}
		}
		v = found
	}
	return v
}

func gs(v any, keys ...string) string {
	x := gf(v, keys...)
	if x == nil {
		return ""
	}
	return fmt.Sprint(x)
}

func gn(v any, keys ...string) float64 { return num(gf(v, keys...)) }

func gb(v any, keys ...string) bool {
	x := gf(v, keys...)
	switch t := x.(type) {
	case bool:
		return t
	case string:
		return strings.EqualFold(t, "true") || t == "1"
	case float64:
		return t != 0
	}
	return false
}

// unwrap: {"DeviceInfo": {...}} -> {...}
func unwrap(v any) any {
	for i := 0; i < 3; i++ {
		m, ok := v.(map[string]any)
		if !ok || len(m) != 1 {
			return v
		}
		for _, inner := range m {
			switch inner.(type) {
			case map[string]any, []any:
				v = inner
			default:
				return v
			}
		}
	}
	return v
}

func list(v any) []any {
	v = unwrap(v)
	if l, ok := v.([]any); ok {
		return l
	}
	return nil
}

// ---------- Reglas ----------

func inetOK(r map[string]any, host string) bool {
	for _, p := range list(r["ping"]) {
		if gs(p, "host") == host && gn(p, "avg") > 0 {
			return true
		}
	}
	return false
}

func analyze(r map[string]any, cfg Config, piholeIP string) []Finding {
	var f []Finding
	add := func(sev, area, title, detail, fix string) {
		f = append(f, Finding{Sev: sev, Area: area, Title: title, Detail: detail, Fix: fix})
	}

	// --- Conexión del PC ---
	var primary map[string]any
	for _, a := range list(r["adapters"]) {
		if gs(a, "gateway") != "" {
			primary, _ = a.(map[string]any)
			break
		}
	}
	wireless := primary != nil && gb(primary, "wireless")
	if primary != nil {
		if wireless {
			add("info", "PC", "Este PC está conectado por Wi-Fi", "Adaptador: "+gs(primary, "desc"),
				"Si el PC está fijo (sobremesa), un cable Ethernet o un PLC de calidad te dará menos latencia y cero cortes, sobre todo para jugar o videollamadas.")
		} else {
			sp := gs(primary, "link_speed")
			if strings.Contains(sp, "100 Mbps") || strings.HasPrefix(sp, "10 Mbps") {
				add("alto", "PC", "El cable va a "+sp+" en lugar de 1 Gbps",
					"La tarjeta de red ha negociado "+sp+". Con fibra de más de 100 Mb estás perdiendo velocidad.",
					"Cambia el cable por uno Cat5e/Cat6 (los de 4 hilos limitan a 100 Mbps), prueba otro puerto del router y revisa que los conectores no estén dañados.")
			} else if sp != "" {
				add("ok", "PC", "Conectado por cable a "+sp, "", "")
			}
		}
	}

	// --- Wi-Fi ---
	if wi, ok := r["wifi"].(map[string]any); ok && gb(wi, "connected") {
		sig := gn(wi, "signal")
		band := gs(wi, "band")
		ch := int(gn(wi, "channel"))
		rx := gn(wi, "rx_mbps")
		switch {
		case sig < 50:
			add("alto", "Wi-Fi", fmt.Sprintf("Señal Wi-Fi débil (%.0f%%)", sig), "Con menos del 50% habrá cortes, latencia alta y velocidad baja.",
				"Acerca el router o el PC, sácalo de muebles/armarios, o pon un punto de acceso/mesh conectado por cable al router.")
		case sig < 70:
			add("medio", "Wi-Fi", fmt.Sprintf("Señal Wi-Fi mejorable (%.0f%%)", sig), "", "Mejor ubicación del router (alto, centrado, sin obstáculos metálicos) o un punto de acceso adicional.")
		default:
			add("ok", "Wi-Fi", fmt.Sprintf("Buena señal Wi-Fi (%.0f%%)", sig), "", "")
		}
		if strings.HasPrefix(band, "2.4") || (ch > 0 && ch <= 14) {
			add("medio", "Wi-Fi", "El PC usa la banda de 2,4 GHz", fmt.Sprintf("Canal %d. La banda de 2,4 GHz es lenta y está saturada en pisos.", ch),
				"Si la señal lo permite, conecta el PC a la red de 5 GHz (o separa los nombres de las redes 2,4/5 GHz en el router para elegir).")
		}
		if rx > 0 && rx < 150 && !(strings.HasPrefix(band, "2.4") || (ch > 0 && ch <= 14)) {
			add("medio", "Wi-Fi", fmt.Sprintf("Velocidad de enlace baja (%.0f Mbps)", rx), "En 5 GHz lo normal son 400-1200 Mbps.",
				"Revisa la distancia al router, el ancho de canal (80 MHz en 5 GHz) y actualiza el driver Wi-Fi del PC.")
		}
		// Congestión de canal
		if ch > 0 {
			same, adj := 0, 0
			for _, n := range list(r["wifi_scan"]) {
				nc := int(gn(n, "channel"))
				if strings.EqualFold(gs(n, "ssid"), gs(wi, "ssid")) {
					continue
				}
				if nc == ch {
					same++
				} else if ch <= 14 && nc <= 14 && nc > 0 && int(math.Abs(float64(nc-ch))) < 5 {
					adj++
				}
			}
			if ch <= 14 {
				if ch != 1 && ch != 6 && ch != 11 {
					add("medio", "Wi-Fi", fmt.Sprintf("Canal 2,4 GHz %d solapado", ch), "En 2,4 GHz solo los canales 1, 6 y 11 no se pisan entre sí.",
						"En el router fija el canal de 2,4 GHz en 1, 6 u 11 (el que tenga menos redes vecinas) y ancho de 20 MHz.")
				}
				if same+adj >= 4 {
					add("medio", "Wi-Fi", fmt.Sprintf("Canal %d muy congestionado (%d redes vecinas cerca)", ch, same+adj), "",
						"Cambia de canal desde la pestaña Router > Wi-Fi y mira la tabla de redes vecinas para elegir el más libre.")
				}
			} else if same >= 3 {
				add("bajo", "Wi-Fi", fmt.Sprintf("Canal 5 GHz %d compartido con %d redes", ch, same), "", "Prueba otro canal de 5 GHz (36-48 o 100-140 suelen estar más libres).")
			}
		}
	}

	// --- Latencia ---
	for _, p := range list(r["ping"]) {
		label := gs(p, "label")
		avg, loss, jit := gn(p, "avg"), gn(p, "loss"), gn(p, "jitter")
		if gs(p, "error") != "" && gn(p, "avg") == 0 && gs(p, "host") == "1.1.1.1" && inetOK(r, "8.8.8.8") {
			add("alto", "Internet", "Tu conexión no llega a Cloudflare (1.1.1.1), pero sí a Google",
				"Cloudflare sirve una parte enorme de las webs. En España algunos operadores bloquean rangos de IPs de Cloudflare por orden judicial (bloqueos de LaLiga en días de partido), y otras veces es un fallo de enrutamiento del operador. Mientras dure, algunas webs no cargarán y 1.1.1.1 no sirve como DNS.",
				"No uses 1.1.1.1 como DNS en ningún sitio (ni en el PC ni como upstream del Pi-hole): usa Quad9 (9.9.9.9) o Google. Repite el diagnóstico otro día; si sigue igual fuera de días de partido, abre incidencia con tu operador.")
			continue
		}
		if gs(p, "error") != "" && gn(p, "avg") == 0 && strings.HasPrefix(label, "Internet") {
			add("alto", "Internet", label+" no responde", "No hay respuesta desde "+gs(p, "host")+".", "Si ningún destino de Internet responde, reinicia el router; si persiste, es una avería de la línea.")
			continue
		}
		if gs(p, "error") != "" && gn(p, "avg") == 0 {
			sev := "medio"
			if label == "Router" || label == "Pi-hole" {
				sev = "alto"
			}
			add(sev, "Latencia", label+" no responde al ping", gs(p, "error"), "Comprueba que la IP es correcta y que el equipo está encendido.")
			continue
		}
		switch label {
		case "Router", "Pi-hole":
			lim := 3.0
			if wireless {
				lim = 15
			}
			if loss > 0 {
				add("alto", "Latencia", fmt.Sprintf("Pérdida de paquetes con el %s (%.0f%%)", label, loss), "En la red local no debería perderse ningún paquete.",
					"Si vas por Wi-Fi: interferencias o señal débil. Si vas por cable: cable/puerto defectuoso. Si es el Pi-hole: revisa su fuente de alimentación y si va por Wi-Fi (mejor por cable).")
			}
			if avg > lim || jit > lim {
				add("medio", "Latencia", fmt.Sprintf("Latencia alta con el %s (media %.1f ms, jitter %.1f ms)", label, avg, jit),
					fmt.Sprintf("Lo esperable es menos de %.0f ms.", lim), "Señal Wi-Fi, interferencias o equipo sobrecargado.")
			}
		default:
			if loss >= 2 {
				add("alto", "Internet", fmt.Sprintf("Pérdida de paquetes hacia Internet (%.0f%% a %s)", loss, gs(p, "host")), "",
					"Si también hay pérdidas con el router, el problema es tu red local; si no, es la línea: reinicia la ONT/router y, si sigue, abre incidencia con el operador.")
			}
			if avg > 40 {
				add("medio", "Internet", fmt.Sprintf("Latencia alta hacia Internet (%.0f ms a %s)", avg, gs(p, "host")), "Con fibra en España lo normal es 3-15 ms.", "Repite la prueba sin descargas activas; si persiste, contacta con el operador.")
			}
		}
	}

	// --- Bufferbloat ---
	var idle float64
	ref := gs(r, "inet_ref")
	if ref == "" {
		ref = "1.1.1.1"
	}
	for _, p := range list(r["ping"]) {
		if gs(p, "host") == ref {
			idle = gn(p, "avg")
		}
	}
	for _, k := range []string{"loaded_ping", "loaded_ping_up"} {
		lp, ok := r[k].(map[string]any)
		if !ok || idle == 0 || gn(lp, "avg") == 0 {
			continue
		}
		inc := gn(lp, "avg") - idle
		dir := "descarga"
		if k == "loaded_ping_up" {
			dir = "subida"
		}
		switch {
		case inc > 100:
			add("alto", "Internet", fmt.Sprintf("Bufferbloat fuerte en %s (+%.0f ms con la línea cargada)", dir, inc),
				"Cuando alguien descarga o sube algo, el resto de la casa nota lag en juegos y videollamadas.",
				"El F@st 5657 no tiene SQM. Opciones: limitar la velocidad de descargas grandes (Steam, backups) a ~90% de la línea, o poner un router propio con SQM (OpenWrt/cake) detrás de la ONT.")
		case inc > 30:
			add("medio", "Internet", fmt.Sprintf("Algo de bufferbloat en %s (+%.0f ms)", dir, inc), "", "Limita descargas/subidas grandes al ~90% de tu velocidad contratada.")
		default:
			add("ok", "Internet", fmt.Sprintf("Sin bufferbloat apreciable en %s (+%.0f ms)", dir, inc), "", "")
		}
	}
	if d := num(r["speed_down_mbps"]); d > 0 {
		msg := fmt.Sprintf("Descarga %.0f Mbps · Subida %.0f Mbps (medido desde este PC)", d, num(r["speed_up_mbps"]))
		if cfg.ContractedMbs > 0 && d < 0.6*float64(cfg.ContractedMbs) {
			fix := "Repite la prueba por cable. Si por cable también sale bajo, reinicia el router y reclama al operador."
			if wireless {
				fix = "Estás por Wi-Fi: el cuello de botella probablemente es el Wi-Fi. Repite la prueba por cable para confirmarlo."
			}
			add("medio", "Internet", fmt.Sprintf("Velocidad por debajo de lo contratado (%.0f de %d Mbps)", d, cfg.ContractedMbs), msg, fix)
		} else {
			add("info", "Internet", "Velocidad medida", msg, "")
		}
	}

	if e := gs(r, "speed_down_error"); e != "" {
		add("medio", "Internet", "No se pudo medir la velocidad de bajada", "Ningún servidor de prueba respondió: "+e,
			"Si no hay ninguno con 'sin conexión', puede ser un antivirus o cortafuegos bloqueando la app: permite Draco.exe en el Firewall de Windows y repite el diagnóstico.")
	}
	if n := gs(r, "speed_up_note"); n != "" {
		add("info", "Internet", "Subida no medida", n, "")
	}

	// --- MTU ---
	if m := num(r["mtu"]); m > 0 && m < 1400 {
		add("bajo", "Internet", fmt.Sprintf("MTU baja (%.0f)", m), "Puede causar webs que no cargan o lentitud en VPNs.", "Revisa la configuración WAN del router o de la VPN que tengas activa.")
	}

	// --- DNS / Pi-hole en uso ---
	for _, s := range list(r["system_dns"]) {
		srv := gs(s, "server")
		if srv == piholeIP {
			continue
		}
		if !gb(s, "reachable") && !gb(s, "ipv6") {
			add("alto", "PC", "Este PC tiene como DNS "+srv+", que no responde",
				"Windows lo pregunta primero y, al no contestar, espera antes de pasar al Pi-hole: las webs tardan en empezar a cargar. Además, cuando responda, se saltará el bloqueo de anuncios.",
				"Deja solo el Pi-hole: Configuración > Red e Internet > "+gs(s, "adapter")+" > Asignación de servidor DNS > Editar > Manual, IPv4 preferido "+piholeIP+" y el alternativo vacío. O en PowerShell como administrador: Set-DnsClientServerAddress -InterfaceAlias \""+gs(s, "adapter")+"\" -ServerAddresses "+piholeIP)
			continue
		}
		if gb(s, "ipv6") {
			add("alto", "Pi-hole", "Windows tiene un DNS IPv6 que se salta el Pi-hole ("+srv+")",
				"El router anuncia su propio DNS por IPv6 y los dispositivos lo usan en paralelo: parte de la publicidad no se bloquea.",
				"Opción A: desactiva IPv6 en la LAN del router (o el 'DNS IPv6 / RDNSS' si lo permite). Opción B: activa IPv6 en Pi-hole y anúncialo como DNS. Opción C (solo este PC): desmarca IPv6 en las propiedades del adaptador.")
		} else if gb(s, "reachable") && !gb(s, "blocks_ads") {
			add("alto", "Pi-hole", "Este PC usa un DNS que no es el Pi-hole ("+srv+")",
				"Windows reparte las consultas entre todos los DNS configurados, así que la publicidad se cuela.",
				"Deja solo el Pi-hole ("+piholeIP+") como DNS: en el DHCP del router o, si el operador no lo permite, activando el servidor DHCP del Pi-hole y apagando el del router.")
		}
	}
	if sb, ok := r["system_blocks_ads"].(bool); ok {
		if sb {
			add("ok", "Pi-hole", "Este PC está filtrando a través del Pi-hole", "Una prueba con doubleclick.net ha sido bloqueada.", "")
		} else {
			add("alto", "Pi-hole", "La publicidad NO se está bloqueando en este PC", "doubleclick.net se resuelve con normalidad.",
				"Revisa los DNS del PC (arriba) y que el bloqueo del Pi-hole esté activado.")
		}
	}
	for _, d := range list(r["dns"]) {
		label := gs(d, "label")
		if label == "Pi-hole" {
			if gn(d, "failures") >= 4 {
				add("alto", "Pi-hole", "El Pi-hole no responde bien a consultas DNS", fmt.Sprintf("%.0f de 8 consultas fallaron.", gn(d, "failures")), "Revisa el servicio: 'pihole status' por SSH en la Raspberry.")
			} else if gn(d, "first_ms") > 80 {
				add("medio", "Pi-hole", fmt.Sprintf("Las consultas nuevas en Pi-hole tardan (%.0f ms)", gn(d, "first_ms")),
					"Las webs tardan en empezar a cargar.", "Cambia el DNS upstream del Pi-hole a uno rápido (Cloudflare 1.1.1.1 o Quad9) o instala Unbound; activa también 'cache optimizer' (v6 lo trae por defecto).")
			} else if gn(d, "cached_ms") > 0 {
				add("ok", "Pi-hole", fmt.Sprintf("Pi-hole responde rápido (%.0f ms nueva / %.0f ms en caché)", gn(d, "first_ms"), gn(d, "cached_ms")), "", "")
			}
		}
		if label == "Router" && gn(d, "first_ms") > 0 && gn(d, "failures") < 4 {
			add("info", "DNS", "El router también contesta DNS", "Si algún dispositivo usa el router como DNS, ese dispositivo no pasa por el Pi-hole.", "")
		}
	}

	// --- Router ---
	rd, _ := r["router"].(map[string]any)
	if e, ok := rd["Device/Hosts/Hosts#error"]; ok {
		add("medio", "Router", "No se pudo leer el router", fmt.Sprint(e), "Revisa usuario y contraseña en Ajustes.")
	}
	hosts := list(rd["Device/Hosts/Hosts"])
	active := 0
	wifi24, wifi5, eth := 0, 0, 0
	ips := map[string][]string{}
	var piholeHost any
	for _, h := range hosts {
		if !gb(h, "active") {
			continue
		}
		active++
		it := strings.ToLower(gs(h, "interfaceType"))
		l1 := strings.ToLower(gs(h, "layer1Interface"))
		switch {
		case strings.Contains(it, "wifi") || strings.Contains(it, "802.11") || strings.Contains(l1, "wifi"):
			if strings.Contains(l1, "uid='1'") || strings.Contains(l1, "uid=1") || strings.Contains(l1, "2.4") {
				wifi24++
			} else {
				wifi5++
			}
		default:
			eth++
		}
		ip := gs(h, "ipAddress")
		if ip != "" {
			ips[ip] = append(ips[ip], gs(h, "physAddress"))
		}
		if ip == piholeIP {
			piholeHost = h
		}
	}
	if active > 0 {
		add("info", "Router", fmt.Sprintf("%d dispositivos activos en la red", active), fmt.Sprintf("Cable: %d · Wi-Fi: %d", eth, wifi24+wifi5), "")
	}
	for ip, macs := range ips {
		if len(macs) > 1 {
			add("alto", "Router", "Conflicto de IP: "+ip, "Varios dispositivos tienen la misma IP: "+strings.Join(macs, ", "), "Quita las IPs fijas configuradas a mano en esos dispositivos o crea reservas DHCP en el router.")
		}
	}
	if piholeHost != nil && strings.EqualFold(gs(piholeHost, "addressSource"), "DHCP") {
		add("medio", "Pi-hole", "La Raspberry del Pi-hole tiene IP por DHCP",
			"Si el router le cambia la IP algún día, toda la casa se queda sin DNS (sin Internet aparente).",
			"Crea una reserva DHCP para la MAC "+gs(piholeHost, "physAddress")+" con la IP "+piholeIP+" en el router, o ponle IP fija en la Raspberry fuera del rango DHCP.")
	}
	radios := list(rd["Device/WiFi/Radios"])
	for _, rad := range radios {
		band := gs(rad, "operatingFrequencyBand")
		bw := gs(rad, "operatingChannelBandwidth")
		if bw == "" {
			bw = gs(rad, "currentOperatingChannelBandwidth")
		}
		if strings.HasPrefix(band, "2.4") && strings.Contains(bw, "40") {
			add("medio", "Wi-Fi", "La red de 2,4 GHz usa 40 MHz de ancho de canal", "En zonas con muchas redes, 40 MHz en 2,4 GHz provoca más interferencias de las que compensa.",
				"Ponlo en 20 MHz desde Router > Wi-Fi.")
		}
		if strings.HasPrefix(band, "5") && (strings.Contains(bw, "20") || strings.Contains(bw, "40")) && !strings.Contains(bw, "Auto") {
			add("medio", "Wi-Fi", "La red de 5 GHz usa solo "+bw, "Limita la velocidad máxima del Wi-Fi.", "Ponlo en 80 MHz (o Auto) desde Router > Wi-Fi.")
		}
		if !gb(rad, "enable") && gf(rad, "enable") != nil {
			add("info", "Wi-Fi", "Radio "+band+" desactivada", "", "")
		}
	}
	if pools := list(rd["Device/DHCPv4/Server/Pools"]); len(pools) > 0 && piholeIP != "" {
		dns := gs(pools[0], "DNSServers")
		if dns != "" && !strings.Contains(dns, piholeIP) {
			add("alto", "Pi-hole", "El DHCP del router no reparte el Pi-hole como DNS",
				"El router da como DNS: "+dns+". Los móviles, TV, consolas... no están usando el Pi-hole.",
				"Desde Router > Red local intenta poner "+piholeIP+" como DNS del DHCP. Si el operador lo tiene bloqueado, desactiva el DHCP del router y activa el DHCP del Pi-hole (Ajustes > DHCP en Pi-hole).")
		} else if strings.Contains(dns, piholeIP) {
			others := strings.Split(strings.ReplaceAll(dns, " ", ""), ",")
			if len(others) > 1 {
				add("medio", "Pi-hole", "El DHCP reparte el Pi-hole y otro DNS de respaldo", "DNS repartidos: "+dns+". Los dispositivos usarán también el otro y se saltarán el bloqueo.",
					"Deja solo "+piholeIP+".")
			} else {
				add("ok", "Pi-hole", "El router reparte el Pi-hole como DNS", "", "")
			}
		}
	}
	if di := unwrap(rd["Device/DeviceInfo"]); di != nil {
		if up := gn(di, "upTime"); up > 0 {
			days := up / 86400
			add("info", "Router", fmt.Sprintf("%s · firmware %s · encendido %.0f días", gs(di, "modelName"), gs(di, "softwareVersion"), days), "", "")
		}
	}

	// --- Pi-hole ---
	pd, _ := r["pihole"].(map[string]any)
	if e, ok := pd["/stats/summary#error"]; ok {
		add("alto", "Pi-hole", "No se pudo conectar con la API del Pi-hole", fmt.Sprint(e), "Revisa la dirección y la contraseña en Ajustes.")
	}
	if b := gs(pd["/dns/blocking"], "blocking"); b != "" && b != "enabled" {
		add("medio", "Pi-hole", "El bloqueo del Pi-hole está "+b, "", "Actívalo desde la pestaña Pi-hole.")
	}
	if s, ok := pd["/stats/summary"].(map[string]any); ok {
		last := gn(s, "gravity", "last_update")
		if last > 0 {
			age := time.Since(time.Unix(int64(last), 0)).Hours() / 24
			if age > 8 {
				add("bajo", "Pi-hole", fmt.Sprintf("Listas de bloqueo sin actualizar desde hace %.0f días", age), "", "Pulsa 'Actualizar listas (gravity)' en la pestaña Pi-hole.")
			}
		}
		if gn(s, "gravity", "domains_being_blocked") < 50000 && gn(s, "gravity", "domains_being_blocked") > 0 {
			add("bajo", "Pi-hole", fmt.Sprintf("Pocas listas de bloqueo (%.0f dominios)", gn(s, "gravity", "domains_being_blocked")), "", "Añade una lista equilibrada como HaGeZi Multi PRO o OISD Big desde la pestaña Pi-hole > Listas.")
		}
		clients := len(list(gf(pd["/stats/top_clients?count=100"], "clients")))
		if active > 3 && clients > 0 && clients < active/2 {
			add("alto", "Pi-hole", fmt.Sprintf("Solo %d de %d dispositivos usan el Pi-hole", clients, active),
				"La mayoría de la casa no está filtrada.", "Haz que el DHCP reparta el Pi-hole como único DNS (ver punto del router).")
		}
	}
	if sens, ok := pd["/info/sensors"].(map[string]any); ok {
		if t := gn(sens, "sensors", "cpu_temp"); t > 70 {
			add("medio", "Pi-hole", fmt.Sprintf("La Raspberry está caliente (%.0f °C)", t), "", "Ponle disipador/ventilador o sácala de sitios cerrados: el calor provoca throttling y cuelgues.")
		}
	}
	if sys, ok := pd["/info/system"].(map[string]any); ok {
		if ram := gn(sys, "system", "memory", "ram", "%used"); ram > 85 {
			add("medio", "Pi-hole", fmt.Sprintf("RAM de la Raspberry al %.0f%%", ram), "", "Revisa qué más corre en la Raspberry ('htop' por SSH).")
		}
	}

	if ups := gf(pd["/config/dns/upstreams"], "config", "dns", "upstreams"); ups != nil {
		for _, u := range list(ups) {
			us := fmt.Sprint(u)
			if (strings.HasPrefix(us, "1.1.1.1") || strings.HasPrefix(us, "1.0.0.1")) && !inetOK(r, "1.1.1.1") && inetOK(r, "8.8.8.8") {
				add("alto", "Pi-hole", "El Pi-hole usa Cloudflare ("+us+") como upstream y ahora mismo no es accesible",
					"Las consultas a ese servidor fallan y el Pi-hole tiene que reintentar con otro, lo que retrasa la carga de las webs.",
					"Pi-hole > DNS upstream: elige Quad9 o Google (o Unbound local).")
				break
			}
		}
	}
	if piholeHost != nil {
		it := strings.ToLower(gs(piholeHost, "interfaceType") + gs(piholeHost, "layer1Interface"))
		if strings.Contains(it, "wifi") || strings.Contains(it, "802.11") {
			add("medio", "Pi-hole", "La Raspberry del Pi-hole está conectada por Wi-Fi",
				"Todo el DNS de la casa depende de esa conexión; por Wi-Fi tiene más latencia y jitter, y cualquier corte deja a la casa sin Internet.",
				"Conéctala por cable al router. Si no es posible, desactiva el ahorro de energía del Wi-Fi: 'sudo iw wlan0 set power_save off' por SSH.")
		}
	}

	// Ordenar por gravedad
	order := map[string]int{"alto": 0, "medio": 1, "bajo": 2, "info": 3, "ok": 4}
	for i := 1; i < len(f); i++ {
		for k := i; k > 0 && order[f[k].Sev] < order[f[k-1].Sev]; k-- {
			f[k], f[k-1] = f[k-1], f[k]
		}
	}
	return f
}
