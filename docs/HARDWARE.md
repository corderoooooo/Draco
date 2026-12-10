# 🧰 Hardware y servicios utilizados

Draco es la pieza de software que **une en una sola interfaz** un montaje de *homelab* doméstico.
Aquí tienes todo lo que interviene y para qué sirve cada cosa. No todo es obligatorio: Draco Health
y Draco Audit funcionan solo con el PC; el resto aprovecha la Raspberry.

---

## Hardware

| Pieza | Papel en el montaje |
|---|---|
| 🖥️ **PC con Windows 10/11** | Donde corre **Draco.exe**. Es el centro de control. Draco Health lee su hardware, rendimiento, procesos y seguridad. |
| 🍓 **Raspberry Pi** (3/4/5 o cualquier Linux) | Servidor doméstico siempre encendido. Aloja **Pi-hole**, **Tailscale** y **Tor**. Draco Homelab muestra su CPU/RAM/temperatura y reinicia sus servicios por SSH. |
| 📡 **Router** | El de tu operador. Draco Hub lee los dispositivos conectados y, si es un **Sagemcom F@st 5657**, también Wi-Fi, filtro MAC, reinicio y test de velocidad. Con otros routers, ver [OTRO-ROUTER.md](OTRO-ROUTER.md). |

> Una **IP fija** para la Raspberry (reserva DHCP en el router) evita que la casa se quede sin DNS
> si cambia su dirección.

---

## Servicios (software)

| Servicio | Dónde | Para qué |
|---|---|---|
| 🛡️ **Pi-hole** | Raspberry | DNS de toda la casa con **bloqueo de anuncios y rastreadores**. Draco embebe su panel y usa su API para estadísticas, grupos, clientes y bloqueo de dispositivos. |
| 🔐 **Tailscale** | Raspberry + PC (+ móvil) | **VPN de malla** (WireGuard) entre tus dispositivos sin abrir puertos, incluso con CGNAT. Permite llegar al Pi-hole, a Tor y a Homelab **desde fuera de casa**, y da a cada equipo una IP `100.x`. |
| 🧅 **Tor** | Raspberry | **Salida anónima** a internet vía SOCKS5. Draco comprueba la IP/país de salida y muestra tráfico y estadísticas del puerto de control. Atado a la IP de Tailscale: solo accesible desde tu tailnet. |
| 🪟 **Microsoft Defender** | PC | Antivirus de Windows. Draco Health muestra su estado y lanza análisis rápidos (también programados). |
| 🗓️ **Programador de tareas de Windows** | PC | Ejecuta las tareas programadas de Draco (limpieza, Defender) **aunque Draco esté cerrado**. |
| 🌐 **NVD / CISA KEV / RSS** | Internet | Fuentes públicas que alimentan **Draco Feed**: CVE recientes (NVD), vulnerabilidades explotadas (CISA) y noticias. |

---

## Cómo encaja todo

```
            Internet
               │
            ┌──┴───┐
            │Router│───────── Wi-Fi / cable ───────── dispositivos de casa
            └──┬───┘
               │ LAN (192.168.x.x)
        ┌──────┴───────┐
        │ Raspberry Pi │   Pi-hole (DNS)  ·  Tor (SOCKS)  ·  Tailscale
        └──────┬───────┘
               │ Tailscale (100.x)  ←── acceso seguro desde cualquier sitio
        ┌──────┴───────┐
        │  PC Windows  │   ►  Draco.exe  (Hub · Health · Audit · Feed · Homelab)
        └──────────────┘
```

- La **red local** conecta router, Raspberry, PC y dispositivos.
- **Tailscale** superpone una red privada cifrada para acceder a los servicios de la Pi desde fuera.
- **Draco** se ejecuta en el PC y habla con el router (API o escaneo), con el Pi-hole (API),
  con Tailscale (estado local), con Tor (SOCKS + control) y con la Raspberry (SSH).

---

## Puertos que usa Draco

| Servicio | Puerto | Nota |
|---|---|---|
| Pi-hole (web/API) | 80 / 443 | en la IP local de la Pi |
| Tor SOCKS | 9050 | **atado a la IP de Tailscale**, nunca a internet |
| Tor control | 9051 | ídem, con contraseña |
| SSH (Homelab) | 22 | en la Pi |
| Draco (local) | 8787 | **solo `127.0.0.1`**, con token por sesión |

> ⚠️ **No reenvíes nunca** los puertos de Tor (9050/9051) ni el SSH al exterior desde el router.
> Para el acceso remoto, usa **Tailscale**.
