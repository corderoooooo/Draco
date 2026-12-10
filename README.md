<div align="center">

<img src="docs/img/logo.png" width="130" alt="Draco">

# Draco

**Panel de control de tu red doméstica y tu PC, en una sola aplicación de escritorio para Windows.**

Reúne en un mismo sitio tu router, **Pi-hole**, **Tailscale**, **Tor**, el estado de tu PC y el de tu Raspberry Pi.

[⬇️ Descargar la última versión](../../releases/latest) · [📸 Capturas](#-capturas-de-pantalla) · [🛠️ Montaje](#-guía-de-montaje-paso-a-paso) · [🔀 Otro router](docs/OTRO-ROUTER.md) · [🧩 Hardware y servicios](docs/HARDWARE.md)

</div>

---

Draco se ejecuta en tu PC, levanta un pequeño servidor local y abre la interfaz en su propia
ventana. **Solo escucha en `127.0.0.1`**: nada queda expuesto a la red. Es **un único
`Draco.exe`** que hace de *launcher* y contiene todos los módulos.

<div align="center">
<img src="docs/img/00-launcher.png" width="760" alt="Launcher de Draco">
</div>

> ℹ️ Las capturas de este README se han generado con **datos de demostración ficticios** y los
> nombres de dispositivo, IPs y MAC están **difuminados**. En tu instalación verás tus datos reales.

---

## 🧩 Módulos

| Módulo | Qué hace |
|--------|----------|
| 🛰️ **Draco Hub** | Router, dispositivos de la red, Wi-Fi, Pi-hole, VPN (Tailscale), Tor y un diagnóstico completo de red. |
| 🩺 **Draco Health** | Rendimiento en vivo (CPU/RAM/GPU), hardware, limpieza de temporales, programas de inicio, procesos, antivirus (Defender), seguridad y tareas programadas. |
| 🛡️ **Draco Audit** | Auditoría **defensiva** de la red: escaneo de dispositivos y puertos abiertos, riesgos y CVE asociadas, con historial de informes. |
| 📰 **Draco Feed** | Novedades de ciberseguridad: noticias, CVE recientes (NVD), vulnerabilidades explotadas (CISA KEV) y consejos. |
| 🍓 **Draco Homelab** | Panel de tu Raspberry: CPU, RAM y temperatura en vivo, estado de servicios y reinicio por SSH. Protegido con login. |

> La arquitectura modular está explicada en detalle en **[MODULES.md](MODULES.md)**.

---

## 🗺️ Cómo funcionan Tailscale y Tor

El corazón del montaje: **Tailscale** crea una red privada cifrada entre tus dispositivos (sin abrir
puertos) y **Tor** sale a Internet de forma anónima desde la Raspberry. Así es como encaja todo:

<div align="center">
<img src="docs/img/esquema-tor-tailscale.svg" width="900" alt="Esquema de cómo funcionan Tailscale y Tor en Draco">
</div>

El montaje paso a paso está en la [guía de más abajo](#-guía-de-montaje-paso-a-paso).

---

## ⬇️ Descargar (Releases)

1. Ve a la pestaña **[Releases](../../releases/latest)** del repositorio.
2. Descarga **`Draco.exe`** (o `Draco.zip`, que incluye una guía rápida).
3. Ábrelo. No necesita instalación.

Windows SmartScreen puede avisar de que es un ejecutable sin firmar (normal en proyectos
personales): *Más información → Ejecutar de todas formas*. También puedes **compilarlo tú
mismo** desde el código (ver [Compilar](#-compilar-desde-el-código)).

## 📦 Código fuente

Todo el código está en este repositorio (Go + HTML/CSS/JS, sin dependencias de compilación
externas). En la raíz solo están el README, la licencia y la documentación; **el código fuente
vive en [`src/`](src/)**:

```
src/
├── main.go              # servidor local, roles/arranque, configuración
├── launcher.go          # launcher y registro de módulos
├── sagemcom.go          # cliente del router (API json-req)
├── pihole.go/piproxy.go # cliente Pi-hole y proxy para embeber su web
├── tailscale.go / tor.go
├── netscan.go           # escaneo de red (ping + ARP) para modo genérico
├── diag.go/analyze.go/dns.go   # diagnóstico de red
├── health*.go           # Draco Health (hardware, perf, limpieza, Defender…)
├── audit.go             # Draco Audit (escaneo de puertos, CVE, historial)
├── feed.go              # Draco Feed (noticias, NVD, CISA KEV)
├── homelab.go/sshclient.go     # Draco Homelab (métricas Pi + login SSH)
├── schedule.go          # tareas programadas (Programador de Windows)
├── platform_windows.go / platform_other.go
├── third_party/         # x/crypto/ssh vendorizado (compila sin internet)
└── web/                 # interfaz (un .html por módulo) + logos
```

---

## 📸 Capturas de pantalla

<details open>
<summary><b>🛰️ Draco Hub</b> — router, red, Pi-hole, VPN, Tor y diagnóstico</summary>

| Resumen | Dispositivos | Wi-Fi |
|---|---|---|
| ![](docs/img/hub-1-resumen.png) | ![](docs/img/hub-2-dispositivos.png) | ![](docs/img/hub-3-wifi.png) |
| **Pi-hole** | **VPN (Tailscale)** | **Tor** |
| ![](docs/img/hub-4-pihole.png) | ![](docs/img/hub-5-vpn.png) | ![](docs/img/hub-6-tor.png) |
| **Diagnóstico** | **Router avanzado** | **Ajustes** |
| ![](docs/img/hub-7-diagnostico.png) | ![](docs/img/hub-8-router.png) | ![](docs/img/hub-9-ajustes.png) |

</details>

<details>
<summary><b>🩺 Draco Health</b> — rendimiento, hardware y seguridad del PC</summary>

| Resumen | Rendimiento | Hardware |
|---|---|---|
| ![](docs/img/health-1-resumen.png) | ![](docs/img/health-2-rendimiento.png) | ![](docs/img/health-3-hardware.png) |
| **Limpieza** | **Inicio** | **Procesos** |
| ![](docs/img/health-4-limpieza.png) | ![](docs/img/health-5-inicio.png) | ![](docs/img/health-6-procesos.png) |
| **Antivirus** | **Seguridad** | **Tareas programadas** |
| ![](docs/img/health-7-antivirus.png) | ![](docs/img/health-8-seguridad.png) | ![](docs/img/health-9-programadas.png) |

</details>

<details>
<summary><b>🛡️ Draco Audit</b> — auditoría defensiva de la red</summary>

| Inicio | Resultados | Historial |
|---|---|---|
| ![](docs/img/audit-1-inicio.png) | ![](docs/img/audit-2-resultados.png) | ![](docs/img/audit-3-historial.png) |

</details>

<details>
<summary><b>📰 Draco Feed</b> — novedades de ciberseguridad</summary>

| Noticias | CVE recientes | CISA KEV | Consejos |
|---|---|---|---|
| ![](docs/img/feed-1-noticias.png) | ![](docs/img/feed-2-cves.png) | ![](docs/img/feed-3-kev.png) | ![](docs/img/feed-4-consejos.png) |

</details>

<details>
<summary><b>🍓 Draco Homelab</b> — panel de la Raspberry (con login)</summary>

| Login | Rendimiento | Servicios |
|---|---|---|
| ![](docs/img/homelab-1-login.png) | ![](docs/img/homelab-2-rendimiento.png) | ![](docs/img/homelab-3-servicios.png) |

</details>

---

## ✅ Requisitos

- **Windows 10 u 11.**
- **Microsoft Edge** (para abrir la ventana en modo aplicación; si no está, usa el navegador por defecto).
- Una **Raspberry Pi** (u otro equipo Linux) para Pi-hole / Tailscale / Tor / Homelab. *(Opcional: Draco Health y Audit funcionan solo con el PC.)*
- Para compilar: [Go](https://go.dev/dl/) 1.21 o superior.

---

## 🛠️ Guía de montaje paso a paso

Esta es la configuración completa que usa Draco. Sustituye los valores entre `< >` por los tuyos.

| Marcador | Significado |
|---|---|
| `<IP-LOCAL-PI>` | IP de la Raspberry en tu red local (ej. `192.168.1.50`) |
| `<IP-TS-PI>` | IP de **Tailscale** de la Raspberry (empieza por `100.`) |
| `<IP-TS-PC>` | IP de **Tailscale** de tu PC (empieza por `100.`) |

### 1. Pi-hole (bloqueo de anuncios y DNS)

En la Raspberry Pi:

```bash
curl -sSL https://install.pi-hole.net | bash
```

Durante la instalación, elige un DNS upstream (Cloudflare o Quad9) y anota la contraseña del
panel. Si no la anotaste: `sudo pihole setpassword`.

Recomendaciones:

- Dale a la Raspberry una **IP fija** (reserva DHCP en el router, o IP estática).
- Para que **toda la red** filtre, haz que el **DHCP del router reparta la IP de la Pi como único
  DNS**. Si el operador no lo permite, usa el servidor DHCP del propio Pi-hole.

En **Draco → Hub → Ajustes**: dirección `http://<IP-LOCAL-PI>` y la contraseña del panel.
La pestaña **Pi-hole** mostrará su web original embebida.

### 2. Tailscale (acceso desde cualquier sitio, sin abrir puertos)

Crea una red privada entre tus dispositivos sin abrir puertos (funciona incluso con CGNAT).
Instálalo en **la Raspberry** y en **tu PC**.

```bash
# en la Raspberry
curl -fsSL https://tailscale.com/install.sh | sh
sudo tailscale up
```

En tu PC: instala el cliente desde <https://tailscale.com/download> con la misma cuenta.
Apunta las IP de Tailscale (empiezan por `100.`): `tailscale ip -4` (en la Pi = `<IP-TS-PI>`, en el PC = `<IP-TS-PC>`).

La pestaña **VPN** lee el estado de Tailscale de tu propio PC y lista los dispositivos del
tailnet (no necesita contraseñas ni SSH).

### 3. Tor (salida anónima a través de la Raspberry)

```bash
sudo apt install tor
tor --hash-password "<TU-CONTRASEÑA>"   # copia la línea 16:...
```

Edita `/etc/tor/torrc` y añade al final:

```
# SOCKS accesible solo por Tailscale, y solo desde tu PC
SocksPort <IP-TS-PI>:9050
SocksPolicy accept <IP-TS-PC>
SocksPolicy reject *
# Puerto de control (para las estadísticas de Draco)
ControlPort <IP-TS-PI>:9051
HashedControlPassword 16:...            # el hash generado arriba
```

```bash
sudo systemctl restart tor@default
sudo ss -tlnp | grep 905                # deben salir <IP-TS-PI>:9050 y :9051
```

En **Draco → Hub → Ajustes**, sección Tor: dirección `<IP-TS-PI>`, SOCKS `9050`, control `9051`
y la contraseña (la de texto, **no** el hash). La pestaña **Tor** mostrará la comprobación de
salida, las estadísticas del control y una gráfica de tráfico en vivo.

Para **navegar** por Tor, configura el navegador/app con el proxy **SOCKS5 `<IP-TS-PI>:9050`**.

#### Usar Tor desde más dispositivos (móvil, portátil, otro PC…)

El mismo Tor de la Raspberry lo pueden compartir todos tus dispositivos: cada uno se conecta al
proxy SOCKS de la Pi **a través de Tailscale**, así que funciona también fuera de casa. Solo hay que
(1) dar de alta el dispositivo en Tailscale, (2) **autorizarlo** en Tor y (3) configurar el proxy.

**1) Da de alta el dispositivo en Tailscale.** Instala la app de Tailscale en el móvil/portátil e
inicia sesión con **la misma cuenta**. Apunta su IP de Tailscale (empieza por `100.`): la ves en la
consola de Tailscale o, en un equipo, con `tailscale ip -4`. La llamaremos `<IP-TS-NUEVO>`.

**2) Autoriza ese dispositivo en Tor.** En la Raspberry, edita `/etc/tor/torrc` y añade una línea
`SocksPolicy accept` por cada dispositivo, **antes** del `reject *`:

```
SocksPort <IP-TS-PI>:9050
SocksPolicy accept <IP-TS-PC>       # tu PC
SocksPolicy accept <IP-TS-NUEVO>    # tu móvil
SocksPolicy accept <IP-TS-OTRO>     # otro equipo…
SocksPolicy reject *
```

> **Atajo:** si prefieres autorizar de golpe a **todos** tus dispositivos de Tailscale, cambia las
> líneas `accept` por una sola: `SocksPolicy accept 100.64.0.0/10` (el rango de Tailscale). Es más
> cómodo, pero da acceso al Tor de la Pi a cualquier equipo de tu tailnet; usa la lista por IP si
> quieres control fino.

Aplica los cambios: `sudo systemctl restart tor@default`.

**3) Configura el proxy SOCKS5 en el dispositivo** (apuntando siempre a `<IP-TS-PI>:9050`, con el
dispositivo conectado a Tailscale):

- **PC / portátil (Windows · macOS · Linux):** en **Firefox**, *Ajustes → Red → Configuración →
  Configuración manual del proxy → SOCKS v5*, host `<IP-TS-PI>`, puerto `9050`, y marca **"Usar DNS
  del proxy con SOCKS v5"** (evita fugas de DNS). Cualquier app con soporte SOCKS5 vale igual.
- **Android:** el sistema no trae ajuste de SOCKS, así que usa una app que lo redirija sin root,
  como **Drony** (crea una VPN local y reenvía el tráfico): en su perfil de red pon *Proxy manual →
  SOCKS5*, host `<IP-TS-PI>`, puerto `9050`. Alternativa: un navegador con soporte de proxy propio.
- **iPhone / iPad:** iOS solo permite proxy **HTTP** en los ajustes de Wi-Fi, no SOCKS5. Para SOCKS5
  necesitas una app que lo soporte (p. ej. clientes de proxy tipo *Shadowrocket*/*Potatso*)
  apuntando a `<IP-TS-PI>:9050`.

**4) Comprueba que sales por Tor.** Desde ese dispositivo entra en
<https://check.torproject.org>: debe decir que estás usando Tor y mostrar una **IP distinta** a la
tuya. En **Draco → Hub → Tor** verás la misma salida y las estadísticas (es el Tor compartido de la
Pi).

> ⚠️ Recuerda: solo la app que configures con el proxy irá por Tor; el resto del dispositivo sale
> normal. Y la Pi debe seguir teniendo los puertos de Tor **atados a la IP de Tailscale**, nunca
> abiertos a internet.

### 4. Draco Homelab (login SSH de la Raspberry)

Para **entrar** al módulo Homelab tendrás que introducir las credenciales SSH de la Raspberry
(host, usuario y contraseña). Draco verifica conectándose de verdad por SSH; la contraseña se
guarda **cifrada** (DPAPI de Windows). Para que el **reinicio de servicios** funcione, el usuario
debe poder usar `sudo`. Recomendado: usa como host la **IP de Tailscale** de la Pi (`<IP-TS-PI>`),
así funciona también fuera de casa.

### 5. Tareas programadas (Draco Health)

En **Health → Programadas** puedes activar, con un interruptor, la **limpieza de temporales** y el
**análisis de Defender**. Al activarlas, Draco las registra en el **Programador de tareas de
Windows**, de modo que se ejecutan **aunque Draco esté cerrado**.

---

## 🔀 ¿Tienes otro router?

Draco **detecta el router al arrancar**. Si no es el Sagemcom F@st 5657, pasa a **modo genérico**
(detecta dispositivos escaneando la red desde el PC y bloquea a través del Pi-hole). El
Diagnóstico, Pi-hole, VPN, Tor, Health, Audit, Feed y Homelab funcionan **igual con cualquier
router**.

👉 Si quieres **soporte nativo de otra marca** (FRITZ!Box, MikroTik, OpenWrt, etc.), hay un
tutorial detallado de cómo **cambiar el código fuente** paso a paso en
**[docs/OTRO-ROUTER.md](docs/OTRO-ROUTER.md)**.

---

## 🧰 Hardware y servicios utilizados

Draco es la pieza que une un montaje concreto de *homelab* doméstico. La lista completa (PC,
Raspberry, Pi-hole, Tailscale, Tor, router…) con para qué se usa cada cosa está en
**[docs/HARDWARE.md](docs/HARDWARE.md)**.

---

## 🧱 Compilar desde el código

Con Go instalado, en la carpeta del proyecto:

```bash
./build.sh            # desde la raíz; genera Draco.exe en la raíz del proyecto
# equivale a:
cd src && GOFLAGS=-mod=mod GOOS=windows GOARCH=amd64 \
  go build -trimpath -ldflags "-s -w -H windowsgui" -o ../Draco.exe .
```

Se usa `GOFLAGS=-mod=mod` porque la dependencia de SSH (`golang.org/x/crypto/ssh`) va incluida en
`src/third_party/` sin `go.sum`, de modo que compila **sin conexión a internet**. El icono se
incrusta desde `src/rsrc_windows_amd64.syso`.

---

## 🔒 Seguridad y privacidad

- Draco solo escucha en `127.0.0.1` con un **token por sesión**: nadie más de la red accede.
- Al atar los puertos de Tor a la IP de **Tailscale** de la Pi, el servicio solo es visible desde
  tu tailnet. **No reenvíes nunca 9050 / 9051 al exterior.**
- Las contraseñas (router, Pi-hole, Tor, SSH de Homelab) se guardan **cifradas** con tu usuario de
  Windows (**DPAPI**), y solo si activas "Recordar en este equipo". **"Borrar datos guardados"**
  elimina todo rastro.
- **Draco Audit es estrictamente defensivo**: detecta puertos abiertos y CVE asociadas y aconseja
  cómo parchear; **no entra en ningún dispositivo, no prueba contraseñas ni explota fallos**.
- Este repositorio **no contiene** direcciones, contraseñas ni datos de ninguna red concreta: todas
  las direcciones del código son valores por defecto genéricos que se rellenan desde Ajustes.

---

## 📄 Licencia

**PolyForm Noncommercial 1.0.0 © 2026 corderoooooo.** Código a la vista y de **uso libre no
comercial**: puedes usarlo, modificarlo y compartirlo con fines personales, de estudio o hobby.
**No se permite el uso comercial ni vender Draco** (ni cobrar por él o integrarlo en un producto de
pago). Para usos comerciales, pide permiso al autor. Consulta el archivo [LICENSE](LICENSE).
