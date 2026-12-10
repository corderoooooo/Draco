# 🔀 Usar Draco con otro router

Las funciones **avanzadas de router** de Draco Hub (lista de dispositivos del router, Wi-Fi, filtro
MAC, reinicio y test de velocidad del router) están escritas para el firmware del **Sagemcom
F@st 5657** (operadores tipo MásMóvil / Lowi / Vodafone en España), que expone una API JSON en
`/cgi/json-req`.

Pero **Draco funciona con cualquier router**. Esta guía explica qué funciona sin tocar nada y, si
quieres, cómo **modificar el código** para dar soporte nativo a otra marca.

> 📁 Todas las rutas de archivos de esta guía (`main.go`, `netscan.go`, `sagemcom.go`,
> `web/index.html`…) son **relativas a la carpeta [`src/`](../src/)**, donde vive el código fuente.

---

## 1. Lo que ya funciona con cualquier router (sin tocar nada)

Al arrancar, Draco llama a `routerKind()` (en `main.go`) y prueba la API de Sagemcom:

```go
// main.go
vals, errs := rt.GetValues([]string{"Device/DeviceInfo"})
if len(vals) > 0 && len(vals[0]) > 0 && (len(errs) == 0 || errs[0] == "") {
    kind, ok = "sagemcom", true      // es un Sagemcom → API completa
} else {
    kind = "generic"                 // otro router → modo genérico
}
```

Si **no** es un Sagemcom, Draco pasa a **modo genérico**:

- **Dispositivos**: se detectan **escaneando la red desde el PC** (barrido de ping + tabla ARP),
  sin depender del router — ver `netscan.go` (`scanLAN()`).
- **Bloquear un dispositivo**: se hace **a través del Pi-hole** (le corta el DNS; no lo expulsa del
  Wi-Fi).
- Las pestañas **Wi-Fi** y **Router avanzado** se desactivan con un aviso.

Y funcionan **exactamente igual** con cualquier router: **Diagnóstico, Pi-hole, VPN (Tailscale),
Tor, Draco Health, Audit, Feed y Homelab**. Para la mayoría de la gente, el modo genérico + Pi-hole
es suficiente.

---

## 2. Forzar el modo genérico (el cambio más simple)

Si tu router no es Sagemcom y no quieres que Draco pierda unos segundos intentando su API en cada
arranque, fuerza el modo genérico. En `main.go`, dentro de `routerKind()`, sustituye el cuerpo por:

```go
func (a *App) routerKind() (kind string, ok bool, reason string) {
    return "generic", false, "modo genérico forzado"
}
```

Recompila (`./build.sh`) y listo: Draco no volverá a intentar hablar con el router.

---

## 3. Dar soporte NATIVO a otro router

Si tu router tiene una API de administración (muchos la tienen), puedes escribir un **controlador**
que la use. El patrón a seguir es el de `sagemcom.go`.

### 3.1. Qué tiene que ofrecer un controlador

El Hub lee y escribe el router a través de dos endpoints (en `main.go`):

| Endpoint | Para qué | Función interna |
|---|---|---|
| `POST /api/router/get`  | leer parámetros (dispositivos, Wi-Fi, DHCP…) | `GetValues(xpaths)` |
| `POST /api/router/set`  | escribir un parámetro | `SetValue(xpath, value)` |
| `POST /api/router/reboot` | reiniciar el router | `Reboot()` |
| `POST /api/router/speedtest` | test de velocidad del router | (opcional) |

El frontend (`web/index.html`) pide los datos por **rutas estilo xpath** del modelo TR-181 de
Sagemcom, por ejemplo:

- `Device/Hosts/Hosts` → lista de dispositivos (`HostName`, `IPAddress`, `PhysAddress`, `Active`…)
- `Device/WiFi/Radios`, `Device/WiFi/SSIDs` → Wi-Fi
- `Device/DHCPv4/Server/Pools` → rango DHCP
- `Device/DeviceInfo` → modelo, versión, uptime

### 3.2. Dos caminos

**Camino A — Traducir tu router al modelo que ya espera el Hub (menos trabajo en el frontend).**
Crea `mirouter.go` con un tipo que implemente `GetValues` / `SetValue` y, cuando el Hub pida
`Device/Hosts/Hosts`, devuélvele la lista de equipos de **tu** router con los mismos nombres de
campo (`HostName`, `IPAddress`, `PhysAddress`, `Active`). Así no tocas la interfaz. Ejemplos de API
por marca:

- **FRITZ!Box** → TR-064 (SOAP) / `http://fritz.box:49000`.
- **OpenWrt** → `ubus` sobre HTTP (RPC JSON) o LuCI.
- **MikroTik** → API REST (`/rest/...`) en RouterOS 7.
- **ASUS/otros** → la cookie de sesión de su web + endpoints internos.

Esqueleto:

```go
// mirouter.go
type MiRouter struct{ Host, User, Pass string /* ... */ }

func (r *MiRouter) GetValues(xpaths []string) (values []any, errs []string) {
    for _, x := range xpaths {
        switch {
        case x == "Device/Hosts/Hosts":
            hosts := r.listarDispositivos()      // ← llama a la API de TU router
            values = append(values, hosts); errs = append(errs, "")
        case x == "Device/DeviceInfo":
            values = append(values, map[string]any{"DeviceInfo": map[string]any{
                "ModelName": "MiRouter", "SoftwareVersion": "1.0", "UpTime": r.uptime()}})
            errs = append(errs, "")
        default:
            values = append(values, nil); errs = append(errs, "no soportado")
        }
    }
    return
}
func (r *MiRouter) SetValue(xpath, value string) error { /* ... */ return nil }
func (r *MiRouter) Reboot() error { /* ... */ return nil }
```

Cada `listarDispositivos()` debe devolver una lista de mapas con, al menos:
`HostName`, `IPAddress`, `PhysAddress`, `Active` (y opcionalmente `InterfaceType` = `"WiFi"`/`"Ethernet"`).

**Camino B — Adaptar el frontend a tu API.** Si no quieres imitar el modelo de Sagemcom, cambia las
vistas de `web/index.html` (`views.dispositivos`, `views.wifi`, `views.router`) para que llamen a
**tus** endpoints. Es más trabajo pero más directo si tu router devuelve un JSON muy distinto.

### 3.3. Enganchar el controlador

1. En `main.go`, donde se crea el cliente del router (`a.clients()` / el campo `a.router`), decide
   qué controlador usar (por config o autodetección) y haz que `routerKind()` devuelva `"sagemcom"`
   (= “tengo router nativo, enseña todas las pestañas”) cuando tu controlador conecte.
2. Los handlers `/api/router/get|set|reboot` ya llaman a esos métodos: si tu tipo implementa la
   misma interfaz, no hay que tocarlos.
3. Recompila con `./build.sh`.

### 3.4. Consejo

Empieza **solo por `Device/Hosts/Hosts`** (la lista de dispositivos). Con eso ya tienes la pestaña
**Dispositivos** funcionando contra tu router. El Wi-Fi y el resto los puedes añadir después, campo
a campo, viendo qué xpaths pide la vista correspondiente en `web/index.html`.

---

¿Dudas sobre qué campos pide cada vista? Busca `rget(` y `/api/router/get` en `web/index.html`:
ahí verás exactamente qué xpaths necesita cada pantalla.
