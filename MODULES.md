# Arquitectura modular de Draco

Draco es **un único `Draco.exe`** que hace de *launcher* y, además, contiene todos
los módulos integrados:

| Módulo | Rol | Qué hace |
|--------|-----|----------|
| **Draco Hub** | `hub` | Router, dispositivos de la red, Pi-hole, Tailscale, Tor |
| **Draco Health** | `health` | Rendimiento, hardware, limpieza, Defender, seguridad, tareas programadas |
| **Draco Audit** | `audit` | Auditoría defensiva: escaneo de puertos, riesgos y CVE, con historial |
| **Draco Feed** | `feed` | Noticias de ciberseguridad, CVE nuevas, CISA KEV, consejos |
| **Draco Homelab** | `homelab` | Métricas de la Raspberry (CPU/RAM/temp), servicios y reinicio por SSH |

Al abrir `Draco.exe` arranca en el rol `all`: **un solo proceso y una sola ventana**
que sirve el launcher y todos los módulos. Al pulsar una tarjeta se **navega** a la
página del módulo dentro de la misma ventana (no se abren pestañas ni ventanas nuevas).

Los roles existen para poder servir cada página por separado si hiciera falta:

```
Draco.exe                       → todo en una ventana (rol "all", puerto 8787)
Draco.exe -serve hub            → solo Draco Hub (puerto 8790)
Draco.exe -serve health         → solo Draco Health (puerto 8791)
Draco.exe -run clean            → ejecuta la limpieza programada y sale (sin ventana)
Draco.exe -run defender         → ejecuta el análisis de Defender y sale (sin ventana)
```

- **Un solo binario, varios roles**: un único código, sin duplicarlo.
- **Una ventana**: el launcher y los módulos conviven en el mismo proceso.
- Todo escucha solo en `127.0.0.1` con un token por sesión.

Los módulos están **definidos en el código** (`builtinModules()` en `launcher.go`),
no se cargan desde disco.

## Tareas programadas con Draco cerrado

**Draco Health → Programadas** permite activar, con un interruptor, la limpieza de
temporales y el análisis rápido de Defender. Al activarlas, Draco las registra en el
**Programador de tareas de Windows** (`schtasks`), que lanza `Draco.exe -run clean` o
`Draco.exe -run defender`. Así se ejecutan **aunque Draco esté cerrado**. Al desactivar
el interruptor se elimina la tarea. Ver `schedule.go` + `registerSchedTask`/`removeSchedTask`.

## Login del módulo Homelab

Para **entrar** a Draco Homelab hay que introducir las credenciales SSH de la Raspberry
(host, usuario y contraseña). Al pulsar *Entrar*, Draco **verifica las credenciales
conectando de verdad por SSH** (`golang.org/x/crypto/ssh`, vendorizado en `third_party/`);
solo si la conexión funciona se desbloquea el módulo. La contraseña se guarda **cifrada**
con DPAPI de Windows (`protect`/`unprotect`), de modo que la próxima vez puedes entrar
dejando el campo vacío. El botón *Bloquear* cierra la sesión del módulo, y al reabrirlo se
vuelve a pedir el login. Las métricas y el reinicio de servicios quedan bloqueados hasta
iniciar sesión (`homelabAuthed`). Ver `homelab.go` (`/api/homelab/login`) + `sshclient.go`.

---

## Añadir un módulo nuevo "Draco X"

Requiere tocar el código y recompilar (el código está en la carpeta `src/`):

1. **Interfaz:** crea `web/x.html` (lo más fácil: copiar `web/health.html`).
   Mantén el `TOKEN`, el latido (`/api/ping`), el `pagehide` y el enlace
   `‹ Módulos` (que llama a `/api/quit`).
2. **Backend (opcional):** `x.go` con `func (a *App) xRoutes(mux *http.ServeMux)`
   registrando `/api/x/...`. Si usa cosas de Windows, divídelo en
   `x_windows.go` + `x_other.go`.
3. **Regístralo:**
   - `main.go`: añade `web/x.html` al `//go:embed`; en `pageFile` añade
     `"x": "x.html"`; en `defaultPort()` añade su puerto; en `routes()` añade
     `if role == "x" { a.xRoutes(mux) }`.
   - `launcher.go`: añade el módulo a `builtinModules()`.
4. **Recompila:** `./build.sh` (o `go build -o Draco.exe .`).

## Compilar

```bash
./build.sh            # desde la raíz; genera Draco.exe en la raíz
# o, desde src/:
cd src && GOFLAGS=-mod=mod GOOS=windows GOARCH=amd64 \
  go build -trimpath -ldflags "-s -w -H windowsgui" -o ../Draco.exe .
```
