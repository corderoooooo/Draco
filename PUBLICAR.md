# 🚀 Cómo publicar Draco en GitHub

Este repositorio ya está **listo para subir**: tiene el código, el README con capturas, los
tutoriales y un commit inicial. Solo faltan dos cosas que tienes que hacer tú (necesitan tu cuenta
de GitHub): **crear el repositorio remoto** y **subir el `.exe` como Release**.

---

## 1. Crear el repositorio en GitHub

Opción web: entra en <https://github.com/new>, ponle nombre (p. ej. `draco`), **sin** README ni
`.gitignore` (ya los tiene este proyecto), y créalo.

Opción con [GitHub CLI](https://cli.github.com/) (`gh`):

```bash
gh repo create draco --public --source=. --remote=origin --description "Panel de control de red doméstica y PC para Windows"
```

## 2. Subir el código

Desde la carpeta del proyecto:

```bash
git remote add origin https://github.com/TU-USUARIO/draco.git   # si no lo hizo gh
git branch -M main
git push -u origin main
```

Con esto el **código fuente** ya está en GitHub, con el README y las capturas visibles en la portada.

## 3. Compilar el ejecutable

```bash
./build.sh          # genera Draco.exe (necesita Go)
```

## 4. Publicar el `.exe` en Releases

Opción web: en tu repo → **Releases** → *Draft a new release* → crea una etiqueta (p. ej. `v1.0.0`),
pon un título y **arrastra `Draco.exe`** (o `Draco.zip`) a los *assets* → *Publish release*.

Opción con `gh`:

```bash
gh release create v1.0.0 Draco.exe --title "Draco v1.0.0" --notes "Primera versión pública."
# o con el zip que incluye la guía rápida:
# gh release create v1.0.0 Draco.zip --title "Draco v1.0.0" --notes "Primera versión pública."
```

El enlace **⬇️ Descargar** del README (`../../releases/latest`) apuntará automáticamente a la última
release.

---

## Comprobación final

- [ ] El código se ve en GitHub y el README muestra las capturas.
- [ ] Hay una Release con `Draco.exe` descargable.
- [ ] En *Settings → General* el repo tiene una descripción y, si quieres, *topics*
      (`homelab`, `pihole`, `tailscale`, `tor`, `golang`, `windows`).

> **Nota de privacidad:** el repositorio no contiene ninguna IP, contraseña ni dato de tu red real,
> y las capturas usan datos ficticios con los campos sensibles difuminados. Puedes revisarlo con
> `git grep` antes de subir si quieres asegurarte.
