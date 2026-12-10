# Portfolio de ciberseguridad

Web personal estática con aspecto de terminal Unix. HTML, CSS y JavaScript sin frameworks ni dependencias de compilación.

## Estructura

```
.
├── index.html        página principal (todo el contenido está aquí)
├── 404.html          página de error de GitHub Pages
├── .nojekyll         evita que GitHub Pages procese el sitio con Jekyll
├── css/style.css     estilos y temas claro/oscuro
├── js/terminal.js    terminal interactiva y cambio de tema
└── img/favicon.svg   icono de la pestaña
```

## Personalizar

Busca y reemplaza en `index.html`:

- `[Tu nombre]`, `[tu correo]`, `[año]`, `[centro]`
- `TU-USUARIO` (GitHub) y `TU-PERFIL` (LinkedIn)

## Añadir un proyecto

En `index.html`, copia el bloque entre `PROYECTO` y `FIN DEL PROYECTO` y pégalo debajo. Cambia:

1. `data-slug="..."`: nombre corto sin espacios. Es lo que se escribe en el terminal con `cat <slug>`.
2. La fecha, el nombre de carpeta y las etiquetas de la línea `<summary>`.
3. El contenido del `README.md` del proyecto.
4. Actualiza `total N` en la línea de encima.

Las capturas van en `img/` y se enlazan con `<img src="img/captura.png" alt="Descripción">`. Revisa que no muestren datos reales ni credenciales.

## Probar en local

Abre `index.html` con doble clic, o sirve la carpeta:

```bash
python3 -m http.server 8000
# http://localhost:8000
```

## Publicar gratis en GitHub Pages

1. Crea un repositorio público llamado `TU-USUARIO.github.io`.
2. Sube todos los archivos de esta carpeta a la raíz del repositorio.
3. En **Settings → Pages**, elige **Deploy from a branch**, rama `main`, carpeta `/ (root)`.
4. En unos minutos estará en `https://TU-USUARIO.github.io`.

Cada cambio que subas se publica solo.
