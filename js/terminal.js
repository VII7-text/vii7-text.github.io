(function () {
  'use strict';
  var root = document.documentElement;

  /* Tema: claro (ventana clásica) u oscuro (fósforo verde). Se recuerda en el navegador. */
  function getTheme() { try { return localStorage.getItem('theme'); } catch (e) { return null; } }
  function setTheme(t) {
    if (t) root.setAttribute('data-theme', t); else root.removeAttribute('data-theme');
    try { t ? localStorage.setItem('theme', t) : localStorage.removeItem('theme'); } catch (e) {}
  }
  function currentTheme() {
    return root.getAttribute('data-theme') ||
      (window.matchMedia && matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  }
  if (getTheme()) setTheme(getTheme());
  var toggle = document.getElementById('theme-toggle');
  if (toggle) toggle.addEventListener('click', function () { setTheme(currentTheme() === 'dark' ? 'light' : 'dark'); });

  /* Terminal interactiva */
  var form = document.getElementById('form'), input = document.getElementById('cmd'), log = document.getElementById('log');
  if (!form) return;
  var hist = [], hi = 0;
  var projects = {};
  Array.prototype.forEach.call(document.querySelectorAll('.proj'), function (d) { projects[d.getAttribute('data-slug')] = d; });

  function pre(text) { var p = document.createElement('pre'); p.textContent = text; return p; }
  function clone(id) { var n = document.getElementById(id); return n ? n.cloneNode(true) : pre('(vacío)'); }

  var HELP = [
    'comandos disponibles:',
    '  whoami             quién soy',
    '  cat about.txt      sobre mí',
    '  ls                 lista los proyectos',
    '  cat <proyecto>     muestra el README de un proyecto',
    '  cat skills.conf    habilidades',
    '  cat formacion.log  formación',
    '  cat contacto.txt   contacto',
    '  theme              cambia entre tema claro y oscuro',
    '  clear              limpia la pantalla'
  ].join('\n');

  function run(raw) {
    var cmd = raw.trim().replace(/\s+/g, ' ');
    if (!cmd) return null;
    var parts = cmd.split(' '), name = parts[0].toLowerCase(), arg = (parts[1] || '').replace(/^\.\//, '').replace(/\/$/, '');
    switch (name) {
      case 'help': return pre(HELP);
      case 'whoami': return pre(document.querySelector('h1.name').textContent + '\n' + document.querySelector('.role').textContent);
      case 'ls': return pre(Object.keys(projects).map(function (k) { return 'drwxr-xr-x  ' + k + '/'; }).join('\n') || '(sin proyectos)');
      case 'pwd': return pre('/home/usuario');
      case 'theme': setTheme(currentTheme() === 'dark' ? 'light' : 'dark'); return pre('tema: ' + currentTheme());
      case 'sudo': return pre('usuario no está en el archivo sudoers. Este incidente será reportado.');
      case 'rm': return pre('rm: operación no permitida.');
      case 'cat':
        if (!arg) return pre('cat: falta el nombre de un archivo');
        if (arg === 'about.txt') return clone('about-text');
        if (arg === 'skills.conf') return clone('skills-text');
        if (arg === 'formacion.log') return clone('edu-text');
        if (arg === 'contacto.txt') return clone('contact-text');
        if (projects[arg]) return projects[arg].querySelector('.readme').cloneNode(true);
        return pre('cat: ' + arg + ': No existe el archivo o el directorio');
      default: return pre('bash: ' + name + ': orden no encontrada. Escribe help.');
    }
  }

  form.addEventListener('submit', function (e) {
    e.preventDefault();
    var v = input.value;
    input.value = '';
    if (v.trim() === 'clear') { log.textContent = ''; return; }
    if (v.trim()) { hist.push(v); hi = hist.length; }
    var entry = document.createElement('div');
    entry.className = 'entry';
    var echo = document.createElement('p');
    echo.className = 'echo';
    var ps = document.createElement('span');
    ps.className = 'ps';
    ps.textContent = 'usuario@portfolio:~$ ';
    echo.append(ps, document.createTextNode(v));
    entry.append(echo);
    var out = run(v);
    if (out) entry.append(out);
    log.append(entry);
    entry.scrollIntoView({ block: 'nearest' });
  });
  input.addEventListener('keydown', function (e) {
    if (e.key === 'ArrowUp' && hist.length) { e.preventDefault(); hi = Math.max(0, hi - 1); input.value = hist[hi]; }
    else if (e.key === 'ArrowDown' && hist.length) { e.preventDefault(); hi = Math.min(hist.length, hi + 1); input.value = hist[hi] || ''; }
  });
})();
