#!/usr/bin/env python3
"""
Analiza los registros del caso "Incidente Talleres Orbe".

1. Carga los registros de Windows/Sysmon, proxy y correo de ../datos/.
2. Aplica las reglas Sigma de ../reglas/sigma/ con un evaluador propio
   (subconjunto de Sigma: modificadores contains, startswith, endswith, all;
   condiciones con and, or, not, "1 of" y "all of").
3. Aplica dos correlaciones que Sigma básico no expresa: balizamiento
   periódico y subida masiva desde un servidor.
4. Extrae indicadores de compromiso (IOC), busca todos los eventos que los
   contienen y construye la línea de tiempo del incidente.
5. Escribe los resultados en ../resultados/.

Requisitos: Python 3.9+ y PyYAML  (pip install pyyaml)
Uso:        python3 analizar.py
"""
import base64
import csv
import glob
import json
import os
import re
import statistics
from collections import defaultdict
from datetime import datetime

try:
    import yaml
except ImportError:
    raise SystemExit("Falta PyYAML. Instálalo con: pip install pyyaml")

AQUI = os.path.dirname(os.path.abspath(__file__))
DATOS = os.path.join(AQUI, "..", "datos")
REGLAS = os.path.join(AQUI, "..", "reglas", "sigma")
SALIDA = os.path.join(AQUI, "..", "resultados")
os.makedirs(SALIDA, exist_ok=True)

ALERTADOS = set()  # eventos que han disparado alguna regla
NIVELES = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def fecha(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


# ------------------------------------------------------------------ carga
def cargar():
    eventos = []
    with open(os.path.join(DATOS, "windows.ndjson"), encoding="utf-8") as f:
        for linea in f:
            e = json.loads(linea)
            e["_fuente"] = "windows"
            e["EventID"] = e["event_id"]
            eventos.append(e)
    with open(os.path.join(DATOS, "proxy.csv"), encoding="utf-8") as f:
        for r in csv.DictReader(f):
            r["_fuente"] = "proxy"
            r["@timestamp"] = r["timestamp"]
            r["host"] = r["src_host"]
            # nombres de campo de la taxonomía de Sigma para proxy
            r["c-useragent"], r["c-uri"], r["cs-method"] = r["user_agent"], r["url"], r["method"]
            r["bytes_out"], r["bytes_in"] = int(r["bytes_out"]), int(r["bytes_in"])
            eventos.append(r)
    with open(os.path.join(DATOS, "correo.csv"), encoding="utf-8") as f:
        for r in csv.DictReader(f):
            r["_fuente"] = "correo"
            r["@timestamp"] = r["timestamp"]
            r["host"] = "pasarela-correo"
            eventos.append(r)
    eventos.sort(key=lambda e: e["@timestamp"])
    return eventos


def categoria(e):
    """Traduce cada evento a la logsource de Sigma que le corresponde."""
    if e["_fuente"] == "proxy":
        return "proxy"
    if e["_fuente"] != "windows":
        return None
    if e["channel"] == "System":
        return "system"
    if e["channel"].endswith("Sysmon/Operational"):
        return {1: "process_creation", 3: "network_connection", 10: "process_access",
                11: "file_event", 13: "registry_set"}.get(e["event_id"])
    return "security"


# ------------------------------------------------------------------ evaluador Sigma
def coincide_campo(valor_evento, modificadores, esperado):
    if valor_evento is None:
        return False
    v = str(valor_evento).lower()
    patrones = esperado if isinstance(esperado, list) else [esperado]
    patrones = [str(p).lower() for p in patrones]

    def uno(p):
        if "contains" in modificadores:
            return p in v
        if "startswith" in modificadores:
            return v.startswith(p)
        if "endswith" in modificadores:
            return v.endswith(p)
        return v == p

    return all(uno(p) for p in patrones) if "all" in modificadores else any(uno(p) for p in patrones)


def coincide_seleccion(evento, seleccion):
    if isinstance(seleccion, list):  # lista de mapas = OR
        return any(coincide_seleccion(evento, s) for s in seleccion)
    for clave, esperado in seleccion.items():
        campo, *mods = clave.split("|")
        if not coincide_campo(evento.get(campo), mods, esperado):
            return False
    return True


def evaluar_condicion(cond, resultados):
    """Resuelve la condición de Sigma: sustituye cada selección por True/False y evalúa la lógica."""
    def grupo(m):
        cuantos, patron = m.group(1), m.group(2)
        valores = [v for n, v in resultados.items() if re.fullmatch(patron.replace("*", ".*"), n)]
        return str(any(valores) if cuantos == "1" else all(valores))

    expr = re.sub(r"\b(1|all) of (\w+\*?)", grupo, cond)
    expr = re.sub(r"\b(?!and\b|or\b|not\b|True\b|False\b)[A-Za-z_]\w*\b",
                  lambda m: str(resultados[m.group(0)]), expr)
    if not re.fullmatch(r"[\sA-Za-z()]*", expr) or set(re.findall(r"\w+", expr)) - {"and", "or", "not", "True", "False"}:
        raise ValueError(f"Condición no admitida: {cond}")
    return eval(expr, {"__builtins__": {}}, {})  # solo True/False, and/or/not y paréntesis


def cargar_reglas():
    reglas = []
    for ruta in sorted(glob.glob(os.path.join(REGLAS, "*.yml"))):
        with open(ruta, encoding="utf-8") as f:
            r = yaml.safe_load(f)
        r["_archivo"] = os.path.basename(ruta)
        r["_categoria"] = r["logsource"].get("category") or r["logsource"].get("service")
        reglas.append(r)
    return reglas


def aplicar_sigma(eventos, reglas):
    alertas = []
    for e in eventos:
        cat = categoria(e)
        for r in reglas:
            if r["_categoria"] != cat:
                continue
            det = r["detection"]
            res = {k: coincide_seleccion(e, v) for k, v in det.items() if k != "condition"}
            if evaluar_condicion(det["condition"], res):
                alertas.append(alerta(e, r["title"], r["level"], r["_archivo"],
                                      [t[7:].upper() for t in r.get("tags", []) if t.startswith("attack.t")]))
    return alertas


def alerta(e, regla, nivel, origen, tecnicas, detalle=None):
    usuario = e.get("User") or e.get("user") or e.get("TargetUserName") or e.get("SubjectUserName") or ""
    if not detalle:
        detalle = (e.get("CommandLine") or e.get("TargetObject") or e.get("TargetImage")
                   or e.get("ServiceName") or e.get("url") or "")
    ALERTADOS.add(id(e))
    return {"timestamp": e["@timestamp"], "regla": regla, "nivel": nivel, "origen": origen,
            "host": e["host"], "usuario": usuario, "detalle": detalle, "tecnicas": " ".join(tecnicas)}


# ------------------------------------------------------------------ correlaciones
def correlacion_balizamiento(eventos):
    """Peticiones POST a un mismo destino a intervalos casi constantes (mando y control)."""
    por_par = defaultdict(list)
    for e in eventos:
        if e["_fuente"] == "proxy" and e["method"] == "POST":
            dominio = re.sub(r"^https?://([^/]+).*", r"\1", e["url"])
            por_par[(e["host"], dominio)].append(e)
    salida = []
    for (host, dominio), lista in por_par.items():
        if len(lista) < 30:
            continue
        tiempos = [fecha(e["@timestamp"]) for e in lista]
        intervalos = [(b - a).total_seconds() for a, b in zip(tiempos, tiempos[1:])]
        media, desv = statistics.mean(intervalos), statistics.pstdev(intervalos)
        if desv / media < 0.25:  # muy regular: lo humano no se parece a esto
            salida.append(alerta(lista[0], "Balizamiento periódico (correlación)", "high", "correlacion",
                                 ["T1071.001"], f"{host} → {dominio}: {len(lista)} POST, intervalo {media:.0f} s ± {desv:.1f} s"))
    return salida


def correlacion_subida_masiva(eventos, umbral=1_000_000_000, ventana_s=1800):
    """Un servidor envía más de 1 GB en 30 minutos a internet."""
    por_host = defaultdict(list)
    for e in eventos:
        if e["_fuente"] == "proxy" and e["src_host"].startswith("SRV-"):
            por_host[e["host"]].append(e)
    salida = []
    for host, lista in por_host.items():
        for i, ini in enumerate(lista):
            t0, total, disparo = fecha(ini["@timestamp"]), 0, None
            for e in lista[i:]:
                if (fecha(e["@timestamp"]) - t0).total_seconds() > ventana_s:
                    break
                total += e["bytes_out"]
                if total > umbral and disparo is None:
                    disparo = e  # la alerta salta en el evento que supera el umbral
            if disparo:
                destinos = sorted({re.sub(r"^https?://([^/]+).*", r"\1", e["url"]) for e in lista[i:]})
                salida.append(alerta(disparo, "Subida masiva desde un servidor (correlación)", "critical", "correlacion",
                                     ["T1567.002", "T1048"], f"{host}: {total / 1e9:.2f} GB en 30 min hacia {', '.join(destinos)} (umbral de 1 GB superado)"))
                break
    return salida


# ------------------------------------------------------------------ IOC y línea de tiempo
def decodificar_powershell(cmd):
    m = re.search(r"-enc(?:odedcommand)?\s+([A-Za-z0-9+/=]{16,})", cmd or "", re.I)
    if not m:
        return None
    try:
        return base64.b64decode(m.group(1)).decode("utf-16-le")
    except Exception:
        return None


def extraer_iocs(eventos, alertas):
    iocs = {}

    def add(tipo, valor, contexto, ts):
        k = (tipo, valor)
        if k not in iocs:
            iocs[k] = {"tipo": tipo, "valor": valor, "contexto": contexto, "primera_vez": ts, "ultima_vez": ts}
        iocs[k]["ultima_vez"] = max(iocs[k]["ultima_vez"], ts)

    hosts_alerta = {a["host"] for a in alertas}
    for e in eventos:
        ts = e["@timestamp"]
        if e["_fuente"] == "proxy" and e["category"] == "sin-categoria" and e["host"] in hosts_alerta:
            dominio = re.sub(r"^https?://([^/]+).*", r"\1", e["url"])
            add("dominio", dominio, "Mando y control / descarga", ts)
            add("ip", e["dest_ip"], f"Resuelve {dominio}", ts)
        if e["_fuente"] == "proxy" and e["user_agent"].startswith("rclone"):
            dominio = re.sub(r"^https?://([^/]+).*", r"\1", e["url"])
            add("dominio", dominio, "Destino de la exfiltración", ts)
            add("ip", e["dest_ip"], f"Resuelve {dominio}", ts)
        dec = decodificar_powershell(e.get("CommandLine"))
        if dec:
            for u in re.findall(r"https?://[^'\" )]+", dec):
                add("url", u, "Descarga de la primera fase (PowerShell decodificado)", ts)
        if e.get("Hashes"):
            add("sha256", e["Hashes"].split("=", 1)[1], f"Binario {os.path.basename(e['Image'].replace(chr(92), '/'))}", ts)
        if e["_fuente"] == "correo" and e["attachment"].lower().endswith((".docm", ".xlsm", ".iso", ".lnk", ".js")):
            add("remitente", e["from"], f"Correo de phishing: {e['subject']}", ts)
            add("adjunto", e["attachment"], "Documento con macros recibido por correo", ts)
            add("sha256", e["attachment_sha256"], f"Hash del adjunto {e['attachment']}", ts)
        if e["_fuente"] == "windows" and e.get("TargetFilename", "").lower().startswith(("c:\\programdata\\", "c:\\users\\public\\")) \
                or "\\appdata\\roaming\\microsoft\\updsvc" in e.get("TargetFilename", "").lower():
            add("fichero", e["TargetFilename"], f"Creado en {e['host']} por {e.get('Image')}", ts)
    return sorted(iocs.values(), key=lambda i: i["primera_vez"])


def linea_de_tiempo(eventos, iocs, cuentas):
    """Todos los eventos que contienen un IOC o una cuenta comprometida.
    Las balizas y los trozos de la exfiltración se resumen en una fila cada uno."""
    valores = [i["valor"].lower() for i in iocs]
    filas, grupos = [], {}
    for e in eventos:
        texto = " ".join(str(v) for v in e.values()).lower()
        relevante = id(e) in ALERTADOS or any(v in texto for v in valores) \
            or e.get("TargetUserName") in cuentas or e.get("SubjectUserName") in cuentas
        if not relevante:
            continue
        grupo = None
        if e["_fuente"] == "proxy" and e["url"].endswith("/api/v2/sync"):
            grupo = "baliza-proxy"
        elif e["_fuente"] == "windows" and e["event_id"] == 3:
            grupo = "baliza-sysmon"
        elif e["_fuente"] == "proxy" and e["method"] == "PUT":
            grupo = "exfiltracion"
        if grupo:
            if grupo not in grupos:
                grupos[grupo] = {"fila": {"timestamp": e["@timestamp"], "fuente": e["_fuente"], "host": e["host"], "evento": ""},
                                 "n": 0, "bytes": 0, "fin": e["@timestamp"], "muestra": e}
                filas.append(grupos[grupo]["fila"])
            g = grupos[grupo]
            g["n"] += 1
            g["bytes"] += e.get("bytes_out", 0) if isinstance(e.get("bytes_out"), int) else 0
            g["fin"] = e["@timestamp"]
            continue
        filas.append({"timestamp": e["@timestamp"], "fuente": e["_fuente"], "host": e["host"], "evento": describir(e)})
    for nombre, g in grupos.items():
        m, fin = g["muestra"], g["fin"][11:19]
        if nombre == "baliza-proxy":
            g["fila"]["evento"] = f"Balizamiento HTTPS: {g['n']} POST a {m['url']} hasta las {fin} (≈ uno por minuto)"
        elif nombre == "baliza-sysmon":
            g["fila"]["evento"] = f"Sysmon registra {g['n']} conexiones de updsvc.exe a {m['DestinationHostname']} ({m['DestinationIp']}:443) hasta las {fin}"
        else:
            g["fila"]["evento"] = (f"Exfiltración: {g['n']} PUT de {m['bytes_out'] / 1e6:.0f} MB a "
                                   f"{re.sub(r'/[^/]+$', '/', m['url'])} hasta las {fin}, {g['bytes'] / 1e9:.2f} GB en total, UA={m['user_agent']}")
    return filas, {k: g["n"] for k, g in grupos.items()}


def describir(e):
    if e["_fuente"] == "correo":
        return f"Correo de {e['from']} a {e['to']}: «{e['subject']}» con {e['attachment'] or 'sin adjunto'} ({e['verdict']})"
    if e["_fuente"] == "proxy":
        tam = e["bytes_out"] if e["method"] in ("POST", "PUT") else e["bytes_in"]
        return f"{e['method']} {e['url']} → {e['status']} ({tam / 1e6:.2f} MB) UA={e['user_agent'][:28]}"
    eid = e["event_id"]
    if eid == 1:
        dec = decodificar_powershell(e["CommandLine"])
        extra = f"  [decodificado: {dec}]" if dec else ""
        return f"Proceso {os.path.basename(e['Image'].replace(chr(92), '/'))} (padre {os.path.basename(e['ParentImage'].replace(chr(92), '/'))}): {e['CommandLine']}{extra}"
    if eid == 3:
        return f"Conexión {os.path.basename(e['Image'].replace(chr(92), '/'))} → {e['DestinationHostname']} ({e['DestinationIp']}:{e['DestinationPort']})"
    if eid == 10:
        return f"{os.path.basename(e['SourceImage'].replace(chr(92), '/'))} abre {e['TargetImage']} con acceso {e['GrantedAccess']}"
    if eid == 11:
        return f"Fichero creado: {e['TargetFilename']}"
    if eid == 13:
        return f"Registro: {e['TargetObject']} = {e['Details']}"
    if eid == 4624:
        return f"Inicio de sesión de {e['TargetUserName']} (tipo {e['LogonType']}) desde {e['IpAddress']} ({e['WorkstationName']})"
    if eid == 4672:
        return f"Privilegios especiales para {e['SubjectUserName']}: {e['PrivilegeList']}"
    if eid == 7045:
        return f"Servicio instalado: {e['ServiceName']} ({e['ImagePath']})"
    return json.dumps(e, ensure_ascii=False)


def escribir_csv(nombre, filas, campos):
    with open(os.path.join(SALIDA, nombre), "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=campos)
        w.writeheader()
        w.writerows(filas)


def main():
    eventos = cargar()
    reglas = cargar_reglas()
    alertas = aplicar_sigma(eventos, reglas) + correlacion_balizamiento(eventos) + correlacion_subida_masiva(eventos)
    alertas.sort(key=lambda a: a["timestamp"])
    iocs = extraer_iocs(eventos, alertas)
    # Cuentas comprometidas: las que inician sesión en un servidor desde un equipo con alertas
    hosts_alerta = {a["host"] for a in alertas}
    ips_alerta = {e["src_ip"] for e in eventos if e["_fuente"] == "proxy" and e["host"] in hosts_alerta}
    cuentas = {e["TargetUserName"] for e in eventos if e["_fuente"] == "windows" and e["event_id"] == 4624
               and e["host"].startswith("SRV-") and e.get("IpAddress") in ips_alerta}
    filas, resumidos = linea_de_tiempo(eventos, iocs, cuentas)

    escribir_csv("alertas.csv", alertas, ["timestamp", "nivel", "regla", "host", "usuario", "tecnicas", "detalle", "origen"])
    escribir_csv("iocs.csv", iocs, ["tipo", "valor", "contexto", "primera_vez", "ultima_vez"])
    escribir_csv("linea_de_tiempo.csv", filas, ["timestamp", "fuente", "host", "evento"])

    print(f"Eventos analizados: {len(eventos)} ({sum(e['_fuente'] == 'windows' for e in eventos)} Windows, "
          f"{sum(e['_fuente'] == 'proxy' for e in eventos)} proxy, {sum(e['_fuente'] == 'correo' for e in eventos)} correo)")
    print(f"Reglas Sigma cargadas: {len(reglas)} · correlaciones: 2")
    print(f"Alertas: {len(alertas)}")
    for a in alertas:
        print(f"  {a['timestamp'][11:19]}  {a['nivel']:<8} {a['host']:<12} {a['regla']}")
    print(f"IOC extraídos: {len(iocs)}")
    print(f"Cuentas comprometidas: {', '.join(sorted(cuentas)) or 'ninguna'}")
    print(f"Línea de tiempo: {len(filas)} filas (resumidos: {', '.join(f'{k} {v}' for k, v in resumidos.items())})")
    print("Resultados en ../resultados/")


if __name__ == "__main__":
    main()
