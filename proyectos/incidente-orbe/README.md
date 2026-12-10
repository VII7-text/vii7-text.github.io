# Investigación de incidente SOC: Talleres Orbe

Caso de práctica de respuesta a incidentes con datos sintéticos. Un correo con una macro lleva a un atacante desde un puesto de administración hasta el servidor de ficheros, de donde saca 2,41 GB. El proyecto reconstruye el ataque a partir de los registros, con reglas Sigma propias y un script reproducible.

**Informe completo:** [informe.html](https://vii7-text.github.io/proyectos/incidente-orbe/informe.html)

> Todo es ficticio: empresa, personas, equipos, dominios `.example` e IP de documentación (RFC 5737). Los hashes no corresponden a ningún fichero real.

## Contenido

```
incidente-orbe/
├── informe.html              informe del incidente (se ve en la web)
├── datos/
│   ├── windows.ndjson        eventos de Seguridad, Sistema y Sysmon
│   ├── proxy.csv             navegación web con inspección TLS
│   └── correo.csv            registros de la pasarela de correo
├── reglas/sigma/             10 reglas Sigma de detección
├── herramientas/
│   ├── generar_datos.py      crea los registros (semilla fija, siempre iguales)
│   └── analizar.py           aplica las reglas, extrae IOC y construye la línea de tiempo
└── resultados/
    ├── alertas.csv
    ├── iocs.csv
    └── linea_de_tiempo.csv
```

## Reproducirlo

```bash
pip install pyyaml
cd herramientas
python3 generar_datos.py   # opcional: los datos ya están en ../datos
python3 analizar.py
```

Salida esperada:

```
Eventos analizados: 1029 (286 Windows, 706 proxy, 37 correo)
Reglas Sigma cargadas: 10 · correlaciones: 2
Alertas: 14
...
IOC extraídos: 15
Cuentas comprometidas: adm.soporte
Línea de tiempo: 30 filas
```

## Técnicas MITRE ATT&CK cubiertas

T1566.001 · T1204.002 · T1059.001 · T1027 · T1105 · T1547.001 · T1071.001 · T1087.002 · T1018 · T1135 · T1003.001 · T1021.002 · T1569.002 · T1560.001 · T1567.002

## Autor

Juan Luis Navarro Giménez · [vii7-text.github.io](https://vii7-text.github.io)
