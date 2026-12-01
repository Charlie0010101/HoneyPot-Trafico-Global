# Honeypot SSH y web en un VPS

Proyecto personal de ciberseguridad: desplegar un honeypot en un VPS expuesto a internet, recolectar los intentos de ataque durante ~3 semanas y documentar los hallazgos.

> **Estado:** terminado (24 oct - 14 nov 2026). Resultados en el [reporte de cierre](reports/2026-11-14_cierre.md).

## Resultados en una mirada

| | |
|---|---|
| Días de recolección | 22 |
| Conexiones | 744, desde 453 IPs distintas de 70 países |
| Sesiones que hicieron algo después de entrar | 16 |
| Campañas identificadas | 4: llave SSH "mdrfckr", gusano de Raspberry Pi, minero Panchan disfrazado de `sshd` y bots de reconocimiento |
| Archivos maliciosos capturados | 3, guardados como evidencia y analizados sin ejecutarlos |

## Objetivo

Observar y documentar qué intentan los atacantes contra un servidor expuesto (SSH y, más adelante, web) sin poner en riesgo nada real.

## Preguntas a responder

1. ¿Qué usuarios y contraseñas se prueban más? → [respondida](reports/2026-11-14_cierre.md#credenciales-más-probadas)
2. ¿De dónde vienen los intentos (países, ASN)? → [respondida](reports/2026-11-14_cierre.md#de-dónde-vinieron)
3. ¿Qué comandos ejecutan si "entran"? → [respondida](reports/2026-11-14_cierre.md#las-4-campañas)
4. ¿Qué rutas web buscan? → parcial: la página señuelo no se montó

## Arquitectura

```
Internet
   │
   ├── :22             ──► Docker (red honeynet, sin salida) ──► Cowrie  (señuelo SSH)
   ├── :<PUERTO_SSH>   ──► SSH real (solo llave, sin contraseña)
   └── :25565          ──► Servidor de Minecraft (servicio real, aparte)

Host ──(cron diario)──► script de resumen ──► Telegram (resumen + logs .gz)
```

- **VPS:** 2 vCPU, 8 GB RAM, Ubuntu.
- **Honeypot SSH:** [Cowrie](https://github.com/cowrie/cowrie) en contenedor sin root, sin capacidades, sistema de archivos de solo lectura y límites de memoria y procesos.
- **Administración:** SSH real en un puerto alterno, solo con llave.
- **Logs:** el script corre en el host (no dentro del contenedor), así el token del bot no queda al alcance de un atacante.

## Modelo de amenaza

| Riesgo | Mitigación |
|---|---|
| Que el honeypot se use como trampolín contra terceros | Regla de `iptables` que bloquea conexiones nuevas hacia afuera desde la red del señuelo ([config](config/honeynet-block.service)) |
| Que un atacante salte del contenedor al host | Sin root, sin capacidades, sin volúmenes del host, `no-new-privileges` |
| Que ataquen mi acceso real | SSH real en otro puerto, solo con llave, sin login por contraseña |
| Que un atacante borre los logs | Resumen y archivo diario enviados fuera del servidor |
| Credenciales filtradas | Token en archivo con permisos `600`, fuera del repo (`.gitignore`) |

## Estructura del repo

```
.
├── README.md
├── config/
│   └── honeynet-block.service   # regla persistente de bloqueo de salida
├── scripts/
│   ├── honeypot_report.py       # resumen diario a Telegram
│   └── analizar.py              # análisis de logs: enriquece IPs y marca lo no confirmado
└── reports/
    ├── 2026-10-24.md            # montaje y puesta en marcha
    └── 2026-11-14_cierre.md     # cierre: resultados, campañas, MITRE e IOC
```

## Calendario

| Fechas | Fase | Estado |
|---|---|---|
| 24-25 oct | Diseño | Hecho |
| 26-28 oct | Montaje (SSH, firewall, Cowrie, bloqueo de salida) | Adelantado: terminado el 24 oct |
| 29-31 oct | Bot de Telegram y pruebas | Adelantado: terminado el 24 oct |
| 24 oct - 14 nov | Recolección | Hecho (22 días) |
| — | Página señuelo web | No se hizo |
| dic 2026 | Análisis y reporte final | Hecho |
| 14 nov | Cierre y apagado | Hecho |

## Ética y alcance

- Solo se ataca/observa infraestructura propia, con datos totalmente inventados.
- Publico estadísticas agregadas y hashes de los archivos capturados, que sirven como indicadores para otros analistas.

## Reportes

- [2026-10-24: montaje y puesta en marcha](reports/2026-10-24.md)
- [2026-11-14: cierre del proyecto](reports/2026-11-14_cierre.md)
