# netmon

[English](README.md) · **Español**

![netmon: latencia por tramo, de la Mac al router, al proveedor y a internet](docs/banner.png)

Un monitor de la red de casa que corre en una Raspberry Pi, con una app para la barra de menú de macOS. Te dice si una conexión lenta es culpa del Wi-Fi, del router o del proveedor, y vigila la red local contra algunos ataques comunes.

El servicio de la Pi es un solo archivo de Python que usa únicamente la biblioteca estándar.

```mermaid
flowchart LR
    Mac["App de la barra de macOS"] -- "datos en vivo, historial" --> Pi
    Mac -- "tests de velocidad, servidores de cada app" --> Pi
    Browser["Panel web"] -- "flujo SSE" --> Pi
    Pi["netmon.py en una Raspberry Pi (por cable)"] -- "contadores WAN por UPnP" --> Router
    Pi -- "ping / saludo TCP" --> Targets["router, salto del proveedor, internet, sitios"]
    Pi -- "ARP, mDNS, DHCP" --> LAN["Red local"]
    Pi -- "alertas" --> ntfy["Teléfono (ntfy)"]
```

## Qué hace

**Calidad de la conexión**
- Mide el tráfico de la WAN con los contadores UPnP del router cada 2 s. Contempla que el contador de 32 bits se reinicia.
- Mide latencia y pérdida cada segundo hacia el router, el primer salto del proveedor (lo detecta solo) y destinos de internet, para ubicar el problema en el tramo correcto.
- Mide la latencia a los sitios que usas, por ICMP o por saludo TCP si el servidor no responde al ping.
- Mide el tiempo de DNS, detecta cortes y cuenta los datos usados por día y por mes.
- Da una nota de la A a la F con un diagnóstico en lenguaje simple. Usa el último test de velocidad como medida de la latencia con carga.

**Seguridad de la red local**
- Suplantación del router por ARP: los avisos breves son informativos y los repetidos, críticos.
- Barridos (más de 40 IPs por minuto desde un equipo), conflictos de IP y equipos nuevos.
- Puertos UPnP nuevos y servidores DHCP ajenos (envía un DHCP DISCOVER cada 30 minutos).
- Puertos TCP señuelo (21, 23, 139, 445, 3389 y 5900) que alertan ante cualquier conexión.

**Alertas** al teléfono con [ntfy](https://ntfy.sh): cortes, latencia y pérdida, baja de la nota, equipos nuevos y eventos de seguridad. Cada alerta tiene su aviso de recuperación y un tiempo de espera.

**App de macOS ("Home Network")**
- Ítems en la barra de menú para el tráfico y para el camino Mac → router → proveedor → internet, o uno solo en modo compacto.
- Una ventana con la latencia por tramo, la nota y el diagnóstico, un diagnóstico del Wi-Fi local y gráficos desplegables (de 3 min a 24 h).
- Tests de velocidad con `networkQuality` de Apple, a pedido o automáticos cuando la red está tranquila. Los resultados se suben a la Pi.
- Un observador opcional que lee `nettop` para saber a qué servidores se conectan de verdad Slack, WhatsApp, Claude, Zoom y Meet. Así la Pi mide esos servidores y no las páginas web.

## Requisitos

- **Pi:** Raspberry Pi OS u otro Linux con iproute2 y systemd, Python 3.8+, cable de red y un router con UPnP IGD activo.
- **Mac (opcional):** macOS 14+ con Xcode o las Command Line Tools.

## Instalación

En la Pi:

```bash
git clone https://github.com/MarceloB10/netmon.git
sudo bash netmon/deploy/install.sh
```

El script instala el servicio en `/opt/netmon` y crea `/etc/netmon.json` a partir del ejemplo si no existe. También activa una unidad de systemd con watchdog y deja el journal en RAM para cuidar la tarjeta SD. Con `DISABLE_WIRELESS=1` apaga el Wi-Fi y el Bluetooth de la Pi (solo si va por cable).

Abre `http://<ip-de-la-pi>/` para ver el panel.

En la Mac:

```bash
cd netmon/macbar
./build.sh            # compila, instala en ~/Applications y arranca al iniciar sesión
./build.sh /tmp/out   # solo compila
defaults write local.netmon.homenetwork server http://<ip-de-la-pi>
```

## Configuración

Edita `/etc/netmon.json` (o apunta `NETMON_CONFIG` a otro archivo) y reinicia el servicio. Lo que no pongas usa el valor por defecto de `netmon.py`. Las claves principales:

| Clave | Por defecto | Para qué sirve |
|---|---|---|
| `iface` | `eth0` | Interfaz para el barrido ARP y las pruebas de DHCP |
| `gateway` | `192.168.1.1` | IP del router para UPnP y la vigilancia de ARP |
| `plan_down_mbps` | `600` | Velocidad de bajada de tu plan |
| `ping_targets` | router, 1.1.1.1, 8.8.8.8 | Equipos a los que hace ping cada segundo |
| `services` | Google, YouTube, GitHub… | Sitios a medir: `{id, name, host, tcp?, observe?}` |
| `ntfy_topic` | vacío | Tópico de ntfy para las alertas (vacío = apagadas) |
| `alert_latency_ms`, `alert_loss_pct` | `100`, `2.0` | Umbrales de alerta |
| `observer_token` | sin definir | Clave compartida con el observador de la Mac |

Los ajustes de la app de Mac están en el dominio `local.netmon.homenetwork` de `defaults`: `server`, `observerToken` y `speedtestHours` (0 apaga los tests automáticos).

## API

| Endpoint | Qué devuelve |
|---|---|
| `GET /api/now` | Estado actual: tráfico, latencia, nota y diagnóstico |
| `GET /api/live?since=` | El estado más los últimos 15 minutos de series (incremental) |
| `GET /api/history?range=1h…365d` | Historial agregado; con `services=1` incluye los sitios |
| `GET /api/devices` | Equipos vistos en la red |
| `GET /api/security` | Puertos UPnP, servidores DHCP, señuelos y eventos recientes |
| `GET /api/events`, `/api/usage`, `/api/speedtests`, `/api/servers` | Eventos, consumo, tests de velocidad y servidores observados |
| `GET /api/stream` | Eventos del servidor (SSE) cada 2 s |
| `POST /api/speedtests`, `/api/observed`, `/api/devices/<mac>` | Los usa la app de Mac |

## Seguridad

- El panel y la API no piden login. Úsalo solo en una red de confianza y no lo expongas a internet.
- `POST /api/speedtests` y `POST /api/devices/<mac>` aceptan escrituras de cualquier equipo de la red. `/api/observed` exige el encabezado `X-Netmon-Token`.
- La Pi solo ve el tráfico dirigido a ella: no puede mostrar el consumo de cada equipo ni los sitios que visita.

## Tests

```bash
python3 tests/test_netmon.py
python3 tests/test_upnp.py
```

## Licencia

[MIT](LICENSE). El archivo opcional de fabricantes de MAC que descarga `install.sh` (`nmap-mac-prefixes`) es de Nmap y tiene su propia licencia.
