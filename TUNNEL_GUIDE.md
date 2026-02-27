# Guía de Pruebas IP Tunnel (Experimental)

Esta guía explica cómo configurar y arrancar la versión experimental del túnel IP sobre Meshtastic usando este fork.

## 1. Instalación y Entorno

Primero, clona la rama experimental de este repositorio y prepara el entorno virtual:

```bash
git clone -b feature/ip-tunnel-improvements https://github.com/fernandodpr/meshtastic-python.git
cd meshtastic-python

# Crear entorno virtual y activarlo
python3 -m venv venv
source venv/bin/activate

# Instalar dependencias
pip install -e .
```

## 2. Configuración de Canales

Con tu radio conectada por USB, busca un índice de canal ("Index") que esté libre en tu configuración actual:

```bash
./venv/bin/meshtastic --info | grep Channel
```

Supongamos que el índice `2` está libre. Vamos a crear un canal de prueba llamado `iptest` sin encriptación:

```bash
# Borrar lo que hubiera en el index 2 (opcional)
./venv/bin/meshtastic --ch-index 2 --ch-del

# Añadir el canal iptest en ese Index 2 y quitar la contraseña
./venv/bin/meshtastic --ch-index 2 --ch-add iptest --ch-set psk none
```

## 3. Arrancar el Túnel IP

Para conectar tu sistema operativo a la malla, necesitas permisos de `sudo`. Usaremos el `--tunnel-ch 2` (o el que hayas elegido) y la opción `--tunnel-announce` para avisar al resto de miembros de la malla de tu nueva IP:

```bash
sudo ./venv/bin/meshtastic --tunnel --subnet 172.28.251.0/24 --tunnel-ch 2 --tunnel-announce
```

### Modo "Sniffer" (Solo escucha)
Si quieres usar una segunda radio en el mismo ordenador sin crear un conflicto de rutas TUN/TAP, o solo quieres ver qué paquetes IP se mueven sin inyectar tráfico, puedes usar `--tunnel-no-tun`:

```bash
sudo ./venv/bin/meshtastic --tunnel --subnet 172.28.251.0/24 --tunnel-ch 2 --tunnel-no-tun --tunnel-announce
```

Esto interceptará los paquetes pero **no** creará la interfaz de red local `mesh0`.
