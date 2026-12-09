# HTTP Sniffer — gadget + tu script + app visor

## Qué hace
- `hook/gadget_hook.js`: tu script, hookea `StringBuilder.toString()`
  y escribe a un archivo de log cada vez que detecta una request HTTP
  real (GET/POST/CONNECT + Host). Corre embebido en `frida-gadget`
  dentro de la app objetivo, en modo "script" (se auto-carga sola al
  abrir la app, sin necesitar PC ni ningún proceso Frida escuchando
  desde afuera).
- `scripts/inject_gadget.sh` + `scripts/patch_smali.py`: automatizan
  meterle el gadget + tu script a un APK objetivo (descompilar con
  apktool, inyectar, recompilar, firmar). Corre en Termux.
- `ViewerApp/`: una app Android simple — **"HTTP Sniffer"** — que
  escanea sola todas las apps que inyectaste y te muestra el tráfico
  capturado en vivo, en una sola vista. No hace nada más que eso.

## 1. Setup de Termux (una sola vez)

Instalá Termux desde F-Droid: https://f-droid.org/packages/com.termux/

```bash
pkg update -y && pkg upgrade -y
pkg install -y openjdk-17 python unzip wget android-tools
pip install frida-tools

mkdir -p ~/bin
wget -O ~/bin/apktool https://raw.githubusercontent.com/iBotPeaches/Apktool/master/scripts/linux/apktool
wget -O ~/bin/apktool.jar https://bitbucket.org/iBotPeaches/apktool/downloads/apktool_2.9.3.jar
chmod +x ~/bin/apktool ~/bin/apktool.jar
echo 'export PATH=$PATH:~/bin' >> ~/.bashrc
source ~/.bashrc

termux-setup-storage
```

## 2. Inyectar el script en la app objetivo

```bash
cd ~
cp /sdcard/Download/FridaGadgetSniffer.zip .
unzip FridaGadgetSniffer.zip
cd FridaGadgetSniffer/scripts
chmod +x inject_gadget.sh

# Sacá el APK de la app objetivo
pm path net.xj.vpn
cp /data/app/.../base.apk /sdcard/Download/objetivo.apk

# Fijate tu arquitectura
getprop ro.product.cpu.abi   # normalmente arm64-v8a -> usá "arm64"

./inject_gadget.sh /sdcard/Download/objetivo.apk arm64
```

Esto genera `objetivo_inyectado.apk`. Instalalo (desinstalá antes la
versión original del mismo paquete, porque la firma cambia):
```bash
adb install objetivo_inyectado.apk
```
o copialo a un file manager y abrilo con "orígenes desconocidos"
habilitado.

Abrí la app objetivo normalmente: el gadget se carga solo y empieza a
escribir en
`/sdcard/Android/data/<paquete_objetivo>/files/sniffer_log.txt`.

## 3. Compilar la app visor ("HTTP Sniffer")

**No uses Gradle dentro de Termux** para esto — `aapt2`/`d8` son
binarios para PC (glibc x86_64) y no corren en Termux (bionic/ARM).
Usá **AIDE** en cambio:

1. Instalá "AIDE - IDE para Android Java C++" desde Play Store.
2. Sacá la carpeta `ViewerApp/` del zip y copiala a algún lugar de tu
   almacenamiento, ej. `/sdcard/Projects/ViewerApp`.
3. Abrí AIDE → "Abrir Proyecto" → elegí esa carpeta.
4. Dejalo indexar y bajar lo que pida la primera vez (usa tu internet
   normal).
5. Tocá compilar/ejecutar (▶). Te genera el APK y te ofrece
   instalarlo.

## 4. Usar la app

- Abrís "HTTP Sniffer".
- Escanea sola `Android/data/*/files/` buscando `sniffer_log.txt` de
  cualquier app que hayas inyectado, y te muestra todo junto en vivo
  (actualiza cada 1.5s).
- Botón "Buscar de nuevo" por si abriste la app objetivo después.
- **Android 11+**: activá a mano "Acceso a todos los archivos"
  (Ajustes > Apps > HTTP Sniffer > Permisos > Archivos y medios),
  porque Android no deja dar ese permiso con el diálogo normal.

## Limitaciones importantes

- **`patch_smali.py` es best-effort.** Apps con ofuscación pesada,
  Application class custom, o protecciones anti-tampering (checks de
  firma, detección de Frida) van a necesitar ajustes manuales.
- **Apps con certificate pinning:** este método SÍ las puede evadir
  (corre dentro del proceso, viendo el tráfico antes de cifrar).
- **Detección anti-Frida:** apps protegidas (bancos, algunas de
  streaming) pueden detectar el gadget y cerrarse.
- Probá primero con una app propia o de testing.
