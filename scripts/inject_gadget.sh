#!/data/data/com.termux/files/usr/bin/bash
# inject_gadget.sh
#
# Automatiza la inyección de Frida Gadget (modo script, sin controller)
# en un APK objetivo, para correr TODO desde el celular con Termux.
#
# Requisitos previos en Termux (correr una sola vez):
#   pkg update && pkg install -y openjdk-17 python apksigner aapt unzip wget
#   pip install frida-tools
#   # apktool (no está en pkg, se baja manual):
#   mkdir -p ~/bin
#   wget -O ~/bin/apktool https://raw.githubusercontent.com/iBotPeaches/Apktool/master/scripts/linux/apktool
#   wget -O ~/bin/apktool.jar https://bitbucket.org/iBotPeaches/apktool/downloads/apktool_2.9.3.jar
#   chmod +x ~/bin/apktool ~/bin/apktool.jar
#   export PATH=$PATH:~/bin
#
# Uso:
#   ./inject_gadget.sh objetivo.apk arm64
#
# Args:
#   $1 = ruta al APK objetivo (el que querés inyectar)
#   $2 = arquitectura del celular: arm64 | arm | x86 | x86_64
#        (si no sabés cuál es, corré: getprop ro.product.cpu.abi)

set -e

APK="$1"
ARCH="${2:-arm64}"
WORKDIR="gadget_work"
HOOK_DIR="$(dirname "$0")/../hook"

if [ -z "$APK" ]; then
  echo "Uso: $0 <ruta_apk_objetivo> <arch: arm64|arm|x86|x86_64>"
  exit 1
fi

case "$ARCH" in
  arm64)  GADGET_URL_ARCH="arm64";;
  arm)    GADGET_URL_ARCH="arm";;
  x86)    GADGET_URL_ARCH="x86";;
  x86_64) GADGET_URL_ARCH="x86_64";;
  *) echo "Arquitectura no reconocida: $ARCH"; exit 1;;
esac

echo "[1/7] Limpiando directorio de trabajo..."
rm -rf "$WORKDIR"
mkdir -p "$WORKDIR"
cd "$WORKDIR"

echo "[2/7] Descompilando APK con apktool..."
apktool d -f "../$APK" -o decoded

echo "[3/7] Descargando frida-gadget para $GADGET_URL_ARCH..."
# Ojo: ajustar la versión de Frida a la más reciente disponible.
FRIDA_VERSION="16.3.3"
GADGET_FILE="frida-gadget-${FRIDA_VERSION}-android-${GADGET_URL_ARCH}.so.xz"
wget -q "https://github.com/frida/frida/releases/download/${FRIDA_VERSION}/${GADGET_FILE}" -O gadget.so.xz
unxz -f gadget.so.xz
mv "$(basename "$GADGET_FILE" .xz)" libfrida-gadget.so 2>/dev/null || mv frida-gadget-*.so libfrida-gadget.so

echo "[4/7] Copiando gadget + config + script dentro del APK decodificado..."
LIBDIR="decoded/lib"
case "$ARCH" in
  arm64)  ABI_DIR="arm64-v8a";;
  arm)    ABI_DIR="armeabi-v7a";;
  x86)    ABI_DIR="x86";;
  x86_64) ABI_DIR="x86_64";;
esac
mkdir -p "$LIBDIR/$ABI_DIR"
cp libfrida-gadget.so "$LIBDIR/$ABI_DIR/libfrida-gadget.so"
cp "$HOOK_DIR/gadget_config.json" "$LIBDIR/$ABI_DIR/libfrida-gadget.config.so"
cp "$HOOK_DIR/gadget_hook.js" "$LIBDIR/$ABI_DIR/libgadget.script.js"

echo "[5/7] Parcheando smali para cargar el gadget al inicio..."
# Busca la Application/Activity principal declarada en el manifest y le
# inserta un System.loadLibrary("frida-gadget") en su constructor o
# attachBaseContext. Esto requiere revisar manualmente decoded/AndroidManifest.xml
# para identificar la clase correcta si la app usa una Application custom.
python3 "$(dirname "$0")/patch_smali.py" decoded

echo "[6/7] Recompilando APK..."
apktool b decoded -o unsigned.apk

echo "[7/7] Firmando APK (debug key)..."
if [ ! -f debug.keystore ]; then
  keytool -genkey -v -keystore debug.keystore -storepass android -alias androiddebugkey \
    -keypass android -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=Android Debug,O=Android,C=US"
fi
apksigner sign --ks debug.keystore --ks-pass pass:android --key-pass pass:android \
  --out "../objetivo_inyectado.apk" unsigned.apk

cd ..
echo ""
echo "Listo: objetivo_inyectado.apk"
echo "Instalalo con: pkg install android-tools && adb install objetivo_inyectado.apk"
echo "(o copialo y abrilo directo desde un file manager si tenés 'instalar de origenes desconocidos' habilitado)"
echo ""
echo "El log de tráfico va a aparecer en el storage externo de la app, en:"
echo "  /sdcard/Android/data/<paquete_de_la_app>/files/sniffer_log.txt"
