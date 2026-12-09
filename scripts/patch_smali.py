#!/usr/bin/env python3
"""
patch_smali.py <decoded_apk_dir>

Busca la Activity launcher (la que abre primero la app) en el
AndroidManifest.xml ya decodificado, encuentra su .smali, y le
inserta una llamada a System.loadLibrary("frida-gadget") al
principio de su método <clinit> (o lo crea si no existe).

Esto es un parche "best effort": funciona en la mayoría de apps
simples, pero si la app usa una Application class custom con lógica
compleja en el arranque, conviene apuntar el parche a esa clase en
vez de a la Activity. Revisá el resultado antes de recompilar.
"""
import sys
import os
import re
import xml.etree.ElementTree as ET

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

LOAD_LIBRARY_SNIPPET = """.method static constructor <clinit>()V
    .locals 1
    :try_start_0
    const-string v0, "frida-gadget"
    invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0
    goto :skip_catch_0
    :catch_0
    move-exception v0
    :skip_catch_0
    return-void
.end method
"""


def find_launcher_activity(decoded_dir):
    manifest_path = os.path.join(decoded_dir, "AndroidManifest.xml")
    tree = ET.parse(manifest_path)
    root = tree.getroot()
    package = root.attrib.get("package")

    app = root.find("application")
    for activity in app.findall("activity"):
        for intent_filter in activity.findall("intent-filter"):
            actions = [a.attrib.get(ANDROID_NS + "name") for a in intent_filter.findall("action")]
            categories = [c.attrib.get(ANDROID_NS + "name") for c in intent_filter.findall("category")]
            if "android.intent.action.MAIN" in actions and "android.intent.category.LAUNCHER" in categories:
                name = activity.attrib.get(ANDROID_NS + "name")
                if name.startswith("."):
                    name = package + name
                return package, name
    return package, None


def smali_path_for_class(decoded_dir, class_name):
    rel = class_name.replace(".", "/") + ".smali"
    # apktool puede repartir clases en smali, smali_classes2, etc.
    for sub in sorted(os.listdir(decoded_dir)):
        if sub.startswith("smali"):
            candidate = os.path.join(decoded_dir, sub, rel)
            if os.path.exists(candidate):
                return candidate
    return None


def patch_file(path):
    with open(path, "r", encoding="utf-8") as f:
        content = f.read()

    if "frida-gadget" in content:
        print("Ya estaba parcheado, no se toca.")
        return

    if re.search(r"\.method static constructor <clinit>\(\)V", content):
        print("ADVERTENCIA: la clase ya tiene <clinit>; "
              "insertá el loadLibrary manualmente al inicio de ese método en:")
        print(" ", path)
        return

    # Insertar el nuevo <clinit> justo después del encabezado .class/.super/.source
    lines = content.splitlines(keepends=True)
    insert_at = 0
    for i, line in enumerate(lines):
        if line.startswith(".class") or line.startswith(".super") or line.startswith(".source"):
            insert_at = i + 1
    lines.insert(insert_at, "\n" + LOAD_LIBRARY_SNIPPET + "\n")

    with open(path, "w", encoding="utf-8") as f:
        f.writelines(lines)
    print("Parcheado:", path)


def main():
    if len(sys.argv) != 2:
        print("Uso: patch_smali.py <decoded_apk_dir>")
        sys.exit(1)

    decoded_dir = sys.argv[1]
    package, launcher = find_launcher_activity(decoded_dir)
    if not launcher:
        print("No se encontró la Activity launcher. Revisá el manifest manualmente.")
        sys.exit(1)

    print(f"Paquete: {package}")
    print(f"Activity launcher: {launcher}")

    smali_file = smali_path_for_class(decoded_dir, launcher)
    if not smali_file:
        print("No se encontró el .smali de la launcher activity.")
        sys.exit(1)

    patch_file(smali_file)


if __name__ == "__main__":
    main()
