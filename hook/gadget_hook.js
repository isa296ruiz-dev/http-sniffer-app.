// gadget_hook.js
// Hook de StringBuilder.toString() para capturar tráfico HTTP/HTTPS en claro
// (antes de ser cifrado o después de ser descifrado dentro del proceso).
// Pensado para correr embebido en frida-gadget en modo "script" (auto-load),
// SIN necesitar un controller/PC conectado: escribe directo a un archivo
// de log en el storage de la app objetivo.

Java.perform(function () {
    const StringBuilder = Java.use("java.lang.StringBuilder");
    const File = Java.use("java.io.File");
    const FileWriter = Java.use("java.io.FileWriter");
    const ActivityThread = Java.use("android.app.ActivityThread");

    let lastHash = "";
    let lastTime = 0;

    // Ruta de log: carpeta externa de archivos de la propia app objetivo
    // (no requiere permisos especiales de storage en Android 10+).
    function getLogPath() {
        try {
            const app = ActivityThread.currentApplication();
            const ctx = app.getApplicationContext();
            const dir = ctx.getExternalFilesDir(null);
            return dir.getAbsolutePath() + "/sniffer_log.txt";
        } catch (e) {
            // Fallback si todavía no hay Application lista
            return "/data/local/tmp/sniffer_log.txt";
        }
    }

    function appendToLog(line) {
        try {
            const path = getLogPath();
            const file = File.$new(path);
            const writer = FileWriter.$new(file, true); // append = true
            writer.write(line + "\n");
            writer.flush();
            writer.close();
        } catch (e) {
            console.log("[sniffer] error escribiendo log: " + e);
        }
    }

    StringBuilder.toString.implementation = function () {
        let res = this.toString();
        let now = Date.now();

        if (res.includes("HTTP/1.1 101") ||
            res.includes("HTTP/1.1 403") ||
            res.includes("Forbidden") ||
            res.length < 50 ||
            res.length > 2000) {
            return res;
        }

        let esPeticionReal =
            (res.includes("CONNECT ") || res.includes("GET ") || res.includes("POST ")) &&
            res.includes("Host:");

        if (esPeticionReal) {
            let currentHash = res.trim();
            if (currentHash === lastHash || (now - lastTime < 2000)) return res;

            lastHash = currentHash;
            lastTime = now;

            let hostMatch = res.match(/Host:\s*([^\s\r\n\[]+)/i);
            let extractedHost = hostMatch ? hostMatch[1].trim() : "Dato Interno";

            let limpio = res.replace(/\r\n/g, "[crlf]").replace(/\n/g, "[lf]");

            let timestamp = new Date(now).toISOString();
            appendToLog(`[${timestamp}] HOST=${extractedHost} :: ${limpio}`);
        }

        return res;
    };

    console.log("[sniffer] gadget_hook.js cargado, log en: " + getLogPath());
});
