package com.isa.sniffviewer

import android.Manifest
import android.content.pm.PackageManager
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.widget.Button
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import java.io.File
import java.io.RandomAccessFile

/**
 * App visor "todo en uno": al abrir (o al tocar "Buscar de nuevo"),
 * escanea /sdcard/Android/data/[paquete]/files/ buscando archivos
 * sniffer_log.txt dejados por gadget_hook.js en cualquier app que
 * hayas inyectado, y después los junta todos en una sola vista que
 * se actualiza sola en vivo (polling cada 1.5s), sin que tengas que
 * escribir ninguna ruta a mano.
 */
class MainActivity : AppCompatActivity() {

    data class WatchedFile(val file: File, val label: String, var lastPos: Long = 0)

    private val watched = mutableListOf<WatchedFile>()
    private val handler = Handler(Looper.getMainLooper())
    private val pollInterval = 1500L

    private lateinit var foundList: TextView
    private lateinit var logView: TextView
    private lateinit var scrollView: ScrollView

    private val poller = object : Runnable {
        override fun run() {
            pollAllFiles()
            handler.postDelayed(this, pollInterval)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        foundList = findViewById(R.id.foundList)
        logView = findViewById(R.id.logView)
        scrollView = findViewById(R.id.scrollView)
        val rescanButton = findViewById<Button>(R.id.rescanButton)

        rescanButton.setOnClickListener { scanAndStart() }

        requestStoragePermissionIfNeeded()
        scanAndStart()
    }

    private fun requestStoragePermissionIfNeeded() {
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.READ_EXTERNAL_STORAGE)
            != PackageManager.PERMISSION_GRANTED
        ) {
            ActivityCompat.requestPermissions(
                this,
                arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE),
                100
            )
        }
    }

    /** Escanea /sdcard/Android/data/[paquete]/files/sniffer_log.txt */
    private fun scanForLogs(): List<File> {
        val results = mutableListOf<File>()
        val androidDataDir = File(getExternalFilesDirRoot(), "Android/data")
        val appDirs = androidDataDir.listFiles() ?: return results

        for (appDir in appDirs) {
            val candidate = File(appDir, "files/sniffer_log.txt")
            if (candidate.exists() && candidate.canRead()) {
                results.add(candidate)
            }
        }
        return results
    }

    /** Raíz del storage externo, ej /storage/emulated/0 */
    private fun getExternalFilesDirRoot(): File {
        val externalDir = ContextCompat.getExternalFilesDirs(this, null).firstOrNull()
        // Subimos desde .../Android/data/<nuestro_paquete>/files hasta la raíz
        var dir = externalDir
        while (dir != null && dir.name != "0" && dir.parentFile != null) {
            if (dir.name == "data" && dir.parentFile?.name == "Android") {
                return dir.parentFile!!.parentFile!!
            }
            dir = dir.parentFile
        }
        // Fallback típico
        return File("/storage/emulated/0")
    }

    private fun scanAndStart() {
        handler.removeCallbacks(poller)
        logView.text = ""

        val files = scanForLogs()
        watched.clear()

        if (files.isEmpty()) {
            foundList.text = "(ninguna encontrada todavía — abrí la app inyectada con el gadget y volvé a tocar \"Buscar de nuevo\")"
            Toast.makeText(this, "No se encontraron capturas", Toast.LENGTH_SHORT).show()
            return
        }

        val labels = StringBuilder()
        for (f in files) {
            // El paquete es la carpeta dos niveles arriba de sniffer_log.txt
            val packageName = f.parentFile?.parentFile?.name ?: "desconocido"
            labels.append("• $packageName\n")
            watched.add(WatchedFile(f, packageName))
        }
        foundList.text = labels.toString()

        handler.post(poller)
    }

    private fun pollAllFiles() {
        var appended = false
        for (wf in watched) {
            if (!wf.file.exists()) continue
            try {
                RandomAccessFile(wf.file, "r").use { raf ->
                    val length = raf.length()
                    if (length < wf.lastPos) {
                        // El archivo fue truncado/recreado
                        wf.lastPos = 0
                    }
                    raf.seek(wf.lastPos)
                    val builder = StringBuilder()
                    var line: String?
                    while (true) {
                        line = raf.readLine()
                        if (line == null) break
                        builder.append("[${wf.label}] ").append(line).append("\n")
                    }
                    wf.lastPos = raf.filePointer
                    if (builder.isNotEmpty()) {
                        logView.append(builder.toString())
                        appended = true
                    }
                }
            } catch (e: Exception) {
                // Archivo momentáneamente no legible (escritura en curso); se reintenta
                // en el próximo ciclo de polling.
            }
        }
        if (appended) {
            scrollView.post { scrollView.fullScroll(android.view.View.FOCUS_DOWN) }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        handler.removeCallbacks(poller)
    }
}
