package com.isa.sniffviewer

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.View
import android.widget.Button
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity

/**
 * Pantalla única: inicia/detiene la captura de red de todas las apps
 * y muestra el log en vivo que llena CaptureVpnService.
 */
class MainActivity : AppCompatActivity() {

    private val handler = Handler(Looper.getMainLooper())
    private lateinit var logView: TextView
    private lateinit var scrollView: ScrollView
    private var lastCount = -1

    // Pide el permiso de VPN del sistema; si lo acepta, arranca la captura
    private val vpnPermission = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) startCapture()
        else VpnLog.add("Permiso de VPN rechazado")
    }

    private val refresh = object : Runnable {
        override fun run() {
            val lines = VpnLog.snapshot()
            if (lines.size != lastCount) {
                lastCount = lines.size
                logView.text = lines.joinToString("\n")
                scrollView.post { scrollView.fullScroll(View.FOCUS_DOWN) }
            }
            handler.postDelayed(this, 1000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        logView = findViewById(R.id.logView)
        scrollView = findViewById(R.id.scrollView)

        findViewById<Button>(R.id.btnStart).setOnClickListener {
            val consent = VpnService.prepare(this)
            if (consent == null) startCapture() else vpnPermission.launch(consent)
        }
        findViewById<Button>(R.id.btnStop).setOnClickListener {
            startService(
                Intent(this, CaptureVpnService::class.java)
                    .setAction(CaptureVpnService.ACTION_STOP)
            )
        }
        findViewById<Button>(R.id.btnClear).setOnClickListener {
            VpnLog.clear()
        }

        handler.post(refresh)
    }

    private fun startCapture() {
        startService(Intent(this, CaptureVpnService::class.java))
    }

    override fun onDestroy() {
        super.onDestroy()
        handler.removeCallbacks(refresh)
    }
}
