package com.isa.sniffviewer

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Buffer compartido de eventos entre el servicio VPN y la pantalla. */
object VpnLog {
    private const val MAX_LINES = 500
    private val lines = ArrayDeque<String>()
    private val timeFormat = SimpleDateFormat("HH:mm:ss", Locale.US)

    @Synchronized
    fun add(line: String) {
        lines.addLast("[${timeFormat.format(Date())}] $line")
        while (lines.size > MAX_LINES) lines.removeFirst()
    }

    @Synchronized
    fun snapshot(): List<String> = lines.toList()

    @Synchronized
    fun clear() = lines.clear()
}
