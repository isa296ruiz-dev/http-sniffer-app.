package com.isa.sniffviewer

import android.content.Intent
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.ParcelFileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import kotlin.concurrent.thread

/**
 * VPN local que captura el tráfico de TODAS las apps (sin modificarlas).
 *
 * Fase 1: por cada conexión registra la app de origen, destino y host
 * (SNI en HTTPS, Host en HTTP, nombre consultado en DNS). Los paquetes se
 * reenvían de verdad usando sockets protegidos, así que la red sigue andando.
 *
 * Limitaciones de esta fase: solo IPv4, TCP y UDP. Sin retransmisiones propias
 * ni control de ventana: depende de que Android entregue bien el TUN.
 */
class CaptureVpnService : VpnService() {

    companion object {
        const val ACTION_STOP = "com.isa.sniffviewer.STOP"
        private val EMPTY = ByteArray(0)
    }

    @Volatile private var running = false
    private var tun: ParcelFileDescriptor? = null
    private var tunOut: FileOutputStream? = null
    private val tunLock = Any()
    private val tcpSessions = ConcurrentHashMap<String, TcpSession>()
    private val udpSockets = ConcurrentHashMap<String, DatagramSocket>()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpn()
            stopSelf()
            return START_NOT_STICKY
        }
        if (tun == null) startVpn()
        return START_STICKY
    }

    override fun onRevoke() {
        stopVpn()
        stopSelf()
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    private fun startVpn() {
        val pfd = Builder()
            .setSession("HTTP Sniffer")
            .addAddress("10.0.0.2", 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("8.8.8.8")
            .setMtu(1400)
            .establish()
        if (pfd == null) {
            VpnLog.add("No se pudo iniciar la VPN (falta el permiso)")
            return
        }
        tun = pfd
        tunOut = FileOutputStream(pfd.fileDescriptor)
        running = true
        VpnLog.add("Captura iniciada")
        val input = FileInputStream(pfd.fileDescriptor)
        thread(name = "tun-reader") { readLoop(input) }
    }

    private fun stopVpn() {
        if (!running && tun == null) return
        running = false
        tcpSessions.values.toList().forEach { it.close() }
        tcpSessions.clear()
        udpSockets.values.forEach { runCatching { it.close() } }
        udpSockets.clear()
        runCatching { tun?.close() }
        tun = null
        tunOut = null
        VpnLog.add("Captura detenida")
    }

    private fun readLoop(input: FileInputStream) {
        val buf = ByteArray(32767)
        while (running) {
            val n = try {
                input.read(buf)
            } catch (e: IOException) {
                -1
            }
            if (n < 0) break
            if (n == 0) continue
            try {
                handlePacket(buf.copyOf(n))
            } catch (e: Exception) {
                VpnLog.add("error de paquete: ${e.message}")
            }
        }
    }

    private fun tunWrite(packet: ByteArray) {
        synchronized(tunLock) {
            try {
                tunOut?.write(packet)
            } catch (e: IOException) {
                // VPN cerrada: se ignora
            }
        }
    }

    private fun handlePacket(p: ByteArray) {
        if (p.size < 20 || (p[0].toInt() shr 4) != 4) return // solo IPv4
        val ihl = (p[0].toInt() and 0x0f) * 4
        val src = p.copyOfRange(12, 16)
        val dst = p.copyOfRange(16, 20)
        when (Pkt.u8(p, 9)) {
            6 -> handleTcp(p, ihl, src, dst)
            17 -> handleUdp(p, ihl, src, dst)
            // ICMP y demás: se descartan en esta fase
        }
    }

    // ---------------- TCP ----------------

    private fun handleTcp(p: ByteArray, ihl: Int, src: ByteArray, dst: ByteArray) {
        val total = minOf(Pkt.u16(p, 2), p.size)
        val sport = Pkt.u16(p, ihl)
        val dport = Pkt.u16(p, ihl + 2)
        val seq = Pkt.u32(p, ihl + 4)
        val dataOff = ((Pkt.u8(p, ihl + 12) shr 4) and 0x0f) * 4
        val flags = Pkt.u8(p, ihl + 13)
        val payloadStart = ihl + dataOff
        val payload = if (total > payloadStart) p.copyOfRange(payloadStart, total) else EMPTY

        val key = "${Pkt.ip(src, 0)}:$sport>${Pkt.ip(dst, 0)}:$dport"
        val session = tcpSessions[key]

        if (session == null) {
            // Solo un SYN puro puede abrir una conexión nueva
            if ((flags and Pkt.SYN) != 0 && (flags and Pkt.ACK) == 0) {
                val s = TcpSession(key, src, sport, dst, dport, seq)
                tcpSessions[key] = s
                s.open()
            }
            return
        }
        if ((flags and Pkt.RST) != 0) {
            session.close()
            return
        }
        session.onClientSegment(seq, flags, payload)
    }

    /** Una conexión TCP de una app, terminada en este servicio y reenviada con un socket protegido. */
    private inner class TcpSession(
        val key: String,
        val src: ByteArray,
        val sport: Int,
        val dst: ByteArray,
        val dport: Int,
        clientIsn: Long
    ) {
        private var clientNext: Long = (clientIsn + 1) and Pkt.MASK
        private var serverSeq: Long = System.nanoTime() and Pkt.MASK
        private var clientFin = false
        private var serverFin = false
        private var hostLogged = false
        @Volatile private var closed = false
        private var socket: Socket? = null
        private val queue = LinkedBlockingQueue<ByteArray>()
        private var app = "?"

        fun open() {
            app = ownerOf(6, src, sport, dst, dport)
            VpnLog.add("[$app] TCP ${Pkt.ip(dst, 0)}:$dport")
            thread(name = "tcp-$key") { connectAndRelay() }
        }

        private fun connectAndRelay() {
            val s: Socket = try {
                Socket().also {
                    protect(it)
                    it.tcpNoDelay = true
                    it.connect(InetSocketAddress(InetAddress.getByAddress(dst), dport), 10000)
                }
            } catch (e: Exception) {
                sendRst()
                close()
                return
            }
            socket = s
            thread(name = "tcp-w-$key") { writeLoop(s) }

            // SYN-ACK hacia la app
            synchronized(this) {
                send(Pkt.SYN or Pkt.ACK, EMPTY)
            }

            try {
                val input = s.getInputStream()
                val buf = ByteArray(1360)
                while (!closed) {
                    val n = input.read(buf)
                    if (n < 0) break
                    send(Pkt.PSH or Pkt.ACK, buf.copyOf(n))
                }
                sendServerFin()
            } catch (e: Exception) {
                if (!closed) {
                    sendRst()
                    close()
                }
            }
        }

        private fun writeLoop(s: Socket) {
            try {
                val out = s.getOutputStream()
                while (!closed) {
                    val chunk = queue.take()
                    if (closed) break
                    if (chunk.isEmpty()) {
                        s.shutdownOutput()
                        break
                    }
                    out.write(chunk)
                    out.flush()
                }
            } catch (e: Exception) {
                if (!closed) {
                    sendRst()
                    close()
                }
            }
        }

        /** Llamado desde el hilo que lee el TUN, por cada segmento que manda la app. */
        @Synchronized
        fun onClientSegment(seq: Long, flags: Int, payload: ByteArray) {
            if (closed) return

            if (payload.isNotEmpty()) {
                if (seq == clientNext) {
                    if (!hostLogged) {
                        hostLogged = true
                        logHost(payload)
                    }
                    queue.offer(payload)
                    clientNext = (clientNext + payload.size) and Pkt.MASK
                }
                send(Pkt.ACK, EMPTY)
            }

            if ((flags and Pkt.FIN) != 0) {
                if (!clientFin) {
                    clientFin = true
                    clientNext = (clientNext + 1) and Pkt.MASK
                    queue.offer(EMPTY) // señal: cerrar la escritura hacia el servidor
                }
                send(Pkt.ACK, EMPTY)
                maybeFinish()
            }
        }

        /** Envía un segmento a la app. Consume seq por payload y por SYN/FIN. */
        @Synchronized
        private fun send(flags: Int, payload: ByteArray) {
            if (closed) return
            val seq = serverSeq
            var consumed = payload.size.toLong()
            if ((flags and (Pkt.SYN or Pkt.FIN)) != 0) consumed++
            serverSeq = (serverSeq + consumed) and Pkt.MASK
            val seg = Pkt.tcp(dst, src, dport, sport, seq, clientNext, flags, payload)
            tunWrite(Pkt.ipv4(6, dst, src, seg))
        }

        @Synchronized
        private fun sendServerFin() {
            if (closed || serverFin) return
            serverFin = true
            send(Pkt.FIN or Pkt.ACK, EMPTY)
            maybeFinish()
        }

        @Synchronized
        private fun sendRst() {
            if (closed) return
            val seg = Pkt.tcp(dst, src, dport, sport, serverSeq, clientNext, Pkt.RST or Pkt.ACK, EMPTY)
            tunWrite(Pkt.ipv4(6, dst, src, seg))
        }

        @Synchronized
        private fun maybeFinish() {
            if (clientFin && serverFin) close()
        }

        private fun logHost(data: ByteArray) {
            val sni = Pkt.parseSni(data)
            if (sni != null) {
                VpnLog.add("[$app] HTTPS host=$sni")
                return
            }
            val text = String(data, 0, minOf(data.size, 2048), Charsets.ISO_8859_1)
            if (Regex("^(GET|POST|PUT|HEAD|DELETE|PATCH|OPTIONS|CONNECT) ").containsMatchIn(text)) {
                val firstLine = text.substringBefore("\r\n")
                val host = Regex("(?im)^Host:\\s*(\\S+)").find(text)?.groupValues?.get(1) ?: "?"
                VpnLog.add("[$app] HTTP $firstLine host=$host")
            }
        }

        fun close() {
            if (closed) return
            closed = true
            tcpSessions.remove(key)
            queue.clear()
            queue.offer(EMPTY) // despierta al escritor para que termine
            runCatching { socket?.close() }
        }
    }

    // ---------------- UDP (incluye DNS) ----------------

    private fun handleUdp(p: ByteArray, ihl: Int, src: ByteArray, dst: ByteArray) {
        val sport = Pkt.u16(p, ihl)
        val dport = Pkt.u16(p, ihl + 2)
        val end = minOf(ihl + Pkt.u16(p, ihl + 4), p.size)
        if (end <= ihl + 8) return
        val payload = p.copyOfRange(ihl + 8, end)

        if (dport == 53) logDns(payload, ownerOf(17, src, sport, dst, dport))

        val key = "$sport>${Pkt.ip(dst, 0)}:$dport"
        val sock = udpSockets[key] ?: createUdp(key, src, sport, dst, dport).also { udpSockets[key] = it }
        try {
            sock.send(DatagramPacket(payload, payload.size, InetAddress.getByAddress(dst), dport))
        } catch (e: IOException) {
            udpSockets.remove(key)?.close()
        }
    }

    private fun createUdp(key: String, src: ByteArray, sport: Int, dst: ByteArray, dport: Int): DatagramSocket {
        val sock = DatagramSocket()
        protect(sock)
        sock.soTimeout = 60000
        thread(name = "udp-$key") {
            val buf = ByteArray(1500)
            try {
                while (running) {
                    val pk = DatagramPacket(buf, buf.size)
                    sock.receive(pk)
                    val udp = Pkt.udp(dport, sport, buf.copyOf(pk.length))
                    tunWrite(Pkt.ipv4(17, dst, src, udp))
                }
            } catch (e: Exception) {
                // timeout o socket cerrado
            } finally {
                sock.close()
                udpSockets.remove(key)
            }
        }
        return sock
    }

    private fun logDns(p: ByteArray, app: String) {
        try {
            val sb = StringBuilder()
            var i = 12
            while (i < p.size && Pkt.u8(p, i) != 0) {
                val len = Pkt.u8(p, i)
                if (sb.isNotEmpty()) sb.append('.')
                sb.append(String(p, i + 1, len, Charsets.US_ASCII))
                i += len + 1
            }
            if (sb.isNotEmpty()) VpnLog.add("[$app] DNS $sb")
        } catch (e: Exception) {
            // consulta malformada
        }
    }

    /** Busca qué app es dueña de la conexión (requiere Android 10 o superior). */
    private fun ownerOf(proto: Int, src: ByteArray, sport: Int, dst: ByteArray, dport: Int): String {
        return try {
            val cm = getSystemService(ConnectivityManager::class.java)
            val uid = cm.getConnectionOwnerUid(
                proto,
                InetSocketAddress(InetAddress.getByAddress(src), sport),
                InetSocketAddress(InetAddress.getByAddress(dst), dport)
            )
            packageManager.getPackagesForUid(uid)?.firstOrNull() ?: "uid $uid"
        } catch (e: Exception) {
            "?"
        }
    }
}
