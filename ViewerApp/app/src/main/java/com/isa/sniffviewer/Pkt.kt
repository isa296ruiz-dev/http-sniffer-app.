package com.isa.sniffviewer

/** Utilidades para leer y armar paquetes IPv4 / TCP / UDP. */
internal object Pkt {
    const val FIN = 0x01
    const val SYN = 0x02
    const val RST = 0x04
    const val PSH = 0x08
    const val ACK = 0x10
    const val MASK = 0xffffffffL

    private var idCounter = 1

    fun u8(b: ByteArray, p: Int): Int = b[p].toInt() and 0xff

    fun u16(b: ByteArray, p: Int): Int = (u8(b, p) shl 8) or u8(b, p + 1)

    fun u32(b: ByteArray, p: Int): Long =
        (u16(b, p).toLong() shl 16) or u16(b, p + 2).toLong()

    fun put16(b: ByteArray, p: Int, v: Int) {
        b[p] = (v shr 8).toByte()
        b[p + 1] = v.toByte()
    }

    fun put32(b: ByteArray, p: Int, v: Long) {
        put16(b, p, ((v shr 16) and 0xffff).toInt())
        put16(b, p + 2, (v and 0xffff).toInt())
    }

    fun ip(b: ByteArray, off: Int): String =
        (0 until 4).joinToString(".") { u8(b, off + it).toString() }

    /** Checksum de Internet (complemento a uno de la suma de palabras de 16 bits). */
    fun checksum(b: ByteArray): Int {
        var sum = 0L
        var i = 0
        while (i + 1 < b.size) {
            sum += ((b[i].toInt() and 0xff) shl 8) or (b[i + 1].toInt() and 0xff)
            i += 2
        }
        if (i < b.size) sum += (b[i].toInt() and 0xff) shl 8
        while (sum shr 16 != 0L) sum = (sum and 0xffff) + (sum shr 16)
        return (sum.inv() and 0xffff).toInt()
    }

    /** Arma un paquete IPv4 completo con el segmento de transporte adentro. */
    fun ipv4(proto: Int, src: ByteArray, dst: ByteArray, transport: ByteArray): ByteArray {
        val p = ByteArray(20 + transport.size)
        p[0] = 0x45
        put16(p, 2, p.size)
        idCounter = (idCounter + 1) and 0xffff
        put16(p, 4, idCounter)
        p[8] = 64
        p[9] = proto.toByte()
        System.arraycopy(src, 0, p, 12, 4)
        System.arraycopy(dst, 0, p, 16, 4)
        put16(p, 10, checksum(p.copyOfRange(0, 20)))
        System.arraycopy(transport, 0, p, 20, transport.size)
        return p
    }

    /** Arma un segmento TCP (sin opciones) con checksum calculado. */
    fun tcp(
        src: ByteArray, dst: ByteArray,
        sport: Int, dport: Int,
        seq: Long, ack: Long, flags: Int,
        payload: ByteArray
    ): ByteArray {
        val s = ByteArray(20 + payload.size)
        put16(s, 0, sport)
        put16(s, 2, dport)
        put32(s, 4, seq)
        put32(s, 8, ack)
        s[12] = 0x50
        s[13] = flags.toByte()
        put16(s, 14, 65535)
        System.arraycopy(payload, 0, s, 20, payload.size)

        val pseudo = ByteArray(12 + s.size)
        System.arraycopy(src, 0, pseudo, 0, 4)
        System.arraycopy(dst, 0, pseudo, 4, 4)
        pseudo[9] = 6
        put16(pseudo, 10, s.size)
        System.arraycopy(s, 0, pseudo, 12, s.size)
        put16(s, 16, checksum(pseudo))
        return s
    }

    /** Arma un datagrama UDP. Checksum 0 es válido en IPv4. */
    fun udp(sport: Int, dport: Int, payload: ByteArray): ByteArray {
        val u = ByteArray(8 + payload.size)
        put16(u, 0, sport)
        put16(u, 2, dport)
        put16(u, 4, u.size)
        System.arraycopy(payload, 0, u, 8, payload.size)
        return u
    }

    /** Extrae el server_name (SNI) de un ClientHello TLS, o null si no hay. */
    fun parseSni(b: ByteArray): String? {
        try {
            if (b.size < 44 || u8(b, 0) != 0x16 || u8(b, 5) != 0x01) return null
            var p = 9 + 2 + 32          // record(5) + handshake hdr(4) + version + random
            p += 1 + u8(b, p)           // session id
            p += 2 + u16(b, p)          // cipher suites
            p += 1 + u8(b, p)           // compression methods
            if (p + 2 > b.size) return null
            val end = minOf(p + 2 + u16(b, p), b.size)
            p += 2
            while (p + 4 <= end) {
                val type = u16(b, p)
                val len = u16(b, p + 2)
                p += 4
                if (type == 0) {
                    // server_name_list(2) -> name_type(1) -> name_len(2) -> name
                    val nameLen = u16(b, p + 3)
                    return String(b, p + 5, nameLen, Charsets.US_ASCII)
                }
                p += len
            }
        } catch (e: Exception) {
            // paquete incompleto o malformado
        }
        return null
    }
}
