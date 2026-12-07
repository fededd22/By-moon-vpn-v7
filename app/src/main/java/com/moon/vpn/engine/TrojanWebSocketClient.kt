package com.moon.vpn.engine

import android.net.VpnService
import android.os.Build
import android.util.Base64
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

object TrojanProtocol {
    const val CMD_CONNECT: Byte = 0x01
    const val CMD_UDP_ASSOCIATE: Byte = 0x03
    const val ATYP_IPV4: Byte = 0x01
    const val ATYP_DOMAIN: Byte = 0x03
    const val ATYP_IPV6: Byte = 0x04

    fun sha224Hex(password: String): ByteArray {
        val digest = MessageDigest.getInstance("SHA-224").digest(password.toByteArray(Charsets.UTF_8))
        val hexChars = "0123456789abcdef"
        val sb = StringBuilder(digest.size * 2)
        for (b in digest) {
            val v = b.toInt() and 0xFF
            sb.append(hexChars[v ushr 4])
            sb.append(hexChars[v and 0x0F])
        }
        return sb.toString().toByteArray(Charsets.US_ASCII)
    }

    fun buildRequestHeader(
        passwordHashHex: ByteArray,
        command: Byte,
        dstAddress: ByteArray,
        dstPort: Int,
        initialPayload: ByteArray = ByteArray(0)
    ): ByteArray {
        val atyp = if (dstAddress.size == 16) ATYP_IPV6 else ATYP_IPV4
        val out = ByteArrayOutputStream(passwordHashHex.size + 6 + dstAddress.size + initialPayload.size)
        out.write(passwordHashHex)
        out.write(0x0D)
        out.write(0x0A)
        out.write(command.toInt())
        out.write(atyp.toInt())
        out.write(dstAddress)
        out.write((dstPort ushr 8) and 0xFF)
        out.write(dstPort and 0xFF)
        out.write(0x0D)
        out.write(0x0A)
        if (initialPayload.isNotEmpty()) {
            out.write(initialPayload)
        }
        return out.toByteArray()
    }

    fun buildUdpPacketFrame(
        dstAddress: ByteArray,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val atyp = if (dstAddress.size == 16) ATYP_IPV6 else ATYP_IPV4
        val out = ByteArrayOutputStream(1 + dstAddress.size + 6 + payload.size)
        out.write(atyp.toInt())
        out.write(dstAddress)
        out.write((dstPort ushr 8) and 0xFF)
        out.write(dstPort and 0xFF)
        out.write((payload.size ushr 8) and 0xFF)
        out.write(payload.size and 0xFF)
        out.write(0x0D)
        out.write(0x0A)
        out.write(payload)
        return out.toByteArray()
    }
}

data class TrojanUdpDatagram(
    val address: ByteArray,
    val port: Int,
    val payload: ByteArray
)

class TrojanWebSocketClient(
    private val socket: Socket,
    private val input: BufferedInputStream,
    private val output: OutputStream,
    private val useWebSocket: Boolean = true
) : TunnelStreamClient {
    private val writeLock = Any()
    private val random = SecureRandom()

    @Volatile
    private var closed = false

    override fun sendBinary(data: ByteArray, offset: Int, length: Int) {
        if (closed) throw IOException("Transport closed")
        if (!useWebSocket) {
            synchronized(writeLock) {
                if (closed) throw IOException("Transport closed")
                output.write(data, offset, length)
                output.flush()
            }
            return
        }
        val frame = encodeWebSocketFrame(opcode = 0x02, payload = data, offset = offset, length = length, random = random)
        synchronized(writeLock) {
            if (closed) throw IOException("WebSocket closed")
            output.write(frame)
            output.flush()
        }
    }

    override fun readBinary(): ByteArray? {
        if (!useWebSocket) {
            if (closed) return null
            val buf = ByteArray(16 * 1024)
            val n = input.read(buf)
            if (n <= 0) return null
            return buf.copyOf(n)
        }
        val messageBuffer = ByteArrayOutputStream()
        while (!closed) {
            val b0 = input.read()
            if (b0 == -1) return null
            val b1 = input.read()
            if (b1 == -1) return null

            val fin = (b0 and 0x80) != 0
            val opcode = b0 and 0x0F
            val masked = (b1 and 0x80) != 0
            var payloadLen = (b1 and 0x7F).toLong()

            if (payloadLen == 126L) {
                val lenBytes = readExact(2) ?: return null
                payloadLen = (((lenBytes[0].toInt() and 0xFF) shl 8) or (lenBytes[1].toInt() and 0xFF)).toLong()
            } else if (payloadLen == 127L) {
                val lenBytes = readExact(8) ?: return null
                payloadLen = 0L
                for (i in 0 until 8) {
                    payloadLen = (payloadLen shl 8) or (lenBytes[i].toInt() and 0xFF).toLong()
                }
            }

            if (payloadLen < 0 || payloadLen > 16 * 1024 * 1024) {
                throw IOException("Invalid WebSocket payload length: $payloadLen")
            }

            val maskKey = if (masked) (readExact(4) ?: return null) else null
            val payload = if (payloadLen > 0) {
                val buf = readExact(payloadLen.toInt()) ?: return null
                if (maskKey != null) {
                    for (i in buf.indices) {
                        buf[i] = (buf[i].toInt() xor maskKey[i % 4].toInt()).toByte()
                    }
                }
                buf
            } else {
                ByteArray(0)
            }

            when (opcode) {
                0x08 -> { // Close
                    close()
                    return null
                }
                0x09 -> { // Ping -> send Pong
                    sendControlFrame(0x0A, payload)
                }
                0x0A -> { // Pong -> ignore
                }
                0x00, 0x01, 0x02 -> {
                    messageBuffer.write(payload)
                    if (fin) {
                        return messageBuffer.toByteArray()
                    }
                }
            }
        }
        return null
    }

    private fun sendControlFrame(opcode: Int, payload: ByteArray) {
        val frame = encodeWebSocketFrame(opcode = opcode, payload = payload, offset = 0, length = payload.size, random = random)
        synchronized(writeLock) {
            if (!closed) {
                output.write(frame)
                output.flush()
            }
        }
    }

    private fun readExact(len: Int): ByteArray? {
        val buf = ByteArray(len)
        var read = 0
        while (read < len) {
            val n = input.read(buf, read, len - read)
            if (n < 0) return null
            read += n
        }
        return buf
    }

    override fun close() {
        if (closed) return
        closed = true
        // Close socket immediately so any blocked reader/writer unblocks without lock contention
        runCatching { socket.close() }
    }

    companion object {
        fun connect(
            vpnService: VpnService?,
            resolvedAddress: InetAddress,
            port: Int,
            sniHost: String,
            wsPath: String,
            wsHostHeader: String,
            connectTimeoutMs: Int = 8_000,
            readTimeoutMs: Int = 90_000,
            useTls: Boolean = true,
            useWebSocket: Boolean = true
        ): TrojanWebSocketClient {
            val rawSocket = Socket()
            // Ensure native socket FileDescriptor is created before calling VpnService.protect()
            rawSocket.bind(null)
            rawSocket.tcpNoDelay = true
            rawSocket.keepAlive = true
            if (vpnService != null && !vpnService.protect(rawSocket)) {
                rawSocket.close()
                throw IOException("Failed to protect outbound socket from VPN loop")
            }
            rawSocket.connect(InetSocketAddress(resolvedAddress, port), connectTimeoutMs)
            // Keep handshake timeout bounded by connectTimeoutMs so stalled TLS/WS handshakes fail fast
            rawSocket.soTimeout = connectTimeoutMs

            val activeSocket: Socket = if (useTls) {
                val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                val effectiveSni = sniHost.ifBlank { resolvedAddress.hostName }
                val sslSocket = factory.createSocket(rawSocket, effectiveSni, port, true) as SSLSocket
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N && effectiveSni.isNotBlank()) {
                    val params = sslSocket.sslParameters
                    params.serverNames = listOf(SNIHostName(effectiveSni))
                    sslSocket.sslParameters = params
                }
                sslSocket.startHandshake()
                sslSocket
            } else {
                rawSocket
            }

            val input = BufferedInputStream(activeSocket.inputStream, 32 * 1024)
            val output = activeSocket.outputStream

            if (useWebSocket) {
                val keyBytes = ByteArray(16)
                SecureRandom().nextBytes(keyBytes)
                val wsKey = Base64.encodeToString(keyBytes, Base64.NO_WRAP)

                val path = if (wsPath.startsWith("/")) wsPath else "/$wsPath"
                val effectiveSni = sniHost.ifBlank { resolvedAddress.hostName }
                val hostHeader = wsHostHeader.ifBlank { effectiveSni }
                val request = buildString {
                    append("GET ").append(path).append(" HTTP/1.1\r\n")
                    append("Host: ").append(hostHeader).append("\r\n")
                    append("Upgrade: websocket\r\n")
                    append("Connection: Upgrade\r\n")
                    append("Sec-WebSocket-Key: ").append(wsKey).append("\r\n")
                    append("Sec-WebSocket-Version: 13\r\n")
                    append("User-Agent: Mozilla/5.0\r\n")
                    append("\r\n")
                }
                output.write(request.toByteArray(Charsets.US_ASCII))
                output.flush()

                val responseHeader = readHttpResponseHeader(input)
                val statusLine = responseHeader.lineSequence().firstOrNull().orEmpty()
                if (!statusLine.contains("101")) {
                    activeSocket.close()
                    throw IOException("WebSocket upgrade rejected: $statusLine")
                }
            }

            activeSocket.soTimeout = readTimeoutMs
            return TrojanWebSocketClient(activeSocket, input, output, useWebSocket = useWebSocket)
        }

        private fun readHttpResponseHeader(input: InputStream): String {
            val out = ByteArrayOutputStream()
            var matchState = 0
            while (out.size() < 16 * 1024) {
                val b = input.read()
                if (b == -1) throw EOFException("Unexpected EOF during WebSocket handshake")
                out.write(b)
                matchState = when {
                    matchState == 0 && b == '\r'.code -> 1
                    matchState == 1 && b == '\n'.code -> 2
                    matchState == 2 && b == '\r'.code -> 3
                    matchState == 3 && b == '\n'.code -> return out.toString(Charsets.US_ASCII.name())
                    b == '\r'.code -> 1
                    else -> 0
                }
            }
            throw IOException("WebSocket handshake response header too large")
        }

        fun encodeWebSocketFrame(
            opcode: Int,
            payload: ByteArray,
            offset: Int = 0,
            length: Int = payload.size,
            random: SecureRandom = SecureRandom()
        ): ByteArray {
            val headerSize = when {
                length <= 125 -> 2 + 4
                length <= 65535 -> 4 + 4
                else -> 10 + 4
            }
            val frame = ByteArray(headerSize + length)
            frame[0] = (0x80 or (opcode and 0x0F)).toByte()
            var idx = 1
            when {
                length <= 125 -> {
                    frame[idx++] = (0x80 or length).toByte()
                }
                length <= 65535 -> {
                    frame[idx++] = (0x80 or 126).toByte()
                    frame[idx++] = ((length ushr 8) and 0xFF).toByte()
                    frame[idx++] = (length and 0xFF).toByte()
                }
                else -> {
                    frame[idx++] = (0x80 or 127).toByte()
                    val len64 = length.toLong()
                    for (shift in 56 downTo 0 step 8) {
                        frame[idx++] = ((len64 ushr shift) and 0xFF).toByte()
                    }
                }
            }
            val maskOffset = idx
            val mask = ByteArray(4)
            random.nextBytes(mask)
            System.arraycopy(mask, 0, frame, maskOffset, 4)
            idx += 4

            for (i in 0 until length) {
                frame[idx + i] = (payload[offset + i].toInt() xor mask[i % 4].toInt()).toByte()
            }
            return frame
        }
    }
}
