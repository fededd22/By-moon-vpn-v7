package com.moon.vpn.engine

import android.net.VpnService
import android.os.Build
import com.moon.vpn.TunnelProfile
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.net.InetAddress
import java.nio.ByteBuffer
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.Semaphore
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLEngineResult

data class ExtractedHttpResponse(
    val body: ByteArray,
    val consumedBytes: Int,
    val serverClosed: Boolean
)

/**
 * Sends wire-format DNS queries via DNS-over-HTTPS (port 443) inside Trojan TCP CONNECT streams,
 * reusing persistent HTTP/1.1 Keep-Alive TLS connections in a bounded pool to eliminate
 * handshake storms when browsers load heavy websites.
 */
object DohOverTrojanClient {

    private val EMPTY_BUFFER = ByteBuffer.allocate(0)
    private val concurrencyGate = Semaphore(6)
    private val idlePool = ConcurrentLinkedQueue<PooledDohSession>()

    private class PooledDohSession(
        val client: TunnelStreamClient,
        val engine: SSLEngine,
        val dohHost: String,
        val endpointKey: String,
        var netIn: ByteBuffer,
        val netOut: ByteBuffer,
        val appIn: ByteBuffer
    ) {
        var lastUsedMs: Long = System.currentTimeMillis()
        private var closed = false

        fun isUsable(expectedEndpointKey: String): Boolean {
            if (closed || endpointKey != expectedEndpointKey) return false
            return System.currentTimeMillis() - lastUsedMs < 45_000L
        }

        fun executeQuery(dnsQueryPayload: ByteArray): ByteArray {
            val httpHeaders = buildString {
                append("POST /dns-query HTTP/1.1\r\n")
                append("Host: ").append(dohHost).append("\r\n")
                append("Content-Type: application/dns-message\r\n")
                append("Accept: application/dns-message\r\n")
                append("Content-Length: ").append(dnsQueryPayload.size).append("\r\n")
                append("Connection: keep-alive\r\n")
                append("\r\n")
            }.toByteArray(Charsets.US_ASCII)

            val requestBytes = ByteArray(httpHeaders.size + dnsQueryPayload.size)
            System.arraycopy(httpHeaders, 0, requestBytes, 0, httpHeaders.size)
            System.arraycopy(dnsQueryPayload, 0, requestBytes, httpHeaders.size, dnsQueryPayload.size)

            val appOut = ByteBuffer.wrap(requestBytes)
            while (appOut.hasRemaining()) {
                netOut.clear()
                val res = engine.wrap(appOut, netOut)
                netOut.flip()
                if (netOut.hasRemaining()) {
                    val outBytes = ByteArray(netOut.remaining())
                    netOut.get(outBytes)
                    client.sendBinary(outBytes)
                }
                if (res.status == SSLEngineResult.Status.CLOSED) {
                    throw EOFException("SSLEngine closed while writing DoH request")
                }
            }

            val httpResponse = ByteArrayOutputStream()
            var eofReached = false
            while (!eofReached) {
                if (!netIn.hasRemaining()) {
                    val chunk = client.readBinary()
                    if (chunk == null) {
                        eofReached = true
                        break
                    }
                    netIn = appendToBuffer(netIn, chunk)
                }
                while (netIn.hasRemaining()) {
                    appIn.clear()
                    val res = engine.unwrap(netIn, appIn)
                    appIn.flip()
                    if (appIn.hasRemaining()) {
                        val decoded = ByteArray(appIn.remaining())
                        appIn.get(decoded)
                        httpResponse.write(decoded)
                    }
                    if (res.handshakeStatus == SSLEngineResult.HandshakeStatus.NEED_TASK) {
                        var task = engine.delegatedTask
                        while (task != null) {
                            task.run()
                            task = engine.delegatedTask
                        }
                    } else if (res.handshakeStatus == SSLEngineResult.HandshakeStatus.NEED_WRAP) {
                        netOut.clear()
                        engine.wrap(EMPTY_BUFFER, netOut)
                        netOut.flip()
                        if (netOut.hasRemaining()) {
                            val outBytes = ByteArray(netOut.remaining())
                            netOut.get(outBytes)
                            client.sendBinary(outBytes)
                        }
                    }
                    if (res.status == SSLEngineResult.Status.BUFFER_UNDERFLOW) {
                        break
                    }
                    if (res.status == SSLEngineResult.Status.CLOSED) {
                        eofReached = true
                        break
                    }
                }
                val parsed = tryExtractHttpResponse(httpResponse.toByteArray())
                if (parsed != null) {
                    lastUsedMs = System.currentTimeMillis()
                    if (parsed.serverClosed) {
                        close()
                    }
                    return parsed.body
                }
            }

            val finalParsed = tryExtractHttpResponse(httpResponse.toByteArray())
                ?: throw IOException("Incomplete DoH HTTP response")
            close()
            return finalParsed.body
        }

        fun isClosed(): Boolean = closed

        fun close() {
            if (closed) return
            closed = true
            runCatching { client.close() }
        }
    }

    fun clearPool() {
        while (true) {
            val session = idlePool.poll() ?: break
            session.close()
        }
    }

    fun query(
        vpnService: VpnService,
        resolvedServerAddress: InetAddress,
        profile: TunnelProfile,
        effectiveSni: String,
        effectiveWsHost: String,
        passwordHashHex: ByteArray,
        dnsQueryPayload: ByteArray
    ): ByteArray {
        val endpointKey = "${resolvedServerAddress.hostAddress}:${profile.v2rayConfig.port}:$effectiveSni:$effectiveWsHost"
        concurrencyGate.acquire()
        try {
            // Try an existing pooled keep-alive DoH connection first
            while (true) {
                val pooled = idlePool.poll() ?: break
                if (!pooled.isUsable(endpointKey)) {
                    pooled.close()
                    continue
                }
                try {
                    val result = pooled.executeQuery(dnsQueryPayload)
                    if (!pooled.isClosed() && idlePool.size < 3) {
                        idlePool.offer(pooled)
                    } else {
                        pooled.close()
                    }
                    return result
                } catch (_: Throwable) {
                    pooled.close()
                }
            }

            // Open a fresh DoH connection (Cloudflare 1.1.1.1 then Google 8.8.8.8)
            val endpoints = listOf(
                byteArrayOf(1, 1, 1, 1) to "cloudflare-dns.com",
                byteArrayOf(8, 8, 8, 8) to "dns.google"
            )
            var lastError: Throwable? = null
            for ((dohIp, dohHost) in endpoints) {
                var session: PooledDohSession? = null
                try {
                    session = openSession(
                        vpnService = vpnService,
                        resolvedServerAddress = resolvedServerAddress,
                        profile = profile,
                        effectiveSni = effectiveSni,
                        effectiveWsHost = effectiveWsHost,
                        passwordHashHex = passwordHashHex,
                        endpointKey = endpointKey,
                        dohServerIp = dohIp,
                        dohHost = dohHost
                    )
                    val result = session.executeQuery(dnsQueryPayload)
                    if (!session.isClosed() && idlePool.size < 3) {
                        idlePool.offer(session)
                    } else {
                        session.close()
                    }
                    return result
                } catch (t: Throwable) {
                    session?.close()
                    lastError = t
                }
            }
            throw (lastError ?: IOException("All DoH endpoints failed"))
        } finally {
            concurrencyGate.release()
        }
    }

    private fun openSession(
        vpnService: VpnService,
        resolvedServerAddress: InetAddress,
        profile: TunnelProfile,
        effectiveSni: String,
        effectiveWsHost: String,
        passwordHashHex: ByteArray,
        endpointKey: String,
        dohServerIp: ByteArray,
        dohHost: String
    ): PooledDohSession {
        val client = ProtocolStreamFactory.openTcpStream(
            vpnService = vpnService,
            resolvedAddress = resolvedServerAddress,
            profile = profile,
            effectiveSni = effectiveSni,
            effectiveWsHost = effectiveWsHost,
            passwordHashHex = passwordHashHex,
            dstAddress = dohServerIp,
            dstPort = 443,
            connectTimeoutMs = 6_000,
            readTimeoutMs = 20_000
        )

        try {

            val sslContext = SSLContext.getDefault()
            val engine = sslContext.createSSLEngine(dohHost, 443)
            engine.useClientMode = true
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                val params = engine.sslParameters
                params.serverNames = listOf(SNIHostName(dohHost))
                engine.sslParameters = params
            }
            engine.beginHandshake()

            val session = engine.session
            var netIn = ByteBuffer.allocate(session.packetBufferSize.coerceAtLeast(16 * 1024))
            netIn.flip()
            val netOut = ByteBuffer.allocate(session.packetBufferSize.coerceAtLeast(16 * 1024))
            val appIn = ByteBuffer.allocate(session.applicationBufferSize.coerceAtLeast(16 * 1024))

            while (true) {
                when (engine.handshakeStatus) {
                    SSLEngineResult.HandshakeStatus.FINISHED,
                    SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING -> break

                    SSLEngineResult.HandshakeStatus.NEED_TASK -> {
                        var task = engine.delegatedTask
                        while (task != null) {
                            task.run()
                            task = engine.delegatedTask
                        }
                    }

                    SSLEngineResult.HandshakeStatus.NEED_WRAP -> {
                        netOut.clear()
                        val res = engine.wrap(EMPTY_BUFFER, netOut)
                        netOut.flip()
                        if (netOut.hasRemaining()) {
                            val bytes = ByteArray(netOut.remaining())
                            netOut.get(bytes)
                            client.sendBinary(bytes)
                        }
                        if (res.status == SSLEngineResult.Status.CLOSED) {
                            throw IOException("SSLEngine closed during wrap handshake")
                        }
                    }

                    SSLEngineResult.HandshakeStatus.NEED_UNWRAP -> {
                        if (!netIn.hasRemaining()) {
                            netIn = readMoreIntoBuffer(client, netIn)
                        }
                        appIn.clear()
                        val res = engine.unwrap(netIn, appIn)
                        when (res.status) {
                            SSLEngineResult.Status.BUFFER_UNDERFLOW -> {
                                netIn = readMoreIntoBuffer(client, netIn)
                            }
                            SSLEngineResult.Status.BUFFER_OVERFLOW -> Unit
                            SSLEngineResult.Status.CLOSED -> throw EOFException("TLS closed during handshake")
                            SSLEngineResult.Status.OK -> Unit
                        }
                    }

                    else -> break
                }
            }

            return PooledDohSession(
                client = client,
                engine = engine,
                dohHost = dohHost,
                endpointKey = endpointKey,
                netIn = netIn,
                netOut = netOut,
                appIn = appIn
            )
        } catch (t: Throwable) {
            client.close()
            throw t
        }
    }

    private fun readMoreIntoBuffer(client: TunnelStreamClient, existing: ByteBuffer): ByteBuffer {
        val chunk = client.readBinary() ?: throw EOFException("Unexpected EOF from tunnel stream")
        return appendToBuffer(existing, chunk)
    }

    private fun appendToBuffer(existing: ByteBuffer, chunk: ByteArray): ByteBuffer {
        val remaining = existing.remaining()
        val combined = ByteBuffer.allocate(remaining + chunk.size)
        combined.put(existing)
        combined.put(chunk)
        combined.flip()
        return combined
    }

    fun tryExtractHttpBody(raw: ByteArray): ByteArray? = tryExtractHttpResponse(raw)?.body

    fun tryExtractHttpResponse(raw: ByteArray): ExtractedHttpResponse? {
        val headerEnd = findHeaderEnd(raw)
        if (headerEnd < 0) return null
        val headerStr = String(raw, 0, headerEnd, Charsets.US_ASCII)
        val statusLine = headerStr.lineSequence().firstOrNull().orEmpty()
        if (!statusLine.contains("200")) {
            throw IOException("DoH HTTP error: $statusLine")
        }

        val bodyStart = headerEnd + 4
        val bodyBytes = raw.copyOfRange(bodyStart, raw.size)

        var contentLength: Int? = null
        var isChunked = false
        var serverClosed = false
        for (line in headerStr.lineSequence()) {
            val lower = line.lowercase()
            if (lower.startsWith("content-length:")) {
                contentLength = line.substringAfter(':').trim().toIntOrNull()
            } else if (lower.startsWith("transfer-encoding:") && lower.contains("chunked")) {
                isChunked = true
            } else if (lower.startsWith("connection:") && lower.contains("close")) {
                serverClosed = true
            }
        }

        if (contentLength != null) {
            return if (bodyBytes.size >= contentLength) {
                ExtractedHttpResponse(
                    body = bodyBytes.copyOfRange(0, contentLength),
                    consumedBytes = bodyStart + contentLength,
                    serverClosed = serverClosed
                )
            } else {
                null
            }
        }

        if (isChunked) {
            val chunked = decodeChunkedWithConsumed(bodyBytes) ?: return null
            return ExtractedHttpResponse(
                body = chunked.first,
                consumedBytes = bodyStart + chunked.second,
                serverClosed = serverClosed
            )
        }

        return null
    }

    private fun findHeaderEnd(data: ByteArray): Int {
        for (i in 0..data.size - 4) {
            if (data[i] == '\r'.code.toByte() &&
                data[i + 1] == '\n'.code.toByte() &&
                data[i + 2] == '\r'.code.toByte() &&
                data[i + 3] == '\n'.code.toByte()
            ) {
                return i
            }
        }
        return -1
    }

    private fun decodeChunkedWithConsumed(data: ByteArray): Pair<ByteArray, Int>? {
        val out = ByteArrayOutputStream()
        var pos = 0
        while (pos < data.size) {
            var lineEnd = -1
            for (i in pos until data.size - 1) {
                if (data[i] == '\r'.code.toByte() && data[i + 1] == '\n'.code.toByte()) {
                    lineEnd = i
                    break
                }
            }
            if (lineEnd < 0) return null
            val sizeLine = String(data, pos, lineEnd - pos, Charsets.US_ASCII)
                .substringBefore(';')
                .trim()
            val chunkSize = sizeLine.toIntOrNull(16) ?: return null
            pos = lineEnd + 2
            if (chunkSize == 0) {
                if (pos + 2 <= data.size && data[pos] == '\r'.code.toByte() && data[pos + 1] == '\n'.code.toByte()) {
                    return out.toByteArray() to (pos + 2)
                }
                return out.toByteArray() to pos
            }
            if (pos + chunkSize + 2 > data.size) return null
            out.write(data, pos, chunkSize)
            pos += chunkSize + 2
        }
        return null
    }
}
