package com.moon.vpn.engine

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.util.UUID

object VlessProtocol {
    const val VERSION: Byte = 0x00
    const val CMD_TCP: Byte = 0x01
    const val CMD_UDP: Byte = 0x02

    const val ATYP_IPV4: Byte = 0x01
    const val ATYP_DOMAIN: Byte = 0x02
    const val ATYP_IPV6: Byte = 0x03

    fun uuidToBytes(uuidStr: String): ByteArray {
        val cleaned = uuidStr.trim()
        val parsed = UUID.fromString(cleaned)
        val out = ByteArray(16)
        var msb = parsed.mostSignificantBits
        var lsb = parsed.leastSignificantBits
        for (i in 7 downTo 0) {
            out[i] = (msb and 0xFFL).toByte()
            msb = msb ushr 8
        }
        for (i in 15 downTo 8) {
            out[i] = (lsb and 0xFFL).toByte()
            lsb = lsb ushr 8
        }
        return out
    }

    fun buildRequestHeader(
        uuidBytes: ByteArray,
        command: Byte,
        dstAddress: ByteArray,
        dstPort: Int,
        initialPayload: ByteArray = ByteArray(0)
    ): ByteArray {
        require(uuidBytes.size == 16) { "VLESS UUID must be 16 bytes" }
        val atyp = if (dstAddress.size == 16) ATYP_IPV6 else ATYP_IPV4
        val out = ByteArrayOutputStream(1 + 16 + 1 + 1 + 2 + 1 + dstAddress.size + initialPayload.size)
        out.write(VERSION.toInt())
        out.write(uuidBytes)
        out.write(0x00) // addons length = 0
        out.write(command.toInt())
        out.write((dstPort ushr 8) and 0xFF)
        out.write(dstPort and 0xFF)
        out.write(atyp.toInt())
        out.write(dstAddress)
        if (initialPayload.isNotEmpty()) {
            out.write(initialPayload)
        }
        return out.toByteArray()
    }
}

/**
 * Wraps a raw transport [TunnelStreamClient] with VLESS request/response framing.
 */
class VlessStreamClient(
    private val delegate: TunnelStreamClient,
    private val uuidBytes: ByteArray,
    private val command: Byte,
    private val dstAddress: ByteArray,
    private val dstPort: Int
) : TunnelStreamClient {

    private val writeLock = Any()
    private var requestHeaderSent = false
    private var responseHeaderParsed = false
    private val pendingResponseHeader = ByteArrayOutputStream()

    override fun sendBinary(data: ByteArray, offset: Int, length: Int) {
        synchronized(writeLock) {
            if (!requestHeaderSent) {
                requestHeaderSent = true
                val payloadSlice = if (offset == 0 && length == data.size) {
                    data
                } else {
                    data.copyOfRange(offset, offset + length)
                }
                val packet = VlessProtocol.buildRequestHeader(
                    uuidBytes = uuidBytes,
                    command = command,
                    dstAddress = dstAddress,
                    dstPort = dstPort,
                    initialPayload = payloadSlice
                )
                delegate.sendBinary(packet)
                return
            }
        }
        delegate.sendBinary(data, offset, length)
    }

    fun ensureHeaderSent() {
        synchronized(writeLock) {
            if (!requestHeaderSent) {
                requestHeaderSent = true
                val header = VlessProtocol.buildRequestHeader(
                    uuidBytes = uuidBytes,
                    command = command,
                    dstAddress = dstAddress,
                    dstPort = dstPort
                )
                delegate.sendBinary(header)
            }
        }
    }

    override fun readBinary(): ByteArray? {
        while (true) {
            val chunk = delegate.readBinary() ?: return null
            if (responseHeaderParsed) {
                if (chunk.isNotEmpty()) return chunk
                continue
            }
            pendingResponseHeader.write(chunk)
            val buf = pendingResponseHeader.toByteArray()
            if (buf.size < 2) continue
            val version = buf[0].toInt() and 0xFF
            if (version != 0) {
                throw IOException("Unsupported VLESS response version: $version")
            }
            val addonsLen = buf[1].toInt() and 0xFF
            val totalHeaderLen = 2 + addonsLen
            if (buf.size < totalHeaderLen) continue
            responseHeaderParsed = true
            pendingResponseHeader.reset()
            if (buf.size > totalHeaderLen) {
                return buf.copyOfRange(totalHeaderLen, buf.size)
            }
        }
    }

    override fun close() {
        delegate.close()
    }
}
