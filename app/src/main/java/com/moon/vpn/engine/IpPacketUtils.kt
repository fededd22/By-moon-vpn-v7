package com.moon.vpn.engine

import java.io.ByteArrayOutputStream

object IpPacketUtils {
    const val PROTO_TCP = 6
    const val PROTO_UDP = 17

    const val TCP_FIN = 0x01
    const val TCP_SYN = 0x02
    const val TCP_RST = 0x04
    const val TCP_PSH = 0x08
    const val TCP_ACK = 0x10

    fun readU16(data: ByteArray, offset: Int): Int {
        return ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
    }

    fun readU32(data: ByteArray, offset: Int): Long {
        return ((data[offset].toLong() and 0xFF) shl 24) or
            ((data[offset + 1].toLong() and 0xFF) shl 16) or
            ((data[offset + 2].toLong() and 0xFF) shl 8) or
            (data[offset + 3].toLong() and 0xFF)
    }

    fun writeU16(data: ByteArray, offset: Int, value: Int) {
        data[offset] = ((value ushr 8) and 0xFF).toByte()
        data[offset + 1] = (value and 0xFF).toByte()
    }

    fun writeU32(data: ByteArray, offset: Int, value: Long) {
        data[offset] = ((value ushr 24) and 0xFF).toByte()
        data[offset + 1] = ((value ushr 16) and 0xFF).toByte()
        data[offset + 2] = ((value ushr 8) and 0xFF).toByte()
        data[offset + 3] = (value and 0xFF).toByte()
    }

    fun ipv4Checksum(header: ByteArray, length: Int): Int {
        var sum = 0L
        var i = 0
        while (i < length) {
            if (i != 10) {
                sum += readU16(header, i)
            }
            i += 2
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    fun transportChecksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        protocol: Int,
        segment: ByteArray,
        segmentLength: Int,
        checksumOffset: Int
    ): Int {
        var sum = 0L
        sum += readU16(srcIp, 0)
        sum += readU16(srcIp, 2)
        sum += readU16(dstIp, 0)
        sum += readU16(dstIp, 2)
        sum += protocol.toLong()
        sum += segmentLength.toLong()

        var i = 0
        while (i + 1 < segmentLength) {
            if (i != checksumOffset) {
                sum += readU16(segment, i)
            }
            i += 2
        }
        if (i < segmentLength) {
            sum += ((segment[i].toInt() and 0xFF) shl 8).toLong()
        }

        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    fun buildIpv4TcpPacket(
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int,
        seqNum: Long,
        ackNum: Long,
        flags: Int,
        window: Int = 65535,
        mss: Int? = null,
        payload: ByteArray = ByteArray(0),
        payloadOffset: Int = 0,
        payloadLength: Int = payload.size
    ): ByteArray {
        val optionsLen = if (mss != null) 4 else 0
        val tcpHeaderLen = 20 + optionsLen
        val totalLen = 20 + tcpHeaderLen + payloadLength
        val packet = ByteArray(totalLen)

        // IPv4 Header
        packet[0] = 0x45.toByte()
        packet[1] = 0x00
        writeU16(packet, 2, totalLen)
        writeU16(packet, 4, 0)
        writeU16(packet, 6, 0x4000) // Don't fragment
        packet[8] = 64 // TTL
        packet[9] = PROTO_TCP.toByte()
        System.arraycopy(srcIp, 0, packet, 12, 4)
        System.arraycopy(dstIp, 0, packet, 16, 4)
        writeU16(packet, 10, ipv4Checksum(packet, 20))

        // TCP Header
        val tcpOffset = 20
        writeU16(packet, tcpOffset, srcPort)
        writeU16(packet, tcpOffset + 2, dstPort)
        writeU32(packet, tcpOffset + 4, seqNum)
        writeU32(packet, tcpOffset + 8, ackNum)
        packet[tcpOffset + 12] = (((tcpHeaderLen / 4) shl 4) and 0xF0).toByte()
        packet[tcpOffset + 13] = (flags and 0x3F).toByte()
        writeU16(packet, tcpOffset + 14, window)
        writeU16(packet, tcpOffset + 16, 0) // Checksum placeholder
        writeU16(packet, tcpOffset + 18, 0) // Urgent pointer

        if (mss != null) {
            packet[tcpOffset + 20] = 0x02
            packet[tcpOffset + 21] = 0x04
            writeU16(packet, tcpOffset + 22, mss)
        }

        if (payloadLength > 0) {
            System.arraycopy(payload, payloadOffset, packet, tcpOffset + tcpHeaderLen, payloadLength)
        }

        val tcpSlice = packet.copyOfRange(tcpOffset, totalLen)
        val tcpChecksum = transportChecksum(
            srcIp = srcIp,
            dstIp = dstIp,
            protocol = PROTO_TCP,
            segment = tcpSlice,
            segmentLength = tcpSlice.size,
            checksumOffset = 16
        )
        writeU16(packet, tcpOffset + 16, tcpChecksum)
        return packet
    }

    fun buildIpv4UdpPacket(
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLen = 8 + payload.size
        val totalLen = 20 + udpLen
        val packet = ByteArray(totalLen)

        // IPv4 Header
        packet[0] = 0x45.toByte()
        packet[1] = 0x00
        writeU16(packet, 2, totalLen)
        writeU16(packet, 4, 0)
        writeU16(packet, 6, 0x4000)
        packet[8] = 64
        packet[9] = PROTO_UDP.toByte()
        System.arraycopy(srcIp, 0, packet, 12, 4)
        System.arraycopy(dstIp, 0, packet, 16, 4)
        writeU16(packet, 10, ipv4Checksum(packet, 20))

        // UDP Header
        val udpOffset = 20
        writeU16(packet, udpOffset, srcPort)
        writeU16(packet, udpOffset + 2, dstPort)
        writeU16(packet, udpOffset + 4, udpLen)
        writeU16(packet, udpOffset + 6, 0)
        if (payload.isNotEmpty()) {
            System.arraycopy(payload, 0, packet, udpOffset + 8, payload.size)
        }

        val udpSlice = packet.copyOfRange(udpOffset, totalLen)
        var udpChecksum = transportChecksum(
            srcIp = srcIp,
            dstIp = dstIp,
            protocol = PROTO_UDP,
            segment = udpSlice,
            segmentLength = udpSlice.size,
            checksumOffset = 6
        )
        if (udpChecksum == 0) udpChecksum = 0xFFFF
        writeU16(packet, udpOffset + 6, udpChecksum)
        return packet
    }

    fun transportChecksumV6(
        srcIp: ByteArray,
        dstIp: ByteArray,
        nextHeader: Int,
        segment: ByteArray,
        segmentLength: Int,
        checksumOffset: Int
    ): Int {
        var sum = 0L
        for (i in 0 until 16 step 2) {
            sum += readU16(srcIp, i)
            sum += readU16(dstIp, i)
        }
        sum += ((segmentLength ushr 16) and 0xFFFF).toLong()
        sum += (segmentLength and 0xFFFF).toLong()
        sum += nextHeader.toLong()

        var i = 0
        while (i + 1 < segmentLength) {
            if (i != checksumOffset) {
                sum += readU16(segment, i)
            }
            i += 2
        }
        if (i < segmentLength) {
            sum += ((segment[i].toInt() and 0xFF) shl 8).toLong()
        }

        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    fun buildIpv6TcpPacket(
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int,
        seqNum: Long,
        ackNum: Long,
        flags: Int,
        window: Int = 65535,
        mss: Int? = null,
        payload: ByteArray = ByteArray(0),
        payloadOffset: Int = 0,
        payloadLength: Int = payload.size
    ): ByteArray {
        val optionsLen = if (mss != null) 4 else 0
        val tcpHeaderLen = 20 + optionsLen
        val tcpLen = tcpHeaderLen + payloadLength
        val packet = ByteArray(40 + tcpLen)

        packet[0] = 0x60.toByte()
        writeU16(packet, 4, tcpLen)
        packet[6] = PROTO_TCP.toByte()
        packet[7] = 64
        System.arraycopy(srcIp, 0, packet, 8, 16)
        System.arraycopy(dstIp, 0, packet, 24, 16)

        val tcpOffset = 40
        writeU16(packet, tcpOffset, srcPort)
        writeU16(packet, tcpOffset + 2, dstPort)
        writeU32(packet, tcpOffset + 4, seqNum)
        writeU32(packet, tcpOffset + 8, ackNum)
        packet[tcpOffset + 12] = (((tcpHeaderLen / 4) shl 4) and 0xF0).toByte()
        packet[tcpOffset + 13] = (flags and 0x3F).toByte()
        writeU16(packet, tcpOffset + 14, window)
        writeU16(packet, tcpOffset + 16, 0)
        writeU16(packet, tcpOffset + 18, 0)

        if (mss != null) {
            packet[tcpOffset + 20] = 0x02
            packet[tcpOffset + 21] = 0x04
            writeU16(packet, tcpOffset + 22, mss)
        }

        if (payloadLength > 0) {
            System.arraycopy(payload, payloadOffset, packet, tcpOffset + tcpHeaderLen, payloadLength)
        }

        val tcpSlice = packet.copyOfRange(tcpOffset, packet.size)
        val tcpChecksum = transportChecksumV6(
            srcIp = srcIp,
            dstIp = dstIp,
            nextHeader = PROTO_TCP,
            segment = tcpSlice,
            segmentLength = tcpSlice.size,
            checksumOffset = 16
        )
        writeU16(packet, tcpOffset + 16, tcpChecksum)
        return packet
    }

    fun buildIpv6UdpPacket(
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLen = 8 + payload.size
        val packet = ByteArray(40 + udpLen)

        packet[0] = 0x60.toByte()
        writeU16(packet, 4, udpLen)
        packet[6] = PROTO_UDP.toByte()
        packet[7] = 64
        System.arraycopy(srcIp, 0, packet, 8, 16)
        System.arraycopy(dstIp, 0, packet, 24, 16)

        val udpOffset = 40
        writeU16(packet, udpOffset, srcPort)
        writeU16(packet, udpOffset + 2, dstPort)
        writeU16(packet, udpOffset + 4, udpLen)
        writeU16(packet, udpOffset + 6, 0)
        if (payload.isNotEmpty()) {
            System.arraycopy(payload, 0, packet, udpOffset + 8, payload.size)
        }

        val udpSlice = packet.copyOfRange(udpOffset, packet.size)
        var udpChecksum = transportChecksumV6(
            srcIp = srcIp,
            dstIp = dstIp,
            nextHeader = PROTO_UDP,
            segment = udpSlice,
            segmentLength = udpSlice.size,
            checksumOffset = 6
        )
        if (udpChecksum == 0) udpChecksum = 0xFFFF
        writeU16(packet, udpOffset + 6, udpChecksum)
        return packet
    }

    const val DNS_TYPE_A = 1
    const val DNS_TYPE_AAAA = 28
    const val DNS_TYPE_SVCB = 64
    const val DNS_TYPE_HTTPS = 65

    data class DnsQuestionInfo(
        val qType: Int,
        val qClass: Int,
        val questionEndOffset: Int
    )

    fun parseDnsQuestion(payload: ByteArray): DnsQuestionInfo? {
        if (payload.size < 17) return null
        val qdCount = readU16(payload, 4)
        if (qdCount < 1) return null

        var offset = 12
        while (offset < payload.size) {
            val len = payload[offset].toInt() and 0xFF
            if (len == 0) {
                offset += 1
                break
            }
            if ((len and 0xC0) == 0xC0) {
                if (offset + 1 >= payload.size) return null
                offset += 2
                break
            }
            if (len > 63) return null
            offset += 1 + len
            if (offset >= payload.size) return null
        }

        if (offset + 4 > payload.size) return null
        val qType = readU16(payload, offset)
        val qClass = readU16(payload, offset + 2)
        return DnsQuestionInfo(qType = qType, qClass = qClass, questionEndOffset = offset + 4)
    }

    fun buildEmptyNoErrorDnsResponse(queryPayload: ByteArray): ByteArray? {
        val info = parseDnsQuestion(queryPayload) ?: return null
        val response = ByteArray(info.questionEndOffset)
        response[0] = queryPayload[0]
        response[1] = queryPayload[1]
        response[2] = (0x80 or (queryPayload[2].toInt() and 0x01)).toByte() // QR=1, preserve RD
        response[3] = 0x80.toByte() // RA=1, RCODE=0 (NOERROR)
        writeU16(response, 4, 1) // QDCOUNT = 1
        // ANCOUNT, NSCOUNT, ARCOUNT remain 0
        System.arraycopy(queryPayload, 12, response, 12, info.questionEndOffset - 12)
        return response
    }

    fun parseTcpWindowScale(packet: ByteArray, tcpOffset: Int, tcpHeaderLen: Int): Int {
        var idx = tcpOffset + 20
        val end = (tcpOffset + tcpHeaderLen).coerceAtMost(packet.size)
        while (idx < end) {
            val kind = packet[idx].toInt() and 0xFF
            if (kind == 0) break // End of options
            if (kind == 1) { // NOP
                idx += 1
                continue
            }
            if (idx + 1 >= end) break
            val optLen = packet[idx + 1].toInt() and 0xFF
            if (optLen < 2 || idx + optLen > end) break
            if (kind == 3 && optLen == 3) {
                return (packet[idx + 2].toInt() and 0xFF).coerceIn(0, 14)
            }
            idx += optLen
        }
        return 0
    }
}

class TrojanUdpFrameParser {
    private val buffer = ByteArrayOutputStream()

    fun appendAndParse(chunk: ByteArray): List<TrojanUdpDatagram> {
        buffer.write(chunk)
        val data = buffer.toByteArray()
        val results = mutableListOf<TrojanUdpDatagram>()
        var pos = 0

        while (pos < data.size) {
            val atyp = data[pos].toInt() and 0xFF
            val addrLen = when (atyp) {
                TrojanProtocol.ATYP_IPV4.toInt() -> 4
                TrojanProtocol.ATYP_IPV6.toInt() -> 16
                TrojanProtocol.ATYP_DOMAIN.toInt() -> {
                    if (pos + 1 >= data.size) break
                    1 + (data[pos + 1].toInt() and 0xFF)
                }
                else -> {
                    pos = data.size
                    break
                }
            }
            val headerEnd = pos + 1 + addrLen + 2 + 2 + 2 // atyp + addr + port + length + crlf
            if (headerEnd > data.size) break

            val addrBytes = if (atyp == TrojanProtocol.ATYP_DOMAIN.toInt()) {
                data.copyOfRange(pos + 2, pos + 1 + addrLen)
            } else {
                data.copyOfRange(pos + 1, pos + 1 + addrLen)
            }
            val port = IpPacketUtils.readU16(data, pos + 1 + addrLen)
            val payloadLen = IpPacketUtils.readU16(data, pos + 1 + addrLen + 2)
            val totalFrameEnd = headerEnd + payloadLen
            if (totalFrameEnd > data.size) break

            val payload = data.copyOfRange(headerEnd, totalFrameEnd)
            results.add(TrojanUdpDatagram(addrBytes, port, payload))
            pos = totalFrameEnd
        }

        if (pos > 0) {
            buffer.reset()
            if (pos < data.size) {
                buffer.write(data, pos, data.size - pos)
            }
        }
        return results
    }
}
