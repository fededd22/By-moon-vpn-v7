package com.moon.vpn

import com.moon.vpn.engine.IpPacketUtils
import com.moon.vpn.engine.TrojanProtocol
import com.moon.vpn.engine.TrojanUdpFrameParser
import com.moon.vpn.engine.TrojanWebSocketClient
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class EngineProtocolTest {

    @Test
    fun sha224HexMatchesTrojanSpecLengthAndFormat() {
        val hexBytes = TrojanProtocol.sha224Hex("f3c8b6a2-1d9e-4c7b-a5f0-8e2d4b6c9a31")
        val hexString = String(hexBytes, Charsets.US_ASCII)
        assertEquals(56, hexString.length)
        assertTrue(hexString.all { it in '0'..'9' || it in 'a'..'f' })
    }

    @Test
    fun trojanConnectHeaderEncodesIpv4AndPortProperly() {
        val hash = TrojanProtocol.sha224Hex("secret")
        val dstIp = InetAddress.getByName("93.184.216.34").address
        val header = TrojanProtocol.buildRequestHeader(
            passwordHashHex = hash,
            command = TrojanProtocol.CMD_CONNECT,
            dstAddress = dstIp,
            dstPort = 443
        )
        assertEquals(56 + 2 + 1 + 1 + 4 + 2 + 2, header.size)
        assertEquals(0x0D.toByte(), header[56])
        assertEquals(0x0A.toByte(), header[57])
        assertEquals(TrojanProtocol.CMD_CONNECT, header[58])
        assertEquals(TrojanProtocol.ATYP_IPV4, header[59])
        assertEquals(1.toByte(), (header[64].toInt() and 0xFF).toByte()) // 443 = 0x01BB
        assertEquals(0xBB.toByte(), header[65])
        assertEquals(0x0D.toByte(), header[66])
        assertEquals(0x0A.toByte(), header[67])
    }

    @Test
    fun trojanUdpFrameRoundTripHandlesFragmentedChunks() {
        val dstIp = byteArrayOf(8, 8, 8, 8)
        val payload1 = byteArrayOf(1, 2, 3, 4, 5)
        val payload2 = byteArrayOf(9, 8, 7)

        val frame1 = TrojanProtocol.buildUdpPacketFrame(dstIp, 53, payload1)
        val frame2 = TrojanProtocol.buildUdpPacketFrame(dstIp, 5353, payload2)
        val combined = frame1 + frame2

        val parser = TrojanUdpFrameParser()
        val firstHalf = parser.appendAndParse(combined.copyOfRange(0, 7))
        assertEquals(0, firstHalf.size)

        val parsed = parser.appendAndParse(combined.copyOfRange(7, combined.size))
        assertEquals(2, parsed.size)
        assertArrayEquals(dstIp, parsed[0].address)
        assertEquals(53, parsed[0].port)
        assertArrayEquals(payload1, parsed[0].payload)
        assertEquals(5353, parsed[1].port)
        assertArrayEquals(payload2, parsed[1].payload)
    }

    @Test
    fun webSocketFrameEncodesMaskedBinaryPayload() {
        val data = "hello trojan".toByteArray(Charsets.UTF_8)
        val frame = TrojanWebSocketClient.encodeWebSocketFrame(opcode = 0x02, payload = data)
        assertEquals(0x82.toByte(), frame[0]) // FIN=1, opcode=2 (binary)
        assertEquals((0x80 or data.size).toByte(), frame[1]) // MASK=1
        assertEquals(2 + 4 + data.size, frame.size)
        val mask = frame.copyOfRange(2, 6)
        val unmasked = ByteArray(data.size)
        for (i in data.indices) {
            unmasked[i] = (frame[6 + i].toInt() xor mask[i % 4].toInt()).toByte()
        }
        assertArrayEquals(data, unmasked)
    }

    @Test
    fun ipv4TcpAndUdpPacketsHaveValidHeaderChecksums() {
        val srcIp = byteArrayOf(10, 0, 0, 2)
        val dstIp = byteArrayOf(8, 8, 8, 8)
        val tcpPacket = IpPacketUtils.buildIpv4TcpPacket(
            srcIp = srcIp,
            srcPort = 54321,
            dstIp = dstIp,
            dstPort = 443,
            seqNum = 1000L,
            ackNum = 2000L,
            flags = IpPacketUtils.TCP_SYN or IpPacketUtils.TCP_ACK,
            mss = 1380
        )
        // Recomputing IPv4 checksum over full 20-byte header (with checksum filled) must yield 0?
        // ipv4Checksum skips offset 10, so recomputing must match stored checksum at [10..11]
        val tcpIpChecksum = IpPacketUtils.readU16(tcpPacket, 10)
        assertEquals(IpPacketUtils.ipv4Checksum(tcpPacket, 20), tcpIpChecksum)

        val udpPacket = IpPacketUtils.buildIpv4UdpPacket(
            srcIp = dstIp,
            srcPort = 53,
            dstIp = srcIp,
            dstPort = 12345,
            payload = byteArrayOf(0x12, 0x34, 0x01, 0x00)
        )
        val udpIpChecksum = IpPacketUtils.readU16(udpPacket, 10)
        assertEquals(IpPacketUtils.ipv4Checksum(udpPacket, 20), udpIpChecksum)
    }

    @Test
    fun dnsOverTcpInitialPayloadIsAppendedAfterTrojanHeader() {
        val hash = TrojanProtocol.sha224Hex("pass")
        val dnsIp = byteArrayOf(8, 8, 8, 8)
        val dnsQuery = byteArrayOf(0x00, 0x04, 0x12, 0x34, 0x01, 0x00)
        val packet = TrojanProtocol.buildRequestHeader(
            passwordHashHex = hash,
            command = TrojanProtocol.CMD_CONNECT,
            dstAddress = dnsIp,
            dstPort = 53,
            initialPayload = dnsQuery
        )
        assertEquals(68 + dnsQuery.size, packet.size)
        assertArrayEquals(dnsQuery, packet.copyOfRange(68, packet.size))
    }

    @Test
    fun dohResponseExtractsContentLengthAndChunkedBodies() {
        val dnsBytes = byteArrayOf(0x12, 0x34, 0x81.toByte(), 0x80.toByte(), 0x00, 0x01)
        val clResponse = (
            "HTTP/1.1 200 OK\r\n" +
                "Content-Type: application/dns-message\r\n" +
                "Content-Length: ${dnsBytes.size}\r\n\r\n"
            ).toByteArray(Charsets.US_ASCII) + dnsBytes
        assertArrayEquals(dnsBytes, com.moon.vpn.engine.DohOverTrojanClient.tryExtractHttpBody(clResponse))

        val chunkedResponse = (
            "HTTP/1.1 200 OK\r\n" +
                "Transfer-Encoding: chunked\r\n\r\n" +
                "${dnsBytes.size.toString(16)}\r\n"
            ).toByteArray(Charsets.US_ASCII) + dnsBytes + "\r\n0\r\n\r\n".toByteArray(Charsets.US_ASCII)
        assertArrayEquals(dnsBytes, com.moon.vpn.engine.DohOverTrojanClient.tryExtractHttpBody(chunkedResponse))
    }

    @Test
    fun ipv6TcpAndUdpPacketsEncodeVersionAndPayloadLength() {
        val srcV6 = InetAddress.getByName("fd00:1::2").address
        val dstV6 = InetAddress.getByName("2606:4700:4700::1111").address
        val tcpV6 = IpPacketUtils.buildIpv6TcpPacket(
            srcIp = srcV6,
            srcPort = 50000,
            dstIp = dstV6,
            dstPort = 443,
            seqNum = 1L,
            ackNum = 2L,
            flags = IpPacketUtils.TCP_SYN or IpPacketUtils.TCP_ACK,
            mss = 1360
        )
        assertEquals(0x60, tcpV6[0].toInt() and 0xF0)
        assertEquals(24, IpPacketUtils.readU16(tcpV6, 4))
        assertEquals(IpPacketUtils.PROTO_TCP, tcpV6[6].toInt() and 0xFF)

        val udpV6 = IpPacketUtils.buildIpv6UdpPacket(
            srcIp = dstV6,
            srcPort = 53,
            dstIp = srcV6,
            dstPort = 40000,
            payload = byteArrayOf(1, 2, 3, 4)
        )
        assertEquals(0x60, udpV6[0].toInt() and 0xF0)
        assertEquals(12, IpPacketUtils.readU16(udpV6, 4))
        assertEquals(IpPacketUtils.PROTO_UDP, udpV6[6].toInt() and 0xFF)
    }

    @Test
    fun dnsQuestionParserAndEmptyNoErrorResponseWorkForAaaaAndHttps() {
        // Query for example.com, QTYPE=AAAA (28), QCLASS=IN (1), with trailing EDNS0 bytes
        val query = byteArrayOf(
            0x42, 0x24, // TXID
            0x01, 0x00, // RD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, // ANCOUNT=0
            0x00, 0x00, // NSCOUNT=0
            0x00, 0x01, // ARCOUNT=1
            0x07, 'e'.code.toByte(), 'x'.code.toByte(), 'a'.code.toByte(), 'm'.code.toByte(),
            'p'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
            0x03, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(),
            0x00,
            0x00, 0x1C, // QTYPE = AAAA (28)
            0x00, 0x01, // QCLASS = IN (1)
            0x00, 0x00, 0x29, 0x04, 0xD0.toByte() // Extra EDNS0 bytes
        )
        val info = IpPacketUtils.parseDnsQuestion(query)!!
        assertEquals(IpPacketUtils.DNS_TYPE_AAAA, info.qType)
        assertEquals(1, info.qClass)
        assertEquals(29, info.questionEndOffset)

        val reply = IpPacketUtils.buildEmptyNoErrorDnsResponse(query)!!
        assertEquals(29, reply.size)
        assertEquals(0x42.toByte(), reply[0])
        assertEquals(0x24.toByte(), reply[1])
        assertEquals(0x81.toByte(), reply[2]) // QR=1, RD=1
        assertEquals(0x80.toByte(), reply[3]) // RA=1, RCODE=0 (NOERROR)
        assertEquals(1, IpPacketUtils.readU16(reply, 4)) // QDCOUNT=1
        assertEquals(0, IpPacketUtils.readU16(reply, 6)) // ANCOUNT=0
        assertEquals(0, IpPacketUtils.readU16(reply, 10)) // ARCOUNT=0
        assertArrayEquals(query.copyOfRange(12, 29), reply.copyOfRange(12, 29))
    }

    @Test
    fun tcpWindowScaleOptionIsParsedSafely() {
        // 20-byte base TCP header + MSS(4) + NOP(1) + WindowScale(3, shift=7)
        val packet = ByteArray(20 + 8)
        packet[20] = 0x02; packet[21] = 0x04; packet[22] = 0x05; packet[23] = 0xB4.toByte()
        packet[24] = 0x01 // NOP
        packet[25] = 0x03; packet[26] = 0x03; packet[27] = 0x07 // Window Scale = 7
        assertEquals(7, IpPacketUtils.parseTcpWindowScale(packet, tcpOffset = 0, tcpHeaderLen = 28))
        assertEquals(0, IpPacketUtils.parseTcpWindowScale(packet, tcpOffset = 0, tcpHeaderLen = 20))
    }

    @Test
    fun dohKeepAliveResponseTracksConsumedBytesAndConnectionClose() {
        val dnsBytes = byteArrayOf(0x01, 0x02, 0x03, 0x04)
        val keepAliveRaw = (
            "HTTP/1.1 200 OK\r\n" +
                "Connection: keep-alive\r\n" +
                "Content-Length: ${dnsBytes.size}\r\n\r\n"
            ).toByteArray(Charsets.US_ASCII) + dnsBytes
        val parsedKeepAlive = com.moon.vpn.engine.DohOverTrojanClient.tryExtractHttpResponse(keepAliveRaw)!!
        assertArrayEquals(dnsBytes, parsedKeepAlive.body)
        assertEquals(keepAliveRaw.size, parsedKeepAlive.consumedBytes)
        assertEquals(false, parsedKeepAlive.serverClosed)

        val closeRaw = (
            "HTTP/1.1 200 OK\r\n" +
                "Connection: close\r\n" +
                "Content-Length: ${dnsBytes.size}\r\n\r\n"
            ).toByteArray(Charsets.US_ASCII) + dnsBytes
        val parsedClose = com.moon.vpn.engine.DohOverTrojanClient.tryExtractHttpResponse(closeRaw)!!
        assertEquals(true, parsedClose.serverClosed)
    }

    @Test
    fun endpointResolverProducesPrimaryAndFallbackCandidates() {
        val profile = TunnelProfile(
            displayName = "Test",
            rawClientName = "Test Client",
            tunnelType = "TROJAN",
            v2rayConfig = V2rayConfig(
                host = "youtube.com",
                port = 443,
                uuid = "abc",
                transportNetwork = "Websocket",
                serverNameIndication = "youtube.com",
                wsPath = "/ws",
                wsHeaderHost = "panel.example.run.app"
            )
        )
        val candidates = com.moon.vpn.engine.TrojanEndpointResolver.buildCandidates(profile)
        assertEquals(3, candidates.size)
        assertEquals(Triple("youtube.com", "youtube.com", "panel.example.run.app"), candidates[0])
        assertEquals(Triple("panel.example.run.app", "youtube.com", "panel.example.run.app"), candidates[1])
        assertEquals(Triple("panel.example.run.app", "panel.example.run.app", "panel.example.run.app"), candidates[2])
    }

    @Test
    fun vlessHeaderEncodesVersionUuidCommandPortAndIpv4() {
        val uuidStr = "f3c8b6a2-1d9e-4c7b-a5f0-8e2d4b6c9a31"
        val uuidBytes = com.moon.vpn.engine.VlessProtocol.uuidToBytes(uuidStr)
        assertEquals(16, uuidBytes.size)
        val dstIp = InetAddress.getByName("1.1.1.1").address
        val header = com.moon.vpn.engine.VlessProtocol.buildRequestHeader(
            uuidBytes = uuidBytes,
            command = com.moon.vpn.engine.VlessProtocol.CMD_TCP,
            dstAddress = dstIp,
            dstPort = 443,
            initialPayload = byteArrayOf(0x16, 0x03)
        )
        assertEquals(1 + 16 + 1 + 1 + 2 + 1 + 4 + 2, header.size)
        assertEquals(0x00.toByte(), header[0])
        assertEquals(0x00.toByte(), header[17])
        assertEquals(com.moon.vpn.engine.VlessProtocol.CMD_TCP, header[18])
        assertEquals(0x01.toByte(), header[19])
        assertEquals(0xBB.toByte(), header[20])
        assertEquals(com.moon.vpn.engine.VlessProtocol.ATYP_IPV4, header[21])
    }

    @Test
    fun vmessAeadHeaderAndShake128WorkDeterministically() {
        val uuid = "f3c8b6a2-1d9e-4c7b-a5f0-8e2d4b6c9a31"
        val cmdKey = com.moon.vpn.engine.VmessProtocol.computeCmdKey(uuid)
        assertEquals(16, cmdKey.size)

        val bodyKey = ByteArray(16) { it.toByte() }
        val bodyIv = ByteArray(16) { (it + 16).toByte() }
        val header = com.moon.vpn.engine.VmessProtocol.buildAeadRequestHeader(
            cmdKey = cmdKey,
            bodyKey = bodyKey,
            bodyIv = bodyIv,
            responseHeaderByte = 0x42,
            command = com.moon.vpn.engine.VmessProtocol.CMD_TCP,
            dstAddress = byteArrayOf(8, 8, 8, 8),
            dstPort = 443
        )
        // Minimum: authID(16) + encLen(18) + nonce(8) + encPayload(>= 42 + 16)
        assertTrue(header.size >= 100)

        val shake1 = com.moon.vpn.engine.Shake128Stream(bodyIv)
        val shake2 = com.moon.vpn.engine.Shake128Stream(bodyIv)
        assertEquals(shake1.nextUint16(), shake2.nextUint16())
        assertEquals(shake1.nextUint16(), shake2.nextUint16())
    }

    @Test
    fun configParserParsesTrojanAndVlessShareUris() {
        val vlessUri = "vless://f3c8b6a2-1d9e-4c7b-a5f0-8e2d4b6c9a31@cdn.example.com:443?type=ws&security=tls&sni=sni.example.com&host=ws.example.com&path=%2Fvless#My%20VLESS"
        val vless = ConfigParser.parseVlessUri(vlessUri)!!
        assertEquals(TunnelProtocol.VLESS, vless.protocol)
        assertEquals("My VLESS", vless.displayName)
        assertEquals("cdn.example.com", vless.v2rayConfig.host)
        assertEquals(443, vless.v2rayConfig.port)
        assertEquals("WebSocket", vless.v2rayConfig.transportNetwork)
        assertEquals("tls", vless.v2rayConfig.security)
        assertEquals("sni.example.com", vless.v2rayConfig.serverNameIndication)
        assertEquals("ws.example.com", vless.v2rayConfig.wsHeaderHost)
        assertEquals("/vless", vless.v2rayConfig.wsPath)

        val trojanUri = "trojan://secretpass@edge.example.com:8443?type=tcp&security=tls&sni=edge.example.com#MyTrojan"
        val trojan = ConfigParser.parseTrojanUri(trojanUri)!!
        assertEquals(TunnelProtocol.TROJAN, trojan.protocol)
        assertEquals("MyTrojan", trojan.displayName)
        assertEquals("secretpass", trojan.v2rayConfig.uuid)
        assertEquals(8443, trojan.v2rayConfig.port)
        assertEquals("TCP", trojan.v2rayConfig.transportNetwork)
    }

    @Test
    fun configExportRoundTripForTrojanAndVlessAndBase64() {
        val sample = "Moon VPN Export Test ✓".toByteArray(Charsets.UTF_8)
        val encodedB64 = ConfigParser.encodeBase64(sample)
        assertArrayEquals(sample, ConfigParser.decodeBase64(encodedB64))

        val originalVless = TunnelProfile(
            id = "id-1",
            displayName = "Fast VLESS",
            rawClientName = "VLESS • cdn.example.com:443",
            tunnelType = TunnelProtocol.VLESS.label,
            v2rayConfig = V2rayConfig(
                host = "cdn.example.com",
                port = 443,
                uuid = "f3c8b6a2-1d9e-4c7b-a5f0-8e2d4b6c9a31",
                transportNetwork = "WebSocket",
                serverNameIndication = "sni.example.com",
                wsPath = "/ws-path",
                wsHeaderHost = "ws.example.com",
                security = "tls",
                encryption = "none"
            )
        )
        val exportedVlessUri = ConfigParser.encodeShareUri(originalVless)
        val parsedBackVless = ConfigParser.parseVlessUri(exportedVlessUri)!!
        assertEquals(originalVless.displayName, parsedBackVless.displayName)
        assertEquals(originalVless.v2rayConfig.host, parsedBackVless.v2rayConfig.host)
        assertEquals(originalVless.v2rayConfig.port, parsedBackVless.v2rayConfig.port)
        assertEquals(originalVless.v2rayConfig.uuid, parsedBackVless.v2rayConfig.uuid)
        assertEquals(originalVless.v2rayConfig.wsPath, parsedBackVless.v2rayConfig.wsPath)
        assertEquals(originalVless.v2rayConfig.wsHeaderHost, parsedBackVless.v2rayConfig.wsHeaderHost)

        val originalTrojan = originalVless.copy(
            id = "id-2",
            displayName = "Fast Trojan",
            tunnelType = TunnelProtocol.TROJAN.label,
            v2rayConfig = originalVless.v2rayConfig.copy(uuid = "my-secret", transportNetwork = "TCP")
        )
        val exportedTrojanUri = ConfigParser.encodeShareUri(originalTrojan)
        val parsedBackTrojan = ConfigParser.parseTrojanUri(exportedTrojanUri)!!
        assertEquals(TunnelProtocol.TROJAN, parsedBackTrojan.protocol)
        assertEquals("Fast Trojan", parsedBackTrojan.displayName)
        assertEquals("my-secret", parsedBackTrojan.v2rayConfig.uuid)
        assertEquals("TCP", parsedBackTrojan.v2rayConfig.transportNetwork)

        val moonPayload = ConfigParser.exportProfilesAsMoonFormat(listOf(originalVless, originalTrojan))
        assertTrue(moonPayload.startsWith(ConfigParser.MOON_FILE_PREFIX))
        val reimported = ConfigParser.parseImportPayload(moonPayload)
        assertEquals(2, reimported.size)
        assertEquals(TunnelProtocol.VLESS, reimported[0].protocol)
        assertEquals("Fast VLESS", reimported[0].displayName)
        assertEquals(TunnelProtocol.TROJAN, reimported[1].protocol)
        assertEquals("Fast Trojan", reimported[1].displayName)
    }

    @Test
    fun moonEncryptedLockedAndUnlockedLinksRoundTripProperly() {
        val profile = TunnelProfile(
            id = "id-enc-1",
            displayName = "Secret Server",
            rawClientName = "VLESS • secret.example.com:443",
            tunnelType = TunnelProtocol.VLESS.label,
            v2rayConfig = V2rayConfig(
                host = "secret.example.com",
                port = 443,
                uuid = "f3c8b6a2-1d9e-4c7b-a5f0-8e2d4b6c9a31",
                transportNetwork = "WebSocket",
                serverNameIndication = "sni.secret.com",
                wsPath = "/secret-ws",
                wsHeaderHost = "ws.secret.com",
                security = "tls",
                encryption = "none"
            )
        )

        // 1. Unlocked moon:// link
        val unlockedLink = ConfigParser.exportProfilesAsMoonLink(
            profiles = listOf(profile),
            locked = false,
            password = null
        )
        assertTrue(unlockedLink.startsWith(ConfigParser.MOON_LINK_PREFIX))
        val unlockedRes = ConfigParser.parseImportWithPassword(unlockedLink)
        assertTrue(unlockedRes is MoonImportResult.Success)
        val unlockedProfile = (unlockedRes as MoonImportResult.Success).profiles.single()
        assertEquals(false, unlockedProfile.isLocked)
        assertEquals("secret.example.com", unlockedProfile.v2rayConfig.host)

        // 2. App-locked encrypted moon:// link (no user password)
        val lockedLink = ConfigParser.exportProfilesAsMoonLink(
            profiles = listOf(profile),
            locked = true,
            password = null
        )
        assertTrue(lockedLink.startsWith(ConfigParser.MOON_LINK_PREFIX))
        // Ciphertext must not contain plaintext host or UUID
        assertTrue(!lockedLink.contains("secret.example.com"))
        assertTrue(!lockedLink.contains("f3c8b6a2"))
        val lockedRes = ConfigParser.parseImportWithPassword(lockedLink)
        assertTrue(lockedRes is MoonImportResult.Success)
        val lockedProfile = (lockedRes as MoonImportResult.Success).profiles.single()
        assertEquals(true, lockedProfile.isLocked)
        assertEquals("secret.example.com", lockedProfile.v2rayConfig.host)
        assertEquals("/secret-ws", lockedProfile.v2rayConfig.wsPath)
        // Re-exporting a locked profile with locked=false must still force locked=true
        val reExportAttempt = ConfigParser.exportProfilesAsMoonLink(
            profiles = listOf(lockedProfile),
            locked = false,
            password = null
        )
        val reImportedRes = ConfigParser.parseImportWithPassword(reExportAttempt) as MoonImportResult.Success
        assertEquals(true, reImportedRes.profiles.single().isLocked)

        // 3. Password-locked encrypted moon:// link
        val pwdLink = ConfigParser.exportProfilesAsMoonLink(
            profiles = listOf(profile),
            locked = true,
            password = "moon-pass-2026"
        )
        assertTrue(pwdLink.startsWith(ConfigParser.MOON_LINK_PREFIX))
        assertTrue(ConfigParser.parseImportWithPassword(pwdLink) is MoonImportResult.PasswordRequired)
        assertTrue(ConfigParser.parseImportWithPassword(pwdLink, "wrong-pass") is MoonImportResult.WrongPassword)
        val pwdSuccess = ConfigParser.parseImportWithPassword(pwdLink, "moon-pass-2026")
        assertTrue(pwdSuccess is MoonImportResult.Success)
        val pwdProfile = (pwdSuccess as MoonImportResult.Success).profiles.single()
        assertEquals(true, pwdProfile.isLocked)
        assertEquals("Secret Server", pwdProfile.displayName)
        assertEquals("secret.example.com", pwdProfile.v2rayConfig.host)
    }
}
