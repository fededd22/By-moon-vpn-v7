package com.moon.vpn

import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.net.URI
import java.net.URLDecoder
import java.util.UUID
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream

/**
 * Pure-Kotlin / JVM-safe parser and serializer for .moon config files,
 * VLESS/VMess/Trojan share URIs, base64 subscription payloads, and JSON.
 */
object ConfigParser {

    const val MOON_FILE_PREFIX = "MOONVPN1:"
    const val MOON_LINK_PREFIX = MoonCrypto.MOON_URI_PREFIX

    fun parseImportPayload(rawInput: String): List<TunnelProfile> {
        return when (val result = parseImportWithPassword(rawInput, password = null)) {
            is MoonImportResult.Success -> result.profiles
            else -> emptyList()
        }
    }

    fun parseImportWithPassword(rawInput: String, password: String? = null): MoonImportResult {
        val trimmed = rawInput.trim()
        if (trimmed.isEmpty()) return MoonImportResult.InvalidFormat

        // -1. Try encrypted / locked / unlocked moon:// link or .moon file
        if (trimmed.startsWith(MOON_LINK_PREFIX, ignoreCase = true) && !trimmed.contains('\n')) {
            return when (val decoded = MoonCrypto.decodeMoonUri(trimmed, password)) {
                is MoonDecodeResult.PasswordRequired -> MoonImportResult.PasswordRequired(trimmed)
                is MoonDecodeResult.WrongPassword -> MoonImportResult.WrongPassword(trimmed)
                is MoonDecodeResult.Invalid -> MoonImportResult.InvalidFormat
                is MoonDecodeResult.Success -> {
                    val inner = parseImportPayload(decoded.jsonPayload)
                    if (inner.isEmpty()) {
                        MoonImportResult.InvalidFormat
                    } else {
                        val normalized = inner.map { profile ->
                            val locked = decoded.isLocked || profile.isLocked
                            profile.copy(
                                id = UUID.randomUUID().toString(),
                                isLocked = locked,
                                isBuiltIn = false,
                                isCustomOverride = true,
                                rawClientName = if (locked) {
                                    "${profile.protocol.label} • Moon Locked"
                                } else {
                                    profile.rawClientName
                                }
                            )
                        }
                        MoonImportResult.Success(normalized)
                    }
                }
            }
        }

        // 0. Try legacy .moon file / payload format (MOONVPN1:<base64(gzip(payload))>)
        if (trimmed.startsWith(MOON_FILE_PREFIX, ignoreCase = true)) {
            val moonDecoded = decodeMoonPayload(trimmed)
            if (!moonDecoded.isNullOrBlank()) {
                return parseImportWithPassword(moonDecoded, password)
            }
        }

        // 1. Try JSON object or array first
        if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
            val fromJson = parseJsonProfiles(trimmed)
            if (fromJson.isNotEmpty()) return MoonImportResult.Success(fromJson)
        }

        // 2. Try direct line-by-line URI parsing
        val directProfiles = parseLines(trimmed, password)
        if (directProfiles.isNotEmpty()) return MoonImportResult.Success(directProfiles)

        // 3. Try Base64 decoding (subscription text)
        val decoded = decodeBase64ToString(trimmed)
        if (!decoded.isNullOrBlank()) {
            val decodedTrimmed = decoded.trim()
            if (decodedTrimmed.startsWith(MOON_LINK_PREFIX, ignoreCase = true) ||
                decodedTrimmed.startsWith(MOON_FILE_PREFIX, ignoreCase = true)
            ) {
                return parseImportWithPassword(decodedTrimmed, password)
            }
            if (decodedTrimmed.startsWith("{") || decodedTrimmed.startsWith("[")) {
                val fromJson = parseJsonProfiles(decodedTrimmed)
                if (fromJson.isNotEmpty()) return MoonImportResult.Success(fromJson)
            }
            val fromDecodedLines = parseLines(decodedTrimmed, password)
            if (fromDecodedLines.isNotEmpty()) return MoonImportResult.Success(fromDecodedLines)
        }

        return MoonImportResult.InvalidFormat
    }

    private fun parseLines(text: String, password: String? = null): List<TunnelProfile> {
        val result = mutableListOf<TunnelProfile>()
        for (line in text.lineSequence()) {
            val candidate = line.trim()
            if (candidate.isEmpty()) continue
            if (candidate.startsWith(MOON_LINK_PREFIX, ignoreCase = true)) {
                val res = parseImportWithPassword(candidate, password)
                if (res is MoonImportResult.Success) {
                    result.addAll(res.profiles)
                }
                continue
            }
            val profile = when {
                candidate.startsWith("trojan://", ignoreCase = true) -> parseTrojanUri(candidate)
                candidate.startsWith("vless://", ignoreCase = true) -> parseVlessUri(candidate)
                candidate.startsWith("vmess://", ignoreCase = true) -> parseVmessUri(candidate)
                else -> null
            }
            if (profile != null) {
                result.add(profile)
            }
        }
        return result
    }

    fun parseTrojanUri(uriStr: String): TunnelProfile? {
        return runCatching {
            val uri = URI(uriStr.trim())
            val password = urlDecode(uri.rawUserInfo ?: return null)
            val host = uri.host ?: return null
            val port = if (uri.port > 0) uri.port else 443
            val params = parseQueryParams(uri.rawQuery)
            val remark = urlDecode(uri.rawFragment.orEmpty()).ifBlank { "$host:$port" }
            val network = normalizeTransport(params["type"] ?: params["net"] ?: "ws")
            val security = normalizeSecurity(params["security"] ?: "tls")
            val sni = params["sni"].orEmpty().ifBlank {
                if (security == "tls") host else ""
            }
            val wsPath = params["path"].orEmpty().ifBlank { "/" }
            val wsHost = params["host"].orEmpty()

            TunnelProfile(
                id = UUID.randomUUID().toString(),
                displayName = remark,
                rawClientName = "Trojan • $host:$port",
                tunnelType = TunnelProtocol.TROJAN.label,
                v2rayConfig = V2rayConfig(
                    host = host,
                    port = port,
                    uuid = password,
                    transportNetwork = network,
                    serverNameIndication = sni,
                    wsPath = wsPath,
                    wsHeaderHost = wsHost,
                    security = security,
                    encryption = "none"
                ),
                isCustomOverride = true,
                isBuiltIn = false
            )
        }.getOrNull()
    }

    fun parseVlessUri(uriStr: String): TunnelProfile? {
        return runCatching {
            val uri = URI(uriStr.trim())
            val uuid = urlDecode(uri.rawUserInfo ?: return null)
            val host = uri.host ?: return null
            val port = if (uri.port > 0) uri.port else 443
            val params = parseQueryParams(uri.rawQuery)
            val remark = urlDecode(uri.rawFragment.orEmpty()).ifBlank { "$host:$port" }
            val network = normalizeTransport(params["type"] ?: params["net"] ?: "ws")
            val security = normalizeSecurity(params["security"] ?: "tls")
            val sni = params["sni"].orEmpty().ifBlank {
                if (security == "tls") host else ""
            }
            val wsPath = params["path"].orEmpty().ifBlank { "/" }
            val wsHost = params["host"].orEmpty()
            val encryption = params["encryption"].orEmpty().ifBlank { "none" }

            TunnelProfile(
                id = UUID.randomUUID().toString(),
                displayName = remark,
                rawClientName = "VLESS • $host:$port",
                tunnelType = TunnelProtocol.VLESS.label,
                v2rayConfig = V2rayConfig(
                    host = host,
                    port = port,
                    uuid = uuid,
                    transportNetwork = network,
                    serverNameIndication = sni,
                    wsPath = wsPath,
                    wsHeaderHost = wsHost,
                    security = security,
                    encryption = encryption
                ),
                isCustomOverride = true,
                isBuiltIn = false
            )
        }.getOrNull()
    }

    fun parseVmessUri(uriStr: String): TunnelProfile? {
        return runCatching {
            val body = uriStr.trim().substringAfter("://").trim()
            val jsonStr = decodeBase64ToString(body) ?: return null
            val obj = JSONObject(jsonStr)
            val host = obj.optString("add").trim()
            if (host.isEmpty()) return null
            val port = obj.opt("port")?.toString()?.toIntOrNull()?.takeIf { it in 1..65535 } ?: 443
            val uuid = obj.optString("id").trim()
            if (uuid.isEmpty()) return null
            val remark = obj.optString("ps").trim().ifBlank { "$host:$port" }
            val network = normalizeTransport(obj.optString("net", "ws"))
            val tlsRaw = obj.optString("tls", "").trim()
            val security = if (tlsRaw.equals("tls", ignoreCase = true)) "tls" else "none"
            val wsHost = obj.optString("host").trim()
            val sni = obj.optString("sni").trim().ifBlank {
                if (security == "tls") wsHost.ifBlank { host } else ""
            }
            val wsPath = obj.optString("path", "/").trim().ifBlank { "/" }
            val scy = obj.optString("scy", "auto").trim().ifBlank { "auto" }
            val aid = obj.opt("aid")?.toString()?.toIntOrNull()?.coerceAtLeast(0) ?: 0

            TunnelProfile(
                id = UUID.randomUUID().toString(),
                displayName = remark,
                rawClientName = "VMess • $host:$port",
                tunnelType = TunnelProtocol.VMESS.label,
                v2rayConfig = V2rayConfig(
                    host = host,
                    port = port,
                    uuid = uuid,
                    transportNetwork = network,
                    serverNameIndication = sni,
                    wsPath = wsPath,
                    wsHeaderHost = wsHost,
                    security = security,
                    encryption = scy,
                    alterId = aid
                ),
                isCustomOverride = true,
                isBuiltIn = false
            )
        }.getOrNull()
    }

    fun parseJsonProfiles(jsonText: String): List<TunnelProfile> {
        val trimmed = jsonText.trim()
        val list = mutableListOf<TunnelProfile>()

        if (trimmed.startsWith("[")) {
            runCatching {
                val arr = JSONArray(trimmed)
                for (i in 0 until arr.length()) {
                    val obj = arr.optJSONObject(i) ?: continue
                    parseSingleJsonObject(obj)?.let { list.add(it) }
                }
            }
            return list
        }

        runCatching {
            val root = JSONObject(trimmed)
            if (root.has("profiles")) {
                val arr = root.optJSONArray("profiles")
                if (arr != null) {
                    for (i in 0 until arr.length()) {
                        val obj = arr.optJSONObject(i) ?: continue
                        parseSingleJsonObject(obj)?.let { list.add(it) }
                    }
                    return list
                }
            }
            if (root.has("outbounds")) {
                val outbounds = root.optJSONArray("outbounds")
                if (outbounds != null) {
                    for (i in 0 until outbounds.length()) {
                        val ob = outbounds.optJSONObject(i) ?: continue
                        parseXrayOutboundJson(ob)?.let { list.add(it) }
                    }
                    if (list.isNotEmpty()) return list
                }
            }
            parseSingleJsonObject(root)?.let { list.add(it) }
        }
        return list
    }

    fun parseSingleJsonObject(root: JSONObject): TunnelProfile? {
        // Moon / Legacy profile.json format
        val trojan = root.optJSONObject("trojanTunnelConfig")
        val vless = root.optJSONObject("vlessTunnelConfig")
        val vmess = root.optJSONObject("vmessTunnelConfig")
        val tunnel = trojan ?: vless ?: vmess
        val v2ray = tunnel?.optJSONObject("v2rayConfig")
            ?: root.optJSONObject("v2rayConfig")
            ?: root
        val inject = tunnel?.optJSONObject("injectConfig")
            ?: root.optJSONObject("injectConfig")
            ?: JSONObject()

        val host = v2ray.optString("host").trim()
        if (host.isEmpty()) return null
        val port = v2ray.optInt("port", 443).takeIf { it in 1..65535 } ?: 443
        val uuid = v2ray.optString("uuid").trim()
        val rawType = root.optString("type", root.optString("tunnelType", "TROJAN"))
        val protocol = TunnelProtocol.fromString(rawType)
        val rawName = root.optString("displayName").trim()
            .ifBlank { root.optString("name").trim() }
            .ifBlank { "${protocol.label} • $host:$port" }
        val rawClient = root.optString("rawClientName").trim()
            .ifBlank { root.optString("name").trim() }
            .ifBlank { "${protocol.label} • $host:$port" }
        val network = normalizeTransport(v2ray.optString("transportNetwork", "WebSocket"))
        val security = normalizeSecurity(v2ray.optString("security", "tls"))
        val sni = v2ray.optString("serverNameIndication", if (security == "tls") host else "").trim()
        val wsPath = v2ray.optString("wsPath", "/").trim().ifBlank { "/" }
        val wsHost = v2ray.optString("wsHeaderHost", "").trim()
        val encryption = v2ray.optString("encryption", if (protocol == TunnelProtocol.VMESS) "auto" else "none")
        val alterId = v2ray.optInt("alterId", 0)
        val id = root.optString("id").trim().ifBlank { UUID.randomUUID().toString() }
        val isBuiltIn = root.optBoolean("isBuiltIn", false)
        val isCustom = root.optBoolean("isCustomOverride", !isBuiltIn)
        val isLocked = root.optBoolean("isLocked", false)

        return TunnelProfile(
            id = id,
            displayName = rawName,
            rawClientName = rawClient,
            tunnelType = protocol.label,
            v2rayConfig = V2rayConfig(
                host = host,
                port = port,
                uuid = uuid,
                transportNetwork = network,
                serverNameIndication = sni,
                wsPath = wsPath,
                wsHeaderHost = wsHost,
                security = security,
                encryption = encryption,
                alterId = alterId,
                proxyEnabled = inject.optBoolean("enabled", false),
                proxyHost = inject.optString("proxyHost", "").trim(),
                payload = inject.optString("payload", "").replace("[crlf]", "\\r\\n"),
                injectSni = inject.optString("serverNameIndication", "").trim()
            ),
            isCustomOverride = isCustom,
            isBuiltIn = isBuiltIn,
            isLocked = isLocked
        )
    }

    private fun parseXrayOutboundJson(ob: JSONObject): TunnelProfile? {
        val protoRaw = ob.optString("protocol").trim().lowercase()
        val protocol = when (protoRaw) {
            "trojan" -> TunnelProtocol.TROJAN
            "vless" -> TunnelProtocol.VLESS
            "vmess" -> TunnelProtocol.VMESS
            else -> return null
        }
        val settings = ob.optJSONObject("settings") ?: return null
        val stream = ob.optJSONObject("streamSettings")
        val network = normalizeTransport(stream?.optString("network", "ws") ?: "ws")
        val security = normalizeSecurity(stream?.optString("security", "tls") ?: "tls")
        val tlsSettings = stream?.optJSONObject("tlsSettings")
        val wsSettings = stream?.optJSONObject("wsSettings")
        val wsHeaders = wsSettings?.optJSONObject("headers")
        val wsPath = wsSettings?.optString("path", "/").orEmpty().ifBlank { "/" }
        val wsHost = wsHeaders?.optString("Host", "").orEmpty()
            .ifBlank { wsHeaders?.optString("host", "").orEmpty() }

        val host: String
        val port: Int
        val uuid: String
        var encryption = "none"
        var alterId = 0

        if (protocol == TunnelProtocol.TROJAN) {
            val server = settings.optJSONArray("servers")?.optJSONObject(0) ?: return null
            host = server.optString("address").trim()
            port = server.optInt("port", 443)
            uuid = server.optString("password").trim()
        } else {
            val vnext = settings.optJSONArray("vnext")?.optJSONObject(0) ?: return null
            host = vnext.optString("address").trim()
            port = vnext.optInt("port", 443)
            val user = vnext.optJSONArray("users")?.optJSONObject(0) ?: return null
            uuid = user.optString("id").trim()
            encryption = user.optString("encryption", user.optString("security", "none"))
            alterId = user.optInt("alterId", 0)
        }
        if (host.isEmpty() || uuid.isEmpty()) return null
        val sni = tlsSettings?.optString("serverName", "").orEmpty().ifBlank {
            if (security == "tls") host else ""
        }
        val tag = ob.optString("tag").trim().ifBlank { "${protocol.label} • $host:$port" }

        return TunnelProfile(
            id = UUID.randomUUID().toString(),
            displayName = tag,
            rawClientName = "${protocol.label} • $host:$port",
            tunnelType = protocol.label,
            v2rayConfig = V2rayConfig(
                host = host,
                port = port.coerceIn(1, 65535),
                uuid = uuid,
                transportNetwork = network,
                serverNameIndication = sni,
                wsPath = wsPath,
                wsHeaderHost = wsHost,
                security = security,
                encryption = encryption,
                alterId = alterId
            ),
            isCustomOverride = true,
            isBuiltIn = false
        )
    }

    fun toJsonObject(profile: TunnelProfile): JSONObject {
        val v2 = JSONObject().apply {
            put("host", profile.v2rayConfig.host)
            put("port", profile.v2rayConfig.port)
            put("uuid", profile.v2rayConfig.uuid)
            put("transportNetwork", profile.v2rayConfig.transportNetwork)
            put("serverNameIndication", profile.v2rayConfig.serverNameIndication)
            put("wsPath", profile.v2rayConfig.wsPath)
            put("wsHeaderHost", profile.v2rayConfig.wsHeaderHost)
            put("security", profile.v2rayConfig.security)
            put("encryption", profile.v2rayConfig.encryption)
            put("alterId", profile.v2rayConfig.alterId)
        }
        val inject = JSONObject().apply {
            put("enabled", profile.v2rayConfig.proxyEnabled)
            put("proxyHost", profile.v2rayConfig.proxyHost)
            put("payload", profile.v2rayConfig.payload.replace("\\r\\n", "[crlf]"))
            put("serverNameIndication", profile.v2rayConfig.injectSni)
            put("mode", "PROXY")
        }
        return JSONObject().apply {
            put("id", profile.id)
            put("type", profile.protocol.label)
            put("displayName", profile.displayName)
            put("name", profile.rawClientName)
            put("rawClientName", profile.rawClientName)
            put("isCustomOverride", profile.isCustomOverride)
            put("isBuiltIn", profile.isBuiltIn)
            put("isLocked", profile.isLocked)
            put("v2rayConfig", v2)
            put("injectConfig", inject)
        }
    }

    fun exportProfilesAsMoonLink(
        profiles: List<TunnelProfile>,
        locked: Boolean,
        password: String? = null
    ): String {
        val effectiveLocked = locked || profiles.any { it.isLocked }
        val innerPayload = exportProfilesAsShareLinks(profiles)
        return MoonCrypto.encodeMoonUri(
            jsonPayload = innerPayload,
            locked = effectiveLocked,
            password = if (effectiveLocked) password else null
        )
    }

    fun exportProfilesAsMoonFormat(profiles: List<TunnelProfile>): String {
        if (profiles.any { it.isLocked }) {
            return exportProfilesAsMoonLink(profiles, locked = true, password = null)
        }
        val innerPayload = exportProfilesAsShareLinks(profiles)
        val compressed = gzipCompress(innerPayload.toByteArray(Charsets.UTF_8))
        return "$MOON_FILE_PREFIX${encodeBase64(compressed)}"
    }

    fun decodeMoonPayload(rawMoon: String): String? {
        val trimmed = rawMoon.trim()
        if (!trimmed.startsWith(MOON_FILE_PREFIX, ignoreCase = true)) return null
        val b64 = trimmed.substring(MOON_FILE_PREFIX.length).trim()
        val rawBytes = decodeBase64(b64) ?: return null
        return runCatching {
            GZIPInputStream(ByteArrayInputStream(rawBytes)).use { gzip ->
                String(gzip.readBytes(), Charsets.UTF_8)
            }
        }.getOrElse {
            runCatching { String(rawBytes, Charsets.UTF_8) }.getOrNull()
        }
    }

    private fun gzipCompress(data: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        GZIPOutputStream(out).use { gzip ->
            gzip.write(data)
        }
        return out.toByteArray()
    }

    fun exportProfilesAsJson(profiles: List<TunnelProfile>): String {
        if (profiles.size == 1) {
            return toJsonObject(profiles.first()).toString(2)
        }
        val arr = JSONArray()
        for (p in profiles) {
            arr.put(toJsonObject(p))
        }
        return JSONObject().apply {
            put("profiles", arr)
        }.toString(2)
    }

    fun exportProfilesAsShareLinks(profiles: List<TunnelProfile>): String {
        return profiles.joinToString("\n") { encodeShareUri(it) }
    }

    fun encodeShareUri(profile: TunnelProfile): String {
        val v2 = profile.v2rayConfig
        val netParam = if (v2.transportNetwork.equals("TCP", ignoreCase = true)) "tcp" else "ws"
        val secParam = if (v2.security.equals("none", ignoreCase = true)) "none" else "tls"
        val remarkEncoded = urlEncode(profile.displayName)

        return when (profile.protocol) {
            TunnelProtocol.TROJAN -> {
                val passEncoded = urlEncode(v2.uuid)
                val query = buildQueryString(
                    "type" to netParam,
                    "security" to secParam,
                    "sni" to v2.serverNameIndication,
                    "host" to if (netParam == "ws") v2.wsHeaderHost else "",
                    "path" to if (netParam == "ws") v2.wsPath else ""
                )
                "trojan://$passEncoded@${v2.host}:${v2.port}$query#$remarkEncoded"
            }
            TunnelProtocol.VLESS -> {
                val uuidEncoded = urlEncode(v2.uuid)
                val query = buildQueryString(
                    "type" to netParam,
                    "security" to secParam,
                    "encryption" to v2.encryption.ifBlank { "none" },
                    "sni" to v2.serverNameIndication,
                    "host" to if (netParam == "ws") v2.wsHeaderHost else "",
                    "path" to if (netParam == "ws") v2.wsPath else ""
                )
                "vless://$uuidEncoded@${v2.host}:${v2.port}$query#$remarkEncoded"
            }
            TunnelProtocol.VMESS -> {
                val obj = JSONObject().apply {
                    put("v", "2")
                    put("ps", profile.displayName)
                    put("add", v2.host)
                    put("port", v2.port.toString())
                    put("id", v2.uuid)
                    put("aid", v2.alterId.toString())
                    put("scy", v2.encryption.ifBlank { "auto" })
                    put("net", netParam)
                    put("type", "none")
                    put("host", if (netParam == "ws") v2.wsHeaderHost else "")
                    put("path", if (netParam == "ws") v2.wsPath else "/")
                    put("tls", if (secParam == "tls") "tls" else "")
                    put("sni", v2.serverNameIndication)
                }
                "vmess://${encodeBase64(obj.toString().toByteArray(Charsets.UTF_8))}"
            }
        }
    }

    private fun buildQueryString(vararg pairs: Pair<String, String>): String {
        val parts = pairs.mapNotNull { (k, v) ->
            if (v.isBlank()) null else "$k=${urlEncode(v)}"
        }
        return if (parts.isEmpty()) "" else "?${parts.joinToString("&")}"
    }

    private fun urlEncode(value: String): String {
        return java.net.URLEncoder.encode(value, "UTF-8").replace("+", "%20")
    }

    fun normalizeTransport(raw: String): String {
        return when (raw.trim().lowercase()) {
            "ws", "websocket" -> "WebSocket"
            "tcp", "raw" -> "TCP"
            else -> raw.trim().ifBlank { "WebSocket" }
        }
    }

    fun normalizeSecurity(raw: String): String {
        return when (raw.trim().lowercase()) {
            "none", "plain", "" -> "none"
            else -> "tls"
        }
    }

    private fun parseQueryParams(rawQuery: String?): Map<String, String> {
        if (rawQuery.isNullOrBlank()) return emptyMap()
        val map = mutableMapOf<String, String>()
        for (pair in rawQuery.split('&')) {
            val idx = pair.indexOf('=')
            if (idx <= 0) continue
            val key = urlDecode(pair.substring(0, idx)).lowercase()
            val value = urlDecode(pair.substring(idx + 1))
            map[key] = value
        }
        return map
    }

    private fun urlDecode(value: String): String {
        return runCatching {
            URLDecoder.decode(value.replace("+", "%2B"), "UTF-8")
        }.getOrElse { value }
    }

    fun encodeBase64(input: ByteArray): String {
        if (input.isEmpty()) return ""
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        val out = StringBuilder(((input.size + 2) / 3) * 4)
        var i = 0
        while (i < input.size) {
            val b0 = input[i].toInt() and 0xFF
            val hasB1 = i + 1 < input.size
            val hasB2 = i + 2 < input.size
            val b1 = if (hasB1) input[i + 1].toInt() and 0xFF else 0
            val b2 = if (hasB2) input[i + 2].toInt() and 0xFF else 0

            out.append(alphabet[b0 ushr 2])
            out.append(alphabet[((b0 and 0x03) shl 4) or (b1 ushr 4)])
            out.append(if (hasB1) alphabet[((b1 and 0x0F) shl 2) or (b2 ushr 6)] else '=')
            out.append(if (hasB2) alphabet[b2 and 0x3F] else '=')
            i += 3
        }
        return out.toString()
    }

    fun decodeBase64ToString(input: String): String? {
        val bytes = decodeBase64(input) ?: return null
        return runCatching { String(bytes, Charsets.UTF_8) }.getOrNull()
    }

    fun decodeBase64(input: String): ByteArray? {
        val clean = input.trim()
            .replace("\r", "")
            .replace("\n", "")
            .replace(" ", "")
            .replace('-', '+')
            .replace('_', '/')
        if (clean.isEmpty()) return null

        val padded = when (clean.length % 4) {
            2 -> "$clean=="
            3 -> "$clean="
            1 -> return null
            else -> clean
        }

        val out = ByteArray((padded.length * 3) / 4)
        var outLen = 0
        var i = 0
        while (i < padded.length) {
            val c0 = base64CharValue(padded[i])
            val c1 = base64CharValue(padded[i + 1])
            val c2 = if (padded[i + 2] == '=') -2 else base64CharValue(padded[i + 2])
            val c3 = if (padded[i + 3] == '=') -2 else base64CharValue(padded[i + 3])
            if (c0 < 0 || c1 < 0 || c2 == -1 || c3 == -1) return null

            val b0 = (c0 shl 2) or (c1 ushr 4)
            out[outLen++] = b0.toByte()
            if (c2 >= 0) {
                val b1 = ((c1 and 0x0F) shl 4) or (c2 ushr 2)
                out[outLen++] = b1.toByte()
                if (c3 >= 0) {
                    val b2 = ((c2 and 0x03) shl 6) or c3
                    out[outLen++] = b2.toByte()
                }
            }
            i += 4
        }
        return out.copyOf(outLen)
    }

    private fun base64CharValue(ch: Char): Int = when (ch) {
        in 'A'..'Z' -> ch - 'A'
        in 'a'..'z' -> ch - 'a' + 26
        in '0'..'9' -> ch - '0' + 52
        '+' -> 62
        '/' -> 63
        else -> -1
    }
}
