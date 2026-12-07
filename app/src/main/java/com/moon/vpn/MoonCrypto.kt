package com.moon.vpn

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

sealed interface MoonDecodeResult {
    data class Success(val jsonPayload: String, val isLocked: Boolean) : MoonDecodeResult
    data object PasswordRequired : MoonDecodeResult
    data object WrongPassword : MoonDecodeResult
    data object Invalid : MoonDecodeResult
}

/**
 * Pure-JVM / Android API 23+ cryptographic codec for `moon://` configuration payloads.
 * Uses AES-256-GCM authenticated encryption with PBKDF2-HMAC-SHA256 key derivation
 * and GZIP compression, encoded as URL-safe Base64 without padding.
 */
object MoonCrypto {
    const val MOON_URI_PREFIX = "moon://"

    private val MAGIC = byteArrayOf(0x4D, 0x4E, 0x30, 0x32) // "MN02"
    private const val FLAG_LOCKED = 0x01
    private const val FLAG_PASSWORD = 0x02
    private const val FLAG_ENCRYPTED = 0x04

    private const val SALT_LEN = 16
    private const val IV_LEN = 12
    private const val GCM_TAG_BITS = 128
    private const val PBKDF2_ITERATIONS_APP = 4_096
    private const val PBKDF2_ITERATIONS_PASSWORD = 30_000

    // App-domain key material used for passwordless locked moon:// exports so any
    // By Moon VPN client can import and connect while preventing plaintext inspection.
    private val APP_DOMAIN_SECRET = byteArrayOf(
        0x42, 0x79, 0x4D, 0x6F, 0x6F, 0x6E, 0x56, 0x50,
        0x4E, 0x2D, 0x4C, 0x6F, 0x63, 0x6B, 0x2D, 0x32,
        0x30, 0x32, 0x36, 0x2D, 0x4B, 0x65, 0x79, 0x21,
        0x7F, 0x19, 0x5A, 0xC3.toByte(), 0x8E.toByte(), 0x41, 0x6D, 0x09
    )

    private val secureRandom = SecureRandom()

    fun encodeMoonUri(
        jsonPayload: String,
        locked: Boolean,
        password: String? = null
    ): String {
        val compressed = gzipCompress(jsonPayload.toByteArray(Charsets.UTF_8))
        val cleanPassword = password?.trim()?.takeIf { it.isNotEmpty() }

        return if (!locked && cleanPassword == null) {
            val out = ByteArrayOutputStream(MAGIC.size + 1 + compressed.size)
            out.write(MAGIC)
            out.write(0)
            out.write(compressed)
            "$MOON_URI_PREFIX${encodeBase64Url(out.toByteArray())}"
        } else {
            val hasPassword = cleanPassword != null
            var flags = FLAG_ENCRYPTED
            if (locked) flags = flags or FLAG_LOCKED
            if (hasPassword) flags = flags or FLAG_PASSWORD

            val salt = ByteArray(SALT_LEN).also { secureRandom.nextBytes(it) }
            val iv = ByteArray(IV_LEN).also { secureRandom.nextBytes(it) }

            val header = ByteArrayOutputStream(MAGIC.size + 1 + SALT_LEN + IV_LEN).apply {
                write(MAGIC)
                write(flags)
                write(salt)
                write(iv)
            }.toByteArray()

            val keyBytes = if (cleanPassword != null) {
                pbkdf2HmacSha256(
                    password = cleanPassword.toByteArray(Charsets.UTF_8),
                    salt = salt,
                    iterations = PBKDF2_ITERATIONS_PASSWORD,
                    keyLenBytes = 32
                )
            } else {
                pbkdf2HmacSha256(
                    password = APP_DOMAIN_SECRET,
                    salt = salt,
                    iterations = PBKDF2_ITERATIONS_APP,
                    keyLenBytes = 32
                )
            }

            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(keyBytes, "AES"),
                GCMParameterSpec(GCM_TAG_BITS, iv)
            )
            cipher.updateAAD(header)
            val cipherText = cipher.doFinal(compressed)

            val full = ByteArray(header.size + cipherText.size)
            System.arraycopy(header, 0, full, 0, header.size)
            System.arraycopy(cipherText, 0, full, header.size, cipherText.size)
            "$MOON_URI_PREFIX${encodeBase64Url(full)}"
        }
    }

    fun decodeMoonUri(rawUri: String, password: String? = null): MoonDecodeResult {
        val trimmed = rawUri.trim()
        if (!trimmed.startsWith(MOON_URI_PREFIX, ignoreCase = true)) {
            return MoonDecodeResult.Invalid
        }
        val body = trimmed.substring(MOON_URI_PREFIX.length)
            .trim()
            .substringBefore('#')
            .substringBefore('?')
            .trim()
        if (body.isEmpty()) return MoonDecodeResult.Invalid

        val rawBytes = ConfigParser.decodeBase64(body) ?: return MoonDecodeResult.Invalid
        if (rawBytes.size < MAGIC.size + 2) return MoonDecodeResult.Invalid
        for (i in MAGIC.indices) {
            if (rawBytes[i] != MAGIC[i]) return MoonDecodeResult.Invalid
        }

        val flags = rawBytes[4].toInt() and 0xFF
        val isLocked = (flags and FLAG_LOCKED) != 0
        val hasPassword = (flags and FLAG_PASSWORD) != 0
        val isEncrypted = (flags and FLAG_ENCRYPTED) != 0

        if (!isEncrypted) {
            val compressed = rawBytes.copyOfRange(5, rawBytes.size)
            val json = gunzipToString(compressed) ?: return MoonDecodeResult.Invalid
            return MoonDecodeResult.Success(jsonPayload = json, isLocked = isLocked)
        }

        val headerSize = MAGIC.size + 1 + SALT_LEN + IV_LEN
        if (rawBytes.size <= headerSize + 16) return MoonDecodeResult.Invalid

        val header = rawBytes.copyOfRange(0, headerSize)
        val salt = rawBytes.copyOfRange(5, 5 + SALT_LEN)
        val iv = rawBytes.copyOfRange(5 + SALT_LEN, headerSize)
        val cipherText = rawBytes.copyOfRange(headerSize, rawBytes.size)

        val cleanPassword = password?.trim()?.takeIf { it.isNotEmpty() }
        if (hasPassword && cleanPassword == null) {
            return MoonDecodeResult.PasswordRequired
        }

        val keyBytes = if (hasPassword) {
            pbkdf2HmacSha256(
                password = cleanPassword!!.toByteArray(Charsets.UTF_8),
                salt = salt,
                iterations = PBKDF2_ITERATIONS_PASSWORD,
                keyLenBytes = 32
            )
        } else {
            pbkdf2HmacSha256(
                password = APP_DOMAIN_SECRET,
                salt = salt,
                iterations = PBKDF2_ITERATIONS_APP,
                keyLenBytes = 32
            )
        }

        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(keyBytes, "AES"),
                GCMParameterSpec(GCM_TAG_BITS, iv)
            )
            cipher.updateAAD(header)
            val plainCompressed = cipher.doFinal(cipherText)
            val json = gunzipToString(plainCompressed) ?: return MoonDecodeResult.Invalid
            MoonDecodeResult.Success(jsonPayload = json, isLocked = isLocked)
        } catch (_: AEADBadTagException) {
            if (hasPassword) MoonDecodeResult.WrongPassword else MoonDecodeResult.Invalid
        } catch (_: Throwable) {
            if (hasPassword) MoonDecodeResult.WrongPassword else MoonDecodeResult.Invalid
        }
    }

    /**
     * Pure Kotlin RFC 8018 PBKDF2-HMAC-SHA256 implementation so Android API 23-25
     * and JVM tests behave identically without relying on API 26+ SecretKeyFactory.
     */
    internal fun pbkdf2HmacSha256(
        password: ByteArray,
        salt: ByteArray,
        iterations: Int,
        keyLenBytes: Int
    ): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(password, "HmacSHA256"))
        val hashLen = mac.macLength
        val blockCount = (keyLenBytes + hashLen - 1) / hashLen
        val output = ByteArray(blockCount * hashLen)
        val blockIndexBuffer = ByteBuffer.allocate(4)

        var offset = 0
        for (block in 1..blockCount) {
            blockIndexBuffer.clear()
            blockIndexBuffer.putInt(block)
            mac.reset()
            mac.update(salt)
            mac.update(blockIndexBuffer.array())
            var u = mac.doFinal()
            val t = u.copyOf()

            for (iter in 2..iterations) {
                mac.reset()
                u = mac.doFinal(u)
                for (j in t.indices) {
                    t[j] = (t[j].toInt() xor u[j].toInt()).toByte()
                }
            }
            System.arraycopy(t, 0, output, offset, hashLen)
            offset += hashLen
        }
        return output.copyOf(keyLenBytes)
    }

    private fun gzipCompress(data: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        GZIPOutputStream(out).use { gzip ->
            gzip.write(data)
        }
        return out.toByteArray()
    }

    private fun gunzipToString(compressed: ByteArray): String? {
        return runCatching {
            GZIPInputStream(ByteArrayInputStream(compressed)).use { gzip ->
                String(gzip.readBytes(), Charsets.UTF_8)
            }
        }.getOrNull()
    }

    fun encodeBase64Url(input: ByteArray): String {
        return ConfigParser.encodeBase64(input)
            .replace('+', '-')
            .replace('/', '_')
            .trimEnd('=')
    }
}
