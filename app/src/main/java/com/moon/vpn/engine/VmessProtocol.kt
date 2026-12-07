package com.moon.vpn.engine

import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.zip.CRC32
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Pure-Kotlin VMess AEAD protocol implementation (AES-128-GCM + SHAKE128 chunk masking + KDF).
 */
object VmessProtocol {
    const val CMD_TCP: Byte = 0x01
    const val CMD_UDP: Byte = 0x02

    const val ATYP_IPV4: Byte = 0x01
    const val ATYP_DOMAIN: Byte = 0x02
    const val ATYP_IPV6: Byte = 0x03

    private const val KDF_SALT_VMESS_AEAD_KDF = "VMess AEAD KDF"
    private const val KDF_SALT_AUTH_ID_KEY = "AES Auth ID Encryption"
    private const val KDF_SALT_HEADER_LEN_KEY = "VMess Header AEAD Key_Length"
    private const val KDF_SALT_HEADER_LEN_IV = "VMess Header AEAD Nonce_Length"
    private const val KDF_SALT_HEADER_KEY = "VMess Header AEAD Key"
    private const val KDF_SALT_HEADER_IV = "VMess Header AEAD Nonce"
    private const val KDF_SALT_RESP_LEN_KEY = "AEAD Resp Header Len Key"
    private const val KDF_SALT_RESP_LEN_IV = "AEAD Resp Header Len IV"
    private const val KDF_SALT_RESP_KEY = "AEAD Resp Header Key"
    private const val KDF_SALT_RESP_IV = "AEAD Resp Header IV"

    private const val UUID_MAGIC_SUFFIX = "c48619fe-8f02-49e0-b9e9-edf763e17e21"

    fun computeCmdKey(uuidStr: String): ByteArray {
        val uuidBytes = VlessProtocol.uuidToBytes(uuidStr)
        val md5 = MessageDigest.getInstance("MD5")
        md5.update(uuidBytes)
        md5.update(UUID_MAGIC_SUFFIX.toByteArray(Charsets.US_ASCII))
        return md5.digest()
    }

    private interface HashLike {
        val blockSize: Int
        fun digest(input: ByteArray): ByteArray
    }

    private class Sha256Hash : HashLike {
        override val blockSize: Int = 64
        override fun digest(input: ByteArray): ByteArray {
            return MessageDigest.getInstance("SHA-256").digest(input)
        }
    }

    private class HmacLike(
        private val inner: HashLike,
        rawKey: ByteArray
    ) : HashLike {
        override val blockSize: Int = inner.blockSize
        private val keyBlock: ByteArray = ByteArray(blockSize).also { blk ->
            val k = if (rawKey.size > blockSize) inner.digest(rawKey) else rawKey
            System.arraycopy(k, 0, blk, 0, k.size)
        }

        override fun digest(input: ByteArray): ByteArray {
            val ipad = ByteArray(blockSize)
            val opad = ByteArray(blockSize)
            for (i in 0 until blockSize) {
                ipad[i] = (keyBlock[i].toInt() xor 0x36).toByte()
                opad[i] = (keyBlock[i].toInt() xor 0x5C).toByte()
            }
            val innerMsg = ByteArray(blockSize + input.size)
            System.arraycopy(ipad, 0, innerMsg, 0, blockSize)
            System.arraycopy(input, 0, innerMsg, blockSize, input.size)
            val innerHash = inner.digest(innerMsg)

            val outerMsg = ByteArray(blockSize + innerHash.size)
            System.arraycopy(opad, 0, outerMsg, 0, blockSize)
            System.arraycopy(innerHash, 0, outerMsg, blockSize, innerHash.size)
            return inner.digest(outerMsg)
        }
    }

    fun kdf(key: ByteArray, vararg path: String): ByteArray {
        var current: HashLike = HmacLike(Sha256Hash(), KDF_SALT_VMESS_AEAD_KDF.toByteArray(Charsets.UTF_8))
        for (segment in path) {
            current = HmacLike(current, segment.toByteArray(Charsets.UTF_8))
        }
        return current.digest(key)
    }

    fun kdf16(key: ByteArray, vararg path: String): ByteArray = kdf(key, *path).copyOf(16)

    fun kdf12(key: ByteArray, vararg path: String): ByteArray = kdf(key, *path).copyOf(12)

    fun createAuthId(cmdKey: ByteArray, timestampSeconds: Long, random4: ByteArray): ByteArray {
        val plain = ByteArray(16)
        var t = timestampSeconds
        for (i in 7 downTo 0) {
            plain[i] = (t and 0xFFL).toByte()
            t = t ushr 8
        }
        System.arraycopy(random4, 0, plain, 8, 4)
        val crc = CRC32().apply { update(plain, 0, 12) }.value
        plain[12] = ((crc ushr 24) and 0xFFL).toByte()
        plain[13] = ((crc ushr 16) and 0xFFL).toByte()
        plain[14] = ((crc ushr 8) and 0xFFL).toByte()
        plain[15] = (crc and 0xFFL).toByte()

        val authKey = kdf16(cmdKey, KDF_SALT_AUTH_ID_KEY)
        val cipher = Cipher.getInstance("AES/ECB/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(authKey, "AES"))
        return cipher.doFinal(plain)
    }

    fun fnv1a32(data: ByteArray): Long {
        var hash = 0x811c9dc5L
        for (b in data) {
            hash = hash xor (b.toInt() and 0xFF).toLong()
            hash = (hash * 0x01000193L) and 0xFFFFFFFFL
        }
        return hash
    }

    fun aesGcmEncrypt(key16: ByteArray, iv12: ByteArray, plaintext: ByteArray, aad: ByteArray = ByteArray(0)): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key16, "AES"), GCMParameterSpec(128, iv12))
        if (aad.isNotEmpty()) cipher.updateAAD(aad)
        return cipher.doFinal(plaintext)
    }

    fun aesGcmDecrypt(key16: ByteArray, iv12: ByteArray, ciphertext: ByteArray, aad: ByteArray = ByteArray(0)): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key16, "AES"), GCMParameterSpec(128, iv12))
        if (aad.isNotEmpty()) cipher.updateAAD(aad)
        return cipher.doFinal(ciphertext)
    }

    fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    fun buildAeadRequestHeader(
        cmdKey: ByteArray,
        bodyKey: ByteArray,
        bodyIv: ByteArray,
        responseHeaderByte: Byte,
        command: Byte,
        dstAddress: ByteArray,
        dstPort: Int,
        random: SecureRandom = SecureRandom()
    ): ByteArray {
        val paddingLen = random.nextInt(16)
        val padding = ByteArray(paddingLen).also { random.nextBytes(it) }
        val atyp = if (dstAddress.size == 16) ATYP_IPV6 else ATYP_IPV4

        val rawHeader = ByteArrayOutputStream().apply {
            write(0x01) // Version = 1
            write(bodyIv) // 16 bytes
            write(bodyKey) // 16 bytes
            write(responseHeaderByte.toInt() and 0xFF)
            write(0x05) // Option: StandardFormat (0x01) | ChunkMasking (0x04)
            write(((paddingLen shl 4) or 0x03) and 0xFF) // P + Sec(AES-128-GCM = 3)
            write(0x00) // Reserved
            write(command.toInt() and 0xFF)
            write((dstPort ushr 8) and 0xFF)
            write(dstPort and 0xFF)
            write(atyp.toInt() and 0xFF)
            write(dstAddress)
            write(padding)
        }.toByteArray()

        val checksum = fnv1a32(rawHeader)
        val headerWithChecksum = ByteArray(rawHeader.size + 4)
        System.arraycopy(rawHeader, 0, headerWithChecksum, 0, rawHeader.size)
        headerWithChecksum[rawHeader.size] = ((checksum ushr 24) and 0xFFL).toByte()
        headerWithChecksum[rawHeader.size + 1] = ((checksum ushr 16) and 0xFFL).toByte()
        headerWithChecksum[rawHeader.size + 2] = ((checksum ushr 8) and 0xFFL).toByte()
        headerWithChecksum[rawHeader.size + 3] = (checksum and 0xFFL).toByte()

        val rand4 = ByteArray(4).also { random.nextBytes(it) }
        val authId = createAuthId(cmdKey, System.currentTimeMillis() / 1000L, rand4)
        val nonce = ByteArray(8).also { random.nextBytes(it) }

        val authIdStr = String(authId, Charsets.ISO_8859_1)
        val nonceStr = String(nonce, Charsets.ISO_8859_1)
        // Use raw byte path via custom kdfBytes helper so arbitrary byte arrays are never mangled by UTF-8
        val lenKey = kdfBytes16(cmdKey, KDF_SALT_HEADER_LEN_KEY.toByteArray(Charsets.UTF_8), authId, nonce)
        val lenIv = kdfBytes12(cmdKey, KDF_SALT_HEADER_LEN_IV.toByteArray(Charsets.UTF_8), authId, nonce)
        val lenPlain = byteArrayOf(
            ((headerWithChecksum.size ushr 8) and 0xFF).toByte(),
            (headerWithChecksum.size and 0xFF).toByte()
        )
        val encLen = aesGcmEncrypt(lenKey, lenIv, lenPlain, authId)

        val payloadKey = kdfBytes16(cmdKey, KDF_SALT_HEADER_KEY.toByteArray(Charsets.UTF_8), authId, nonce)
        val payloadIv = kdfBytes12(cmdKey, KDF_SALT_HEADER_IV.toByteArray(Charsets.UTF_8), authId, nonce)
        val encPayload = aesGcmEncrypt(payloadKey, payloadIv, headerWithChecksum, authId)

        // Silence unused warnings if any
        authIdStr.length
        nonceStr.length

        return ByteArrayOutputStream(16 + encLen.size + 8 + encPayload.size).apply {
            write(authId)
            write(encLen)
            write(nonce)
            write(encPayload)
        }.toByteArray()
    }

    fun kdfBytes(key: ByteArray, vararg path: ByteArray): ByteArray {
        var current: HashLike = HmacLike(Sha256Hash(), KDF_SALT_VMESS_AEAD_KDF.toByteArray(Charsets.UTF_8))
        for (segment in path) {
            current = HmacLike(current, segment)
        }
        return current.digest(key)
    }

    fun kdfBytes16(key: ByteArray, vararg path: ByteArray): ByteArray = kdfBytes(key, *path).copyOf(16)
    fun kdfBytes12(key: ByteArray, vararg path: ByteArray): ByteArray = kdfBytes(key, *path).copyOf(12)

    fun decryptResponseLength(respKey16: ByteArray, respIv16: ByteArray, encLen18: ByteArray): Int {
        val lenKey = kdfBytes16(respKey16, KDF_SALT_RESP_LEN_KEY.toByteArray(Charsets.UTF_8))
        val lenIv = kdfBytes12(respIv16, KDF_SALT_RESP_LEN_IV.toByteArray(Charsets.UTF_8))
        val plain = aesGcmDecrypt(lenKey, lenIv, encLen18)
        if (plain.size != 2) throw IOException("Invalid VMess response header length")
        return ((plain[0].toInt() and 0xFF) shl 8) or (plain[1].toInt() and 0xFF)
    }

    fun decryptResponseHeader(respKey16: ByteArray, respIv16: ByteArray, encPayload: ByteArray): ByteArray {
        val key = kdfBytes16(respKey16, KDF_SALT_RESP_KEY.toByteArray(Charsets.UTF_8))
        val iv = kdfBytes12(respIv16, KDF_SALT_RESP_IV.toByteArray(Charsets.UTF_8))
        return aesGcmDecrypt(key, iv, encPayload)
    }
}

/**
 * Pure-Kotlin SHAKE128 XOF stream used for VMess AEAD chunk length masking.
 */
class Shake128Stream(seed: ByteArray) {
    private val state = LongArray(25)
    private val block = ByteArray(RATE)
    private var offset = RATE

    init {
        absorb(seed)
        squeezeBlock()
    }

    fun nextUint16(): Int {
        val b0 = nextByte()
        val b1 = nextByte()
        return (b0 shl 8) or b1
    }

    private fun nextByte(): Int {
        if (offset >= RATE) {
            squeezeBlock()
        }
        return block[offset++].toInt() and 0xFF
    }

    private fun absorb(input: ByteArray) {
        val padded = ByteArray(((input.size + 1) + RATE - 1) / RATE * RATE)
        System.arraycopy(input, 0, padded, 0, input.size)
        padded[input.size] = 0x1F.toByte()
        padded[padded.size - 1] = (padded[padded.size - 1].toInt() or 0x80).toByte()

        var pos = 0
        while (pos < padded.size) {
            for (i in 0 until RATE / 8) {
                var lane = 0L
                for (b in 0 until 8) {
                    lane = lane or ((padded[pos + i * 8 + b].toLong() and 0xFFL) shl (b * 8))
                }
                state[i] = state[i] xor lane
            }
            keccakF1600(state)
            pos += RATE
        }
        offset = RATE
    }

    private fun squeezeBlock() {
        for (i in 0 until RATE / 8) {
            val lane = state[i]
            for (b in 0 until 8) {
                block[i * 8 + b] = ((lane ushr (b * 8)) and 0xFFL).toByte()
            }
        }
        keccakF1600(state)
        offset = 0
    }

    companion object {
        private const val RATE = 168

        private val RC = longArrayOf(
            0x0000000000000001L, 0x0000000000008082L, -0x7fffffffffff7f76L, -0x7fffffff7fff8000L,
            0x000000000000808bL, 0x0000000080000001L, -0x7fffffff7fff7f7fL, -0x7fffffffffff7ff7L,
            0x000000000000008aL, 0x0000000000000088L, 0x0000000080008009L, 0x000000008000000aL,
            0x000000008000808bL, -0x7fffffffffffff75L, -0x7fffffffffff7f77L, -0x7fffffffffff7ffdL,
            -0x7fffffffffff7ffeL, -0x7fffffffffffff80L, 0x000000000000800aL, -0x7fffffff7ffffff6L,
            -0x7fffffff7fff7f7fL, -0x7fffffffffff7f80L, 0x0000000080000001L, -0x7fffffff7fff7ff8L
        )

        private val ROT = intArrayOf(
            0, 1, 62, 28, 27,
            36, 44, 6, 55, 20,
            3, 10, 43, 25, 39,
            41, 45, 15, 21, 8,
            18, 2, 61, 56, 14
        )

        private val PI = intArrayOf(
            0, 10, 20, 5, 15,
            16, 1, 11, 21, 6,
            7, 17, 2, 12, 22,
            23, 8, 18, 3, 13,
            14, 24, 9, 19, 4
        )

        private fun rotl64(x: Long, n: Int): Long = if (n == 0) x else (x shl n) or (x ushr (64 - n))

        private fun keccakF1600(a: LongArray) {
            val c = LongArray(5)
            val d = LongArray(5)
            val b = LongArray(25)
            for (round in 0 until 24) {
                for (x in 0 until 5) {
                    c[x] = a[x] xor a[x + 5] xor a[x + 10] xor a[x + 15] xor a[x + 20]
                }
                for (x in 0 until 5) {
                    d[x] = c[(x + 4) % 5] xor rotl64(c[(x + 1) % 5], 1)
                }
                for (i in 0 until 25) {
                    a[i] = a[i] xor d[i % 5]
                }
                for (i in 0 until 25) {
                    b[PI[i]] = rotl64(a[i], ROT[i])
                }
                for (y in 0 until 25 step 5) {
                    for (x in 0 until 5) {
                        a[y + x] = b[y + x] xor ((b[y + (x + 1) % 5].inv()) and b[y + (x + 2) % 5])
                    }
                }
                a[0] = a[0] xor RC[round]
            }
        }
    }
}

class VmessStreamClient(
    private val delegate: TunnelStreamClient,
    uuidStr: String,
    private val command: Byte,
    private val dstAddress: ByteArray,
    private val dstPort: Int
) : TunnelStreamClient {

    private val random = SecureRandom()
    private val cmdKey = VmessProtocol.computeCmdKey(uuidStr)
    private val bodyKey = ByteArray(16).also { random.nextBytes(it) }
    private val bodyIv = ByteArray(16).also { random.nextBytes(it) }
    private val responseHeaderByte = (random.nextInt(256)).toByte()

    private val respKey16 = VmessProtocol.sha256(bodyKey).copyOf(16)
    private val respIv16 = VmessProtocol.sha256(bodyIv).copyOf(16)

    private val writeMask = Shake128Stream(bodyIv)
    private val readMask = Shake128Stream(respIv16)
    private var writeCount = 0
    private var readCount = 0

    private val writeLock = Any()
    private var headerSent = false
    private var responseHeaderParsed = false
    private val inboundBuf = ByteArrayOutputStream()
    private var inboundPos = 0

    fun ensureHeaderSent() {
        synchronized(writeLock) {
            if (!headerSent) {
                headerSent = true
                val header = VmessProtocol.buildAeadRequestHeader(
                    cmdKey = cmdKey,
                    bodyKey = bodyKey,
                    bodyIv = bodyIv,
                    responseHeaderByte = responseHeaderByte,
                    command = command,
                    dstAddress = dstAddress,
                    dstPort = dstPort,
                    random = random
                )
                delegate.sendBinary(header)
            }
        }
    }

    override fun sendBinary(data: ByteArray, offset: Int, length: Int) {
        synchronized(writeLock) {
            if (!headerSent) {
                headerSent = true
                val header = VmessProtocol.buildAeadRequestHeader(
                    cmdKey = cmdKey,
                    bodyKey = bodyKey,
                    bodyIv = bodyIv,
                    responseHeaderByte = responseHeaderByte,
                    command = command,
                    dstAddress = dstAddress,
                    dstPort = dstPort,
                    random = random
                )
                delegate.sendBinary(header)
            }
            var pos = offset
            val end = offset + length
            while (pos < end) {
                val chunkLen = (end - pos).coerceAtMost(16 * 1024)
                val slice = data.copyOfRange(pos, pos + chunkLen)
                val nonce = buildChunkNonce(writeCount++, bodyIv)
                val encrypted = VmessProtocol.aesGcmEncrypt(bodyKey, nonce, slice)
                val mask = writeMask.nextUint16()
                val maskedLen = encrypted.size xor mask
                val packet = ByteArray(2 + encrypted.size)
                packet[0] = ((maskedLen ushr 8) and 0xFF).toByte()
                packet[1] = (maskedLen and 0xFF).toByte()
                System.arraycopy(encrypted, 0, packet, 2, encrypted.size)
                delegate.sendBinary(packet)
                pos += chunkLen
            }
        }
    }

    override fun readBinary(): ByteArray? {
        if (!responseHeaderParsed) {
            val encLen = readExactBytes(18) ?: return null
            val respHeaderLen = VmessProtocol.decryptResponseLength(respKey16, respIv16, encLen)
            val encPayload = readExactBytes(respHeaderLen + 16) ?: return null
            val header = VmessProtocol.decryptResponseHeader(respKey16, respIv16, encPayload)
            if (header.isEmpty() || header[0] != responseHeaderByte) {
                throw IOException("VMess response header mismatch")
            }
            responseHeaderParsed = true
        }

        while (true) {
            val lenBytes = readExactBytes(2) ?: return null
            val maskedLen = ((lenBytes[0].toInt() and 0xFF) shl 8) or (lenBytes[1].toInt() and 0xFF)
            val mask = readMask.nextUint16()
            val chunkLen = maskedLen xor mask
            if (chunkLen < 16 || chunkLen > 65536) {
                throw IOException("Invalid VMess AEAD chunk length: $chunkLen")
            }
            val encrypted = readExactBytes(chunkLen) ?: throw EOFException("Unexpected EOF in VMess chunk")
            val nonce = buildChunkNonce(readCount++, respIv16)
            val plain = VmessProtocol.aesGcmDecrypt(respKey16, nonce, encrypted)
            if (plain.isEmpty()) {
                return null // VMess EOF chunk
            }
            return plain
        }
    }

    private fun readExactBytes(needed: Int): ByteArray? {
        while (inboundBuf.size() - inboundPos < needed) {
            val next = delegate.readBinary() ?: return null
            if (next.isNotEmpty()) {
                inboundBuf.write(next)
            }
        }
        val all = inboundBuf.toByteArray()
        val result = all.copyOfRange(inboundPos, inboundPos + needed)
        inboundPos += needed
        if (inboundPos >= all.size) {
            inboundBuf.reset()
            inboundPos = 0
        } else if (inboundPos > 32 * 1024) {
            val remaining = all.copyOfRange(inboundPos, all.size)
            inboundBuf.reset()
            inboundBuf.write(remaining)
            inboundPos = 0
        }
        return result
    }

    private fun buildChunkNonce(count: Int, iv16: ByteArray): ByteArray {
        val nonce = ByteArray(12)
        nonce[0] = ((count ushr 8) and 0xFF).toByte()
        nonce[1] = (count and 0xFF).toByte()
        System.arraycopy(iv16, 2, nonce, 2, 10)
        return nonce
    }

    override fun close() {
        delegate.close()
    }
}
