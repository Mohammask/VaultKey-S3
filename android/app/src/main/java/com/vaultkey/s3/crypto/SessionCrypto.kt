package com.vaultkey.s3.crypto

import com.vaultkey.s3.protocol.ProtocolConstants
import com.google.crypto.tink.subtle.X25519
import java.io.Closeable
import java.security.GeneralSecurityException
import java.security.SecureRandom
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Cryptographic primitives for PROTOCOL.md Section 3.1:
 * - Ephemeral X25519 key agreement (via Apache-2.0 Tink X25519, compatible with Android API 24+)
 * - RFC 5869 HKDF-SHA256 deriving K_c2d (32B) and K_d2c (32B)
 * - AES-256-GCM with 12-byte directional nonces: prefix (4B) || msg_counter (8B LE)
 */
object CryptoPrimitives {
    private val secureRandom = SecureRandom()

    fun randomBytes(size: Int): ByteArray = ByteArray(size).also { secureRandom.nextBytes(it) }

    fun generateX25519KeyPair(): Pair<ByteArray, ByteArray> {
        val priv = X25519.generatePrivateKey()
        val pub = X25519.publicFromPrivate(priv)
        return priv to pub
    }

    fun computeX25519SharedSecret(privateKey: ByteArray, peerPublicKey: ByteArray): ByteArray {
        require(privateKey.size == ProtocolConstants.X25519_KEY_SIZE) { "Invalid X25519 private key length" }
        require(peerPublicKey.size == ProtocolConstants.X25519_KEY_SIZE) { "Invalid X25519 public key length" }
        return X25519.computeSharedSecret(privateKey, peerPublicKey)
    }

    /**
     * RFC 5869 HKDF-SHA256.
     */
    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, outputLength: Int): ByteArray {
        require(outputLength in 1..(255 * 32)) { "Invalid HKDF output length: $outputLength" }
        val actualSalt = if (salt.isEmpty()) ByteArray(32) else salt
        val prk = hmacSha256(actualSalt, ikm)
        val okm = ByteArray(outputLength)
        var t = ByteArray(0)
        var offset = 0
        var counter = 1
        try {
            while (offset < outputLength) {
                val mac = Mac.getInstance("HmacSHA256")
                mac.init(SecretKeySpec(prk, "HmacSHA256"))
                mac.update(t)
                mac.update(info)
                mac.update(counter.toByte())
                t = mac.doFinal()
                val toCopy = minOf(t.size, outputLength - offset)
                System.arraycopy(t, 0, okm, offset, toCopy)
                offset += toCopy
                counter++
            }
            return okm
        } finally {
            zeroize(prk)
            zeroize(t)
        }
    }

    fun deriveSessionKeys(
        sharedSecret: ByteArray,
        clientNonce: ByteArray,
        deviceNonce: ByteArray
    ): Pair<ByteArray, ByteArray> {
        require(clientNonce.size == ProtocolConstants.NONCE_RANDOM_SIZE)
        require(deviceNonce.size == ProtocolConstants.NONCE_RANDOM_SIZE)
        val salt = ByteArray(ProtocolConstants.NONCE_RANDOM_SIZE * 2)
        System.arraycopy(clientNonce, 0, salt, 0, ProtocolConstants.NONCE_RANDOM_SIZE)
        System.arraycopy(
            deviceNonce,
            0,
            salt,
            ProtocolConstants.NONCE_RANDOM_SIZE,
            ProtocolConstants.NONCE_RANDOM_SIZE
        )
        val okm = hkdfSha256(
            ikm = sharedSecret,
            salt = salt,
            info = ProtocolConstants.HKDF_INFO,
            outputLength = ProtocolConstants.AES_KEY_SIZE * 2
        )
        try {
            val kC2D = okm.copyOfRange(0, ProtocolConstants.AES_KEY_SIZE)
            val kD2C = okm.copyOfRange(ProtocolConstants.AES_KEY_SIZE, ProtocolConstants.AES_KEY_SIZE * 2)
            return kC2D to kD2C
        } finally {
            zeroize(salt)
            zeroize(okm)
        }
    }

    fun buildNonce(directionPrefix: ByteArray, counter: Long): ByteArray {
        require(directionPrefix.size == 4) { "Direction prefix must be 4 bytes" }
        val nonce = ByteArray(ProtocolConstants.AES_GCM_NONCE_SIZE)
        System.arraycopy(directionPrefix, 0, nonce, 0, 4)
        // msg_counter (8B Little-Endian)
        for (i in 0 until 8) {
            nonce[4 + i] = ((counter ushr (i * 8)) and 0xFFL).toByte()
        }
        return nonce
    }

    fun aesGcmEncrypt(key: ByteArray, nonce: ByteArray, plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val spec = GCMParameterSpec(ProtocolConstants.AES_GCM_TAG_BITS, nonce)
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), spec)
        return cipher.doFinal(plaintext)
    }

    @Throws(GeneralSecurityException::class)
    fun aesGcmDecrypt(key: ByteArray, nonce: ByteArray, ciphertextWithTag: ByteArray): ByteArray {
        require(ciphertextWithTag.size >= ProtocolConstants.AES_GCM_TAG_BYTES) {
            "Ciphertext shorter than 16-byte GCM authentication tag"
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val spec = GCMParameterSpec(ProtocolConstants.AES_GCM_TAG_BITS, nonce)
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), spec)
        return cipher.doFinal(ciphertextWithTag)
    }

    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    fun zeroize(bytes: ByteArray?) {
        if (bytes != null) {
            Arrays.fill(bytes, 0.toByte())
        }
    }
}

/**
 * Android client-side session crypto state. Strictly increments directional counters and zeroizes
 * all ephemeral key material on [close].
 */
class ClientSessionCrypto : Closeable {
    private var clientPrivateKey: ByteArray? = null
    var clientPublicKey: ByteArray? = null
        private set
    var clientNonce: ByteArray? = null
        private set

    private var keyC2D: ByteArray? = null
    private var keyD2C: ByteArray? = null
    private var txCounter: Long = 0L
    private var rxCounter: Long = 0L

    val isEstablished: Boolean
        get() = keyC2D != null && keyD2C != null

    /**
     * Generates fresh ephemeral X25519 keypair and 16-byte client nonce for CMD_HELLO.
     * Returns (C_pub, client_nonce).
     */
    fun beginHandshake(): Pair<ByteArray, ByteArray> {
        close()
        val (priv, pub) = CryptoPrimitives.generateX25519KeyPair()
        val nonce = CryptoPrimitives.randomBytes(ProtocolConstants.NONCE_RANDOM_SIZE)
        clientPrivateKey = priv
        clientPublicKey = pub
        clientNonce = nonce
        return pub.copyOf() to nonce.copyOf()
    }

    /**
     * Completes key agreement with ESP32's D_pub (32B) and device_nonce (16B).
     */
    fun completeHandshake(devicePublicKey: ByteArray, deviceNonce: ByteArray) {
        val priv = checkNotNull(clientPrivateKey) { "Handshake not initialized" }
        val cNonce = checkNotNull(clientNonce) { "Client nonce missing" }
        val shared = CryptoPrimitives.computeX25519SharedSecret(priv, devicePublicKey)
        try {
            val (c2d, d2c) = CryptoPrimitives.deriveSessionKeys(shared, cNonce, deviceNonce)
            keyC2D = c2d
            keyD2C = d2c
            txCounter = 0L
            rxCounter = 0L
        } finally {
            CryptoPrimitives.zeroize(shared)
            CryptoPrimitives.zeroize(priv)
            clientPrivateKey = null
        }
    }

    @Synchronized
    fun encryptOutgoing(plaintext: ByteArray): ByteArray {
        val key = checkNotNull(keyC2D) { "Session not established" }
        val nonce = CryptoPrimitives.buildNonce(ProtocolConstants.NONCE_PREFIX_C2D, txCounter)
        txCounter++
        return CryptoPrimitives.aesGcmEncrypt(key, nonce, plaintext)
    }

    @Synchronized
    fun decryptIncoming(ciphertextWithTag: ByteArray): ByteArray {
        val key = checkNotNull(keyD2C) { "Session not established" }
        val nonce = CryptoPrimitives.buildNonce(ProtocolConstants.NONCE_PREFIX_D2C, rxCounter)
        val plaintext = CryptoPrimitives.aesGcmDecrypt(key, nonce, ciphertextWithTag)
        rxCounter++
        return plaintext
    }

    @Synchronized
    override fun close() {
        CryptoPrimitives.zeroize(clientPrivateKey)
        CryptoPrimitives.zeroize(clientPublicKey)
        CryptoPrimitives.zeroize(clientNonce)
        CryptoPrimitives.zeroize(keyC2D)
        CryptoPrimitives.zeroize(keyD2C)
        clientPrivateKey = null
        clientPublicKey = null
        clientNonce = null
        keyC2D = null
        keyD2C = null
        txCounter = 0L
        rxCounter = 0L
    }
}

/**
 * Device-side responder mirror of [ClientSessionCrypto], used by debug simulators and
 * unit tests to verify 100% byte-level compatibility with PROTOCOL.md.
 */
class DeviceSessionCrypto : Closeable {
    private var keyC2D: ByteArray? = null
    private var keyD2C: ByteArray? = null
    private var rxCounter: Long = 0L
    private var txCounter: Long = 0L

    val isEstablished: Boolean
        get() = keyC2D != null && keyD2C != null

    /**
     * Accepts client's C_pub and client_nonce; returns (D_pub, device_nonce).
     */
    fun acceptHandshake(clientPublicKey: ByteArray, clientNonce: ByteArray): Pair<ByteArray, ByteArray> {
        close()
        val (dPriv, dPub) = CryptoPrimitives.generateX25519KeyPair()
        val dNonce = CryptoPrimitives.randomBytes(ProtocolConstants.NONCE_RANDOM_SIZE)
        val shared = CryptoPrimitives.computeX25519SharedSecret(dPriv, clientPublicKey)
        try {
            val (c2d, d2c) = CryptoPrimitives.deriveSessionKeys(shared, clientNonce, dNonce)
            keyC2D = c2d
            keyD2C = d2c
            rxCounter = 0L
            txCounter = 0L
            return dPub to dNonce
        } finally {
            CryptoPrimitives.zeroize(shared)
            CryptoPrimitives.zeroize(dPriv)
        }
    }

    @Synchronized
    fun decryptFromClient(ciphertextWithTag: ByteArray): ByteArray {
        val key = checkNotNull(keyC2D) { "Device session not established" }
        val nonce = CryptoPrimitives.buildNonce(ProtocolConstants.NONCE_PREFIX_C2D, rxCounter)
        val plaintext = CryptoPrimitives.aesGcmDecrypt(key, nonce, ciphertextWithTag)
        rxCounter++
        return plaintext
    }

    @Synchronized
    fun encryptToClient(plaintext: ByteArray): ByteArray {
        val key = checkNotNull(keyD2C) { "Device session not established" }
        val nonce = CryptoPrimitives.buildNonce(ProtocolConstants.NONCE_PREFIX_D2C, txCounter)
        txCounter++
        return CryptoPrimitives.aesGcmEncrypt(key, nonce, plaintext)
    }

    @Synchronized
    override fun close() {
        CryptoPrimitives.zeroize(keyC2D)
        CryptoPrimitives.zeroize(keyD2C)
        keyC2D = null
        keyD2C = null
        rxCounter = 0L
        txCounter = 0L
    }
}
