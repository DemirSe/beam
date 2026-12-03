package com.beam.android.storage

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import java.security.InvalidKeyException
import java.security.KeyStore
import javax.crypto.BadPaddingException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Android Keystore AES-256-GCM helper (key alias `beam_profiles_v1`). */
internal object ProfileCrypto {
    private const val ALIAS = "beam_profiles_v1"
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val GCM_TAG_BITS = 128
    private const val IV_BYTES = 12

    private val keyLock = Any()

    /**
     * Cached Keystore handle to avoid a `keystore2` Binder IPC on every read/write.
     * Cleared and reloaded on any key/tag error so cross-process re-keying stays safe.
     */
    @Volatile
    private var cachedKey: SecretKey? = null

    // Only delete the Keystore alias when Android explicitly reports permanent
    // key invalidation on a freshly loaded key. Transient KeyStoreException /
    // TEE hiccups must rethrow without wiping the key.
    private fun isPermanentlyInvalidated(e: Exception): Boolean =
        e is KeyPermanentlyInvalidatedException

    private fun invalidateCache() {
        synchronized(keyLock) { cachedKey = null }
    }

    private fun deleteAlias() {
        invalidateCache()
        runCatching {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            ks.deleteEntry(ALIAS)
        }
    }

    private fun generateKeyLocked(): SecretKey {
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        gen.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return gen.generateKey().also { cachedKey = it }
    }

    /** Returns `(key, fromCache)`. */
    private fun key(forceReload: Boolean = false): Pair<SecretKey, Boolean> {
        if (!forceReload) {
            cachedKey?.let { return it to true }
        }
        return synchronized(keyLock) {
            if (!forceReload) {
                cachedKey?.let { return@synchronized it to true }
            }
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            try {
                (ks.getEntry(ALIAS, null) as? KeyStore.SecretKeyEntry)?.let {
                    cachedKey = it.secretKey
                    return@synchronized it.secretKey to false
                }
            } catch (e: Exception) {
                if (!isPermanentlyInvalidated(e)) throw e
                cachedKey = null
                runCatching { ks.deleteEntry(ALIAS) }
            }
            generateKeyLocked() to false
        }
    }

    private fun doEncrypt(secretKey: SecretKey, plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        // Android Keystore enforces randomized encryption by default and
        // rejects a caller-provided encryption IV, so ask the cipher for one.
        cipher.init(Cipher.ENCRYPT_MODE, secretKey)
        val iv = cipher.iv
        check(iv.size == IV_BYTES) { "unexpected IV length" }
        return iv + cipher.doFinal(plain)
    }

    private fun doDecrypt(secretKey: SecretKey, blob: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        val spec = GCMParameterSpec(GCM_TAG_BITS, blob, 0, IV_BYTES)
        cipher.init(Cipher.DECRYPT_MODE, secretKey, spec)
        return cipher.doFinal(blob, IV_BYTES, blob.size - IV_BYTES)
    }

    fun encrypt(plain: ByteArray): ByteArray {
        val (secretKey, fromCache) = key(forceReload = false)
        return try {
            doEncrypt(secretKey, plain)
        } catch (e: Exception) {
            // Check fromCache BEFORE deleting the alias: if another process
            // already rotated beam_profiles_v1, a stale cached handle must
            // reload instead of deleting the new valid key.
            if (fromCache && (e is InvalidKeyException || isPermanentlyInvalidated(e))) {
                invalidateCache()
                val (freshKey, _) = key(forceReload = true)
                try {
                    doEncrypt(freshKey, plain)
                } catch (retryError: Exception) {
                    if (!isPermanentlyInvalidated(retryError)) throw retryError
                    deleteAlias()
                    doEncrypt(synchronized(keyLock) { generateKeyLocked() }, plain)
                }
            } else if (isPermanentlyInvalidated(e)) {
                deleteAlias()
                doEncrypt(synchronized(keyLock) { generateKeyLocked() }, plain)
            } else {
                throw e
            }
        }
    }

    fun decrypt(blob: ByteArray): ByteArray {
        require(blob.size >= IV_BYTES + GCM_TAG_BITS / 8) { "ciphertext too short" }
        val (secretKey, fromCache) = key(forceReload = false)
        return try {
            doDecrypt(secretKey, blob)
        } catch (e: Exception) {
            // Include BadPaddingException (AEADBadTagException) when using a
            // cached key: if another process rotated the key and re-encrypted
            // profiles.enc, reloading the fresh key avoids false corruption.
            if (fromCache && (
                    e is InvalidKeyException ||
                        isPermanentlyInvalidated(e) ||
                        e is BadPaddingException
                    )
            ) {
                invalidateCache()
                val (freshKey, _) = key(forceReload = true)
                try {
                    doDecrypt(freshKey, blob)
                } catch (retryError: Exception) {
                    if (isPermanentlyInvalidated(retryError)) deleteAlias()
                    throw retryError
                }
            } else {
                if (isPermanentlyInvalidated(e)) deleteAlias()
                throw e
            }
        }
    }
}
