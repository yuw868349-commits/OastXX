package dev.oastxx.engine.slot

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * 32 字节身份种子。只生成一次，用 Android Keystore 里的 AES 密钥裹住再落盘。
 *
 * 种子丢了所有分身身份就变了，所以解密失败宁可报错，也不偷偷重新生成。
 */
internal object IdentitySeedStore {
    private const val PREFS = "oast_identity"
    private const val KEY_NAME = "seed_v1"
    private const val ALIAS = "oastxx.identity.seed.v1"
    private const val SEED_BYTES = 32

    @Volatile
    private var cached: ByteArray? = null

    @Synchronized
    fun seed(context: Context): ByteArray {
        cached?.let { return it.copyOf() }

        val prefs = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val key = loadOrCreateKey()
        val stored = prefs.getString(KEY_NAME, null)
        val value = if (stored != null) {
            decrypt(key, stored)
        } else {
            val fresh = ByteArray(SEED_BYTES)
            SecureRandom().nextBytes(fresh)
            val blob = encrypt(key, fresh)
            if (!prefs.edit().putString(KEY_NAME, blob).commit()) {
                throw IllegalStateException("身份种子写不进去")
            }
            fresh
        }
        cached = value.copyOf()
        return value
    }

    private fun loadOrCreateKey(): SecretKey {
        val keyStore = KeyStore.getInstance("AndroidKeyStore")
        keyStore.load(null)
        val existing = keyStore.getKey(ALIAS, null) as? SecretKey
        if (existing != null) return existing

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(
            ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        generator.init(spec)
        generator.generateKey()
        return keyStore.getKey(ALIAS, null) as? SecretKey
            ?: throw IllegalStateException("身份密钥没生成出来")
    }

    private fun encrypt(key: SecretKey, plain: ByteArray): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        val sealed = cipher.doFinal(plain)
        return Base64.encodeToString(iv, Base64.NO_WRAP) + "." +
            Base64.encodeToString(sealed, Base64.NO_WRAP)
    }

    private fun decrypt(key: SecretKey, blob: String): ByteArray {
        val parts = blob.split('.', limit = 2)
        if (parts.size != 2) throw IllegalStateException("身份种子格式坏了")
        val iv = try {
            Base64.decode(parts[0], Base64.NO_WRAP)
        } catch (e: IllegalArgumentException) {
            throw IllegalStateException("身份种子格式坏了", e)
        }
        val sealed = try {
            Base64.decode(parts[1], Base64.NO_WRAP)
        } catch (e: IllegalArgumentException) {
            throw IllegalStateException("身份种子格式坏了", e)
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val plain = try {
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            cipher.doFinal(sealed)
        } catch (e: Exception) {
            throw IllegalStateException("身份种子解不开，密钥或数据变了", e)
        }
        if (plain.size != SEED_BYTES) throw IllegalStateException("身份种子长度不对")
        return plain
    }
}
