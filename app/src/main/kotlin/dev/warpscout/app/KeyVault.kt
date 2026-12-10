package dev.warpscout.app

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import dev.warpscout.core.keys.AccountStore
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Приватный ключ аккаунта хранится зашифрованным ключом из AndroidKeyStore и не уходит в облачные
 * копии Android (см. dataExtractionRules). В резервную копию WarpScout — файл, который человек сам
 * сохраняет кнопкой, — он с 1.10.43.1 входит открытым текстом (см. Backup): зашифрованное ключом
 * этого телефона не прочесть ни в бете, ни на другом телефоне, а рабочий конфиг с ключом в копии был
 * и раньше.
 */
class KeyVault(context: Context) {

    private val appContext = context.applicationContext
    private val prefs = appContext.getSharedPreferences("warpscout_vault", Context.MODE_PRIVATE)
    private val masqueFile = File(appContext.filesDir, MASQUE_VAULT_FILE)

    init {
        // Earlier beta builds could cache a profile from unverified third-party mirrors. Never
        // reuse that material as an official Cloudflare registration/pinning record.
        prefs.edit().remove(LEGACY_UNVERIFIED_MASQUE_ACCOUNT).apply()
    }

    private fun secretKey(): SecretKey? = runCatching {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (ks.getKey(KEY_ALIAS, null) as? SecretKey) ?: run {
            val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            gen.init(
                KeyGenParameterSpec.Builder(
                    KEY_ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build()
            )
            gen.generateKey()
        }
    }.getOrNull()

    private fun encryptBlob(value: String): String? {
        val key = secretKey() ?: return null
        return runCatching {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, key)
            val ct = cipher.doFinal(value.toByteArray(Charsets.UTF_8))
            Base64.encodeToString(cipher.iv + ct, Base64.NO_WRAP)
        }.getOrNull()
    }

    private fun decryptBlob(blob: String): String? {
        val key = secretKey() ?: return null
        return runCatching {
            val raw = Base64.decode(blob, Base64.NO_WRAP)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(
                Cipher.DECRYPT_MODE, key,
                GCMParameterSpec(128, raw.copyOfRange(0, 12))
            )
            String(cipher.doFinal(raw, 12, raw.size - 12), Charsets.UTF_8)
        }.getOrNull()
    }

    fun put(alias: String, value: String): Boolean {
        val blob = encryptBlob(value) ?: return false
        prefs.edit().putString(alias, blob).apply()
        return true
    }

    fun get(alias: String): String? {
        val blob = prefs.getString(alias, null) ?: return null
        return decryptBlob(blob) ?: run {
            // ключ в keyStore мог быть сброшен (прошивка/сброс отпечатка) — чистим мусор
            prefs.edit().remove(alias).apply()
            null
        }
    }

    /** Encrypted profile storage must fail closed rather than discard unreadable data. */
    fun getStrict(alias: String): String? {
        val blob = prefs.getString(alias, null) ?: return null
        return decryptBlob(blob) ?: throw SecurityException("Не удалось расшифровать сохранённые профили")
    }

    fun putStrict(alias: String, value: String): Boolean {
        val blob = encryptBlob(value) ?: return false
        return prefs.edit().putString(alias, blob).commit()
    }

    fun clear() {
        prefs.edit().clear().apply()
        runCatching { masqueFile.delete() }
    }

    /** Fail before creating a remote device if encrypted local credential storage is unavailable. */
    fun ensureEncryptionAvailable() {
        val probe = "$ALIAS_MASQUE_ACCOUNT.keystore-probe"
        if (!put(probe, "ok") || get(probe) != "ok") {
            prefs.edit().remove(probe).commit()
            throw SecurityException("Android Keystore encryption failed; MASQUE registration was not started")
        }
        prefs.edit().remove(probe).commit()
    }

    /** [AccountStore] из ядра поверх хранилища: кеш аккаунта генератора лежит в вольте. */
    fun accountStore(): AccountStore = accountStore(ALIAS_ACCOUNT, ALIAS_ACCOUNT_PLAIN)

    // MASQUE TCP выключен в beta4-10.44: отдельного хранилища EC-профиля Cloudflare больше нет.
    // Записанные ранее учётные данные никому не мешают — их просто больше никто не читает.
    // Возвращать этот код надо будет вместе с транспортом, а не по частям.
//    /**
//     * MASQUE EC credentials are kept separately and fail closed if Android Keystore encryption fails.
//     * Stored in a dedicated file under filesDir (atomic write + direct disk read) so the `:vpn`
//     * process immediately sees credentials registered by the UI process without SharedPreferences
//     * cross-process caching staleness.
//     */
//    fun masqueAccountStore(): AccountStore = object : AccountStore {
//        override fun load(): String? {
//            val fileBlob = runCatching { masqueFile.takeIf { it.isFile }?.readText()?.trim() }
//                .getOrNull()?.takeIf { it.isNotEmpty() }
//            if (fileBlob != null) {
//                val decoded = decryptBlob(fileBlob)
//                if (decoded != null) return decoded
//                runCatching { masqueFile.delete() }
//            }
//            return get(ALIAS_MASQUE_ACCOUNT)
//        }
//
//        override fun save(raw: String) {
//            val blob = encryptBlob(raw)
//                ?: throw SecurityException("MASQUE credentials were not cached because Android Keystore encryption failed")
//            val written = runCatching {
//                masqueFile.parentFile?.mkdirs()
//                val tmp = File(masqueFile.parentFile, masqueFile.name + ".tmp")
//                tmp.writeText(blob)
//                if (!tmp.renameTo(masqueFile)) {
//                    masqueFile.delete()
//                    if (!tmp.renameTo(masqueFile)) tmp.copyTo(masqueFile, overwrite = true)
//                }
//                true
//            }.getOrDefault(false)
//            prefs.edit().putString(ALIAS_MASQUE_ACCOUNT, blob).commit()
//            if (!written) {
//                throw SecurityException("MASQUE credentials were not persisted to cross-process vault file")
//            }
//        }
//    }

    private fun accountStore(alias: String, plainAlias: String): AccountStore = object : AccountStore {
        override fun load(): String? = get(alias) ?: prefs.getString(plainAlias, null)
        override fun save(raw: String) {
            if (!put(alias, raw)) prefs.edit().putString(plainAlias, raw).apply()
            else prefs.edit().remove(plainAlias).apply()
        }
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "warpscout.aes.gcm"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val MASQUE_VAULT_FILE = "warpscout_masque_vault.enc"
        const val ALIAS_ACCOUNT = "account"
        const val ALIAS_ACCOUNT_PLAIN = "account.plain"
        const val ALIAS_MASQUE_ACCOUNT = "masque.cloudflare-api.account"
        private const val LEGACY_UNVERIFIED_MASQUE_ACCOUNT = "masque.account"
    }
}
