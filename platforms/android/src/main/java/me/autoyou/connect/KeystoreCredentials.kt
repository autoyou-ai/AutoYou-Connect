// SPDX-License-Identifier: Apache-2.0
package me.autoyou.connect

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import uniffi.autoyou_connect_ffi.AndroidCredentials

/** The app-private preferences contain only the IV and sealed password. */
internal class KeystoreCredentials(context: Context) : AndroidCredentials {
    private val prefs = context.getSharedPreferences("pairing-secrets", Context.MODE_PRIVATE)

    @Synchronized
    override fun access(account: String, password: String?): String? {
        return try {
            val alias = "me.autoyou.connect.pairing.$account"
            val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            val key = store.getKey(alias, null) as? SecretKey
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            if (password == null) {
                val encoded = prefs.getString(account, null) ?: return null
                val data = Base64.decode(encoded, Base64.NO_WRAP)
                if (key == null || data.size < 28) return null
                cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, data, 0, 12))
                cipher.updateAAD(account.toByteArray())
                String(cipher.doFinal(data, 12, data.size - 12), Charsets.UTF_8)
            } else {
                val activeKey = key ?: KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
                    init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setKeySize(256)
                        .build())
                    generateKey()
                }
                cipher.init(Cipher.ENCRYPT_MODE, activeKey)
                cipher.updateAAD(account.toByteArray())
                if (cipher.iv.size != 12) return null
                val encoded = Base64.encodeToString(cipher.iv + cipher.doFinal(password.toByteArray()), Base64.NO_WRAP)
                if (prefs.edit().putString(account, encoded).commit()) "" else null
            }
        } catch (_: Exception) {
            null
        }
    }
}
