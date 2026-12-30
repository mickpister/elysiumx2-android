package org.elysiumx2.browser.dnis

import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Persistent node-identity storage backed by Android Keystore (AES-256-GCM) on Android devices,
 * with atomic owner-only (0600) file persistence on headless JVM test runtimes where AndroidKeyStore
 * is unavailable. Transparently migrates legacy plaintext node-identity.json files on Android.
 */
object NodeIdentityKeystore {
    const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    const val KEY_ALIAS = "elysiumx2_dnis_node_identity_v1"
    const val SCHEMA_KEYSTORE = "elysiumx2-node-identity-keystore/1"
    private const val GCM_TAG_BITS = 128

    fun isAndroidKeyStoreAvailable(): Boolean = runCatching {
        KeyStore.getInstance(KEYSTORE_PROVIDER).load(null)
        true
    }.getOrDefault(false)

    private fun getOrCreateAndroidKeyStoreKey(): SecretKey? = runCatching {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val existing = ks.getKey(KEY_ALIAS, null) as? SecretKey
        if (existing != null) return@runCatching existing

        val specBuilderClass = Class.forName("android.security.keystore.KeyGenParameterSpec\$Builder")
        val propsClass = Class.forName("android.security.keystore.KeyProperties")
        val purposeEnc = propsClass.getField("PURPOSE_ENCRYPT").getInt(null)
        val purposeDec = propsClass.getField("PURPOSE_DECRYPT").getInt(null)
        val blockModeGcm = propsClass.getField("BLOCK_MODE_GCM").get(null) as String
        val padNone = propsClass.getField("ENCRYPTION_PADDING_NONE").get(null) as String
        val keyAlgAes = propsClass.getField("KEY_ALGORITHM_AES").get(null) as String

        val builder = specBuilderClass
            .getConstructor(String::class.java, Int::class.javaPrimitiveType)
            .newInstance(KEY_ALIAS, purposeEnc or purposeDec)
        specBuilderClass.getMethod("setBlockModes", Array<String>::class.java).invoke(builder, arrayOf(blockModeGcm))
        specBuilderClass.getMethod("setEncryptionPaddings", Array<String>::class.java).invoke(builder, arrayOf(padNone))
        specBuilderClass.getMethod("setKeySize", Int::class.javaPrimitiveType).invoke(builder, 256)
        specBuilderClass.getMethod("setRandomizedEncryptionRequired", Boolean::class.javaPrimitiveType).invoke(builder, true)
        val spec = specBuilderClass.getMethod("build").invoke(builder) as java.security.spec.AlgorithmParameterSpec

        val kg = KeyGenerator.getInstance(keyAlgAes, KEYSTORE_PROVIDER)
        kg.init(spec)
        kg.generateKey()
    }.getOrNull()

    fun sealWithSecretKey(plaintext: JSONObject, key: SecretKey): JSONObject {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        val ct = cipher.doFinal(plaintext.toString().toByteArray(Charsets.UTF_8))
        return JSONObject()
            .put("schema", SCHEMA_KEYSTORE)
            .put("alias", KEY_ALIAS)
            .put("ivBase64", Base64.getEncoder().encodeToString(iv))
            .put("ciphertextBase64", Base64.getEncoder().encodeToString(ct))
    }

    fun unsealWithSecretKey(envelope: JSONObject, key: SecretKey): JSONObject? = runCatching {
        if (envelope.optString("schema") != SCHEMA_KEYSTORE) return null
        val iv = Base64.getDecoder().decode(envelope.getString("ivBase64"))
        val ct = Base64.getDecoder().decode(envelope.getString("ciphertextBase64"))
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
        val pt = cipher.doFinal(ct)
        JSONObject(String(pt, Charsets.UTF_8))
    }.getOrNull()

    private fun restrictFilePermissions(file: File) {
        runCatching {
            file.setReadable(false, false)
            file.setWritable(false, false)
            file.setExecutable(false, false)
            file.setReadable(true, true)
            file.setWritable(true, true)
        }
    }

    private fun isAndroidRuntime(): Boolean {
        val vm = System.getProperty("java.vm.name", "") ?: ""
        return vm.contains("Dalvik", ignoreCase = true) || vm.contains("ART", ignoreCase = false)
    }

    fun saveIdentityJson(idStore: File, payload: JSONObject) {
        val onAndroid = runCatching { Class.forName("android.os.Build") ; isAndroidRuntime() }.getOrDefault(false)
        val useKeystore = isAndroidKeyStoreAvailable()
        if (onAndroid && !useKeystore) throw IllegalStateException("Android Keystore unavailable; refusing to store private keys in plaintext")
        val key = if (useKeystore) {
            getOrCreateAndroidKeyStoreKey() ?: throw IllegalStateException("Android Keystore key unavailable")
        } else null
        val toWrite = if (key != null) sealWithSecretKey(payload, key) else payload
        val tmp = File(idStore.parentFile, idStore.name + ".tmp")
        try {
            java.io.FileOutputStream(tmp).use { out ->
                out.write(toWrite.toString(2).toByteArray(Charsets.UTF_8))
                restrictFilePermissions(tmp)
                out.fd.sync()
            }
            java.nio.file.Files.move(
                tmp.toPath(),
                idStore.toPath(),
                java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                java.nio.file.StandardCopyOption.ATOMIC_MOVE,
            )
            restrictFilePermissions(idStore)
        } catch (e: Exception) {
            tmp.delete()
            throw IllegalStateException("Failed to persist private keys: " + (e.message ?: "I/O error"), e)
        }
    }

    fun loadIdentityJson(idStore: File): JSONObject? {
        if (!idStore.exists()) return null
        val raw = runCatching { JSONObject(idStore.readText(Charsets.UTF_8)) }.getOrNull() ?: return null
        if (raw.optString("schema") == SCHEMA_KEYSTORE) {
            val key = getOrCreateAndroidKeyStoreKey() ?: return null
            return unsealWithSecretKey(raw, key)
        }
        // Legacy plaintext file on Android: migrate to AndroidKeyStore sealing transparently
        if (isAndroidKeyStoreAvailable()) {
            saveIdentityJson(idStore, raw)
        }
        return raw
    }
}
