package org.novembervault.app

import android.app.Activity
import android.app.KeyguardManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import androidx.activity.result.contract.ActivityResultContracts
import androidx.biometric.BiometricManager.Authenticators
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.io.File
import java.nio.ByteBuffer
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.BadPaddingException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import kotlin.concurrent.thread

/** Construct in onCreate, before STARTED. Only authenticate runs on the UI thread. */
class Security(private val activity: FragmentActivity) {
    private companion object {
        const val ALIAS = "november.vault.v1"
        const val PROVIDER = "AndroidKeyStore"
        const val GCM = "AES/GCM/NoPadding"
        const val AUTH_SECONDS = 60
        const val IV = 12
        const val SALT = 16
        const val KEY = 32
        const val TOKEN = 64
        const val WRAPPED = IV + KEY + 16
        const val MAX_ERRORS = 5
        val lock = Any() // Also serialize across activity recreation.
    }

    val dir = File(activity.noBackupFilesDir, "vault")
    private val file = File(activity.noBackupFilesDir, "pair.v1")
    private val state = AtomicFile(file)
    val paired: Boolean get() = file.isFile || File(file.path + ".bak").isFile

    private var success: (() -> Unit)? = null
    private var error: ((String) -> Unit)? = null
    private val credential = activity.registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        finishAuth(if (it.resultCode == Activity.RESULT_OK) null else "Autenticação cancelada.")
    }
    private val prompt = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity),
        object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) = finishAuth(null)
            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) = finishAuth(errString.toString())
        })

    private fun finishAuth(message: String?) {
        val ok = success
        val fail = error
        success = null
        error = null
        if (message == null) ok?.invoke() else fail?.invoke(message)
    }

    @Suppress("DEPRECATION")
    fun authenticate(onSuccess: () -> Unit, onError: (String) -> Unit) {
        if (success != null) return onError("Autenticação já em andamento.")
        val guard = activity.getSystemService(KeyguardManager::class.java)
        if (guard?.isDeviceSecure != true) return onError("Configure o bloqueio de tela do aparelho.")
        success = onSuccess
        error = onError
        try {
            if (Build.VERSION.SDK_INT >= 30) {
                prompt.authenticate(BiometricPrompt.PromptInfo.Builder()
                    .setTitle("Destrancar November")
                    .setAllowedAuthenticators(Authenticators.BIOMETRIC_STRONG or Authenticators.DEVICE_CREDENTIAL)
                    .build())
            } else {
                // AndroidX 1.1 cannot request STRONG | DEVICE_CREDENTIAL on API 28–29.
                val intent = guard.createConfirmDeviceCredentialIntent("Destrancar November", null)
                if (intent == null) finishAuth("Credencial indisponível.") else credential.launch(intent)
            }
        } catch (_: Exception) {
            finishAuth("Não foi possível autenticar neste aparelho.")
        }
    }

    private fun keyStore() = KeyStore.getInstance(PROVIDER).apply { load(null) }
    private fun key() = keyStore().getKey(ALIAS, null) as SecretKey

    @Suppress("DEPRECATION")
    private fun generateKey(): SecretKey {
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
        if (Build.VERSION.SDK_INT >= 30) {
            spec.setUserAuthenticationParameters(AUTH_SECONDS,
                KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
        } else {
            spec.setUserAuthenticationValidityDurationSeconds(AUTH_SECONDS)
        }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER).run {
            init(spec.build())
            generateKey()
        }
    }

    private fun seal(key: SecretKey, bytes: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(GCM)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        check(cipher.iv.size == IV)
        return cipher.iv + cipher.doFinal(bytes)
    }

    private fun open(key: SecretKey, bytes: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(GCM)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, bytes, 0, IV))
        return cipher.doFinal(bytes, IV, bytes.size - IV)
    }

    private fun derive(pattern: String, pin: String, salt: ByteArray): ByteArray {
        val password = CharArray(pattern.length + 1 + pin.length)
        pattern.toCharArray(password)
        password[pattern.length] = ':' // Neither field permits this separator.
        pin.toCharArray(password, pattern.length + 1)
        val spec = PBEKeySpec(password, salt, 600_000, 256)
        password.fill('\u0000')
        return try {
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }

    private inline fun <T> withLocalKey(pattern: String, pin: String, salt: ByteArray, action: (SecretKey) -> T): T {
        val bytes = derive(pattern, pin, salt)
        return try { action(SecretKeySpec(bytes, "AES")) } finally { bytes.fill(0) }
    }

    // One authenticated record, including the retry count. Only the MK needs the second
    // key: a panic attempt must be able to revoke this token without learning the MK.
    private fun persist(key: SecretKey, record: ByteArray) {
        val encrypted = seal(key, record)
        val output = state.startWrite()
        try {
            output.write(encrypted)
            state.finishWrite(output)
        } catch (e: Exception) {
            state.failWrite(output)
            throw e
        }
        // Some Android versions only log a failed AtomicFile rename.
        check(state.readFully().contentEquals(encrypted)) { "Erro ao salvar dados locais." }
    }

    fun store(pair: Pairing, pattern: String, pin: String, panic: String) = synchronized(lock) {
        check(!paired) { "Aparelho já pareado." }
        require(pattern.length in 4..9 && pattern.all { it in '1'..'9' } && pattern.toSet().size == pattern.length)
        require(pin != panic && listOf(pin, panic).all { s -> s.length in 6..12 && s.all { it in '0'..'9' } })
        require(pair.token.size == TOKEN && pair.mk.size == KEY)
        check(dir.deleteRecursively() && dir.mkdirs()) { "Não foi possível preparar o espelho." }
        val random = SecureRandom()
        val salt = ByteArray(SALT).also(random::nextBytes)
        val panicSalt = ByteArray(SALT).also(random::nextBytes)
        val wrapped = withLocalKey(pattern, pin, salt) { seal(it, pair.mk) }
        val url = pair.url.toByteArray()
        val id = pair.deviceId.toByteArray()
        val record = ByteBuffer.allocate(1 + SALT * 2 + KEY + WRAPPED + TOKEN + 4 + url.size + id.size)
        val verifier = derive("", panic, panicSalt)
        try {
            record.put(0.toByte()).put(salt).put(panicSalt).put(verifier).put(wrapped)
                .put(pair.token).putInt(url.size).put(url).put(id)
            persist(generateKey(), record.array())
        } finally {
            verifier.fill(0)
            record.array().fill(0)
        }
    }

    private fun ByteBuffer.takeBytes(n: Int) = ByteArray(n).also { get(it) }

    private fun pairing(record: ByteArray, mk: ByteArray): Pairing {
        val input = ByteBuffer.wrap(record)
        input.position(1 + SALT * 2 + KEY + WRAPPED)
        val token = input.takeBytes(TOKEN)
        val url = input.takeBytes(input.int).decodeToString()
        return Pairing(url, input.takeBytes(input.remaining()).decodeToString(), token, mk)
    }

    fun unlock(pattern: String, pin: String): Pairing? = synchronized(lock) {
        val hardware = key()
        val record = open(hardware, state.readFully())
        try {
            val input = ByteBuffer.wrap(record)
            val errors = input.get().toInt()
            val salt = input.takeBytes(SALT)
            val candidate = derive("", pin, input.takeBytes(SALT))
            val verifier = input.takeBytes(KEY)
            val panic = MessageDigest.isEqual(candidate, verifier)
            candidate.fill(0)
            verifier.fill(0)
            if (panic) {
                destroy(pairing(record, ByteArray(KEY)))
                return@synchronized null
            }
            val wrapped = input.takeBytes(WRAPPED)
            val mk = try {
                withLocalKey(pattern, pin, salt) { open(it, wrapped) }
            } catch (_: BadPaddingException) { // Includes AEADBadTagException; inner GCM only.
                if (errors + 1 >= MAX_ERRORS) {
                    destroy(pairing(record, ByteArray(KEY)))
                    return@synchronized null
                }
                record[0] = (errors + 1).toByte()
                persist(hardware, record)
                throw IllegalArgumentException("Padrão ou PIN incorreto.")
            }
            try {
                if (errors != 0) {
                    record[0] = 0
                    persist(hardware, record)
                }
                pairing(record, mk)
            } catch (e: Exception) {
                mk.fill(0)
                throw e
            }
        } finally {
            record.fill(0)
        }
    }

    fun wipe() = synchronized(lock) {
        // Explicit unpairing handles revocation in the caller, even after auth expires.
        destroy(null)
        check(!paired && !File(file.path + ".new").exists() && !dir.exists() &&
            !keyStore().containsAlias(ALIAS)) { "Não foi possível concluir a limpeza local." }
    }

    private fun destroy(self: Pairing?) {
        runCatching { keyStore().deleteEntry(ALIAS) }
        runCatching { state.delete() }
        runCatching { dir.deleteRecursively() }
        if (self != null) {
            thread(name = "revoke-self", isDaemon = true) {
                try {
                    runCatching { VaultApi(self).use { it.revoke() } }
                } finally {
                    self.clear()
                }
            }
        }
    }
}
