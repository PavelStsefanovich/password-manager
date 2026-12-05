package com.pavelstsefanovich.simplepasswordmanager.security

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.pavelstsefanovich.simplepasswordmanager.storage.AppPreferences
import com.pavelstsefanovich.simplepasswordmanager.storage.EncryptedSecretBlob
import com.pavelstsefanovich.simplepasswordmanager.storage.PreferencesStore
import java.security.KeyStore
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

enum class BiometricCapability {
    AVAILABLE,
    NOT_ENROLLED,
    NO_HARDWARE,
    UNAVAILABLE,
}

interface BiometricCleaner {
    fun isBiometricEnrolled(vaultKey: String): Boolean
    fun clearBiometric(vaultKey: String)
}

class BiometricVaultAuth(
    private val context: Context,
    private val prefs: PreferencesStore,
) : BiometricCleaner {

    fun checkCapability(): BiometricCapability {
        val manager = BiometricManager.from(context)
        return when (manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)) {
            BiometricManager.BIOMETRIC_SUCCESS -> BiometricCapability.AVAILABLE
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> BiometricCapability.NOT_ENROLLED
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE,
            BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> BiometricCapability.NO_HARDWARE
            else -> BiometricCapability.UNAVAILABLE
        }
    }

    override fun isBiometricEnrolled(vaultKey: String): Boolean {
        if (!prefs.hasBiometricBlob(vaultKey)) return false
        return runCatching {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            ks.containsAlias(aliasFor(vaultKey))
        }.getOrDefault(false)
    }

    override fun clearBiometric(vaultKey: String) {
        prefs.clearBiometricBlob(vaultKey)
        runCatching {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val alias = aliasFor(vaultKey)
            if (ks.containsAlias(alias)) {
                ks.deleteEntry(alias)
            }
        }
    }

    fun enrollBiometric(
        activity: FragmentActivity,
        vaultKey: String,
        vaultDisplayName: String,
        masterPassword: String,
        onSuccess: () -> Unit,
        onError: (String) -> Unit,
    ) {
        if (masterPassword.isEmpty()) {
            onError("Unlock or verify the master password first to enable biometric unlock.")
            return
        }
        val cipher = try {
            val key = generateFreshKey(aliasFor(vaultKey))
            Cipher.getInstance(TRANSFORMATION).apply {
                init(Cipher.ENCRYPT_MODE, key)
            }
        } catch (t: Throwable) {
            onError("Unable to initialize Android Keystore biometric key: ${t.message ?: "error"}")
            return
        }

        val executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authedCipher = result.cryptoObject?.cipher
                    if (authedCipher == null) {
                        onError("Biometric hardware did not return a cryptographic cipher.")
                        return
                    }
                    val pwBytes = masterPassword.toByteArray(Charsets.UTF_8)
                    try {
                        val encrypted = authedCipher.doFinal(pwBytes)
                        val iv = authedCipher.iv
                        prefs.saveBiometricBlob(
                            vaultKey,
                            EncryptedSecretBlob(
                                ivBase64 = Base64.encodeToString(iv, Base64.NO_WRAP),
                                ciphertextBase64 = Base64.encodeToString(encrypted, Base64.NO_WRAP),
                            ),
                        )
                        onSuccess()
                    } catch (t: Throwable) {
                        clearBiometric(vaultKey)
                        onError("Failed to protect vault key with biometrics: ${t.message ?: "error"}")
                    } finally {
                        Arrays.fill(pwBytes, 0.toByte())
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (errorCode != BiometricPrompt.ERROR_USER_CANCELED &&
                        errorCode != BiometricPrompt.ERROR_NEGATIVE_BUTTON
                    ) {
                        onError(errString.toString())
                    } else {
                        onError("Biometric enrollment cancelled.")
                    }
                }
            },
        )

        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Enable Biometric Unlock")
            .setSubtitle(vaultDisplayName)
            .setDescription("Encrypts your vault password locally in Android Keystore.")
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()

        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    fun unlockWithBiometric(
        activity: FragmentActivity,
        vaultKey: String,
        vaultDisplayName: String,
        onPasswordUnlocked: (String) -> Unit,
        onError: (String) -> Unit,
    ) {
        val blob = prefs.loadBiometricBlob(vaultKey)
        if (blob == null) {
            clearBiometric(vaultKey)
            onError("Biometric unlock is not configured for this vault.")
            return
        }

        val cipher = try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val key = ks.getKey(aliasFor(vaultKey), null) as? SecretKey
            if (key == null) {
                clearBiometric(vaultKey)
                onError("Biometric key is missing. Unlock with your master password and re-enable biometrics.")
                return
            }
            val iv = Base64.decode(blob.ivBase64, Base64.NO_WRAP)
            Cipher.getInstance(TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            }
        } catch (_: KeyPermanentlyInvalidatedException) {
            clearBiometric(vaultKey)
            onError("Device biometrics changed. Unlock with your master password to re-enable biometric unlock.")
            return
        } catch (t: Throwable) {
            onError("Biometric key error: ${t.message ?: "unlock with master password"}")
            return
        }

        val executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authedCipher = result.cryptoObject?.cipher
                    if (authedCipher == null) {
                        onError("Biometric hardware did not return a cryptographic cipher.")
                        return
                    }
                    var plaintext: ByteArray? = null
                    try {
                        val ct = Base64.decode(blob.ciphertextBase64, Base64.NO_WRAP)
                        plaintext = authedCipher.doFinal(ct)
                        onPasswordUnlocked(String(plaintext, Charsets.UTF_8))
                    } catch (t: Throwable) {
                        clearBiometric(vaultKey)
                        onError("Biometric decryption failed. Please unlock with your master password.")
                    } finally {
                        plaintext?.let { Arrays.fill(it, 0.toByte()) }
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (errorCode != BiometricPrompt.ERROR_USER_CANCELED &&
                        errorCode != BiometricPrompt.ERROR_NEGATIVE_BUTTON
                    ) {
                        onError(errString.toString())
                    }
                }
            },
        )

        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Unlock Vault")
            .setSubtitle(vaultDisplayName)
            .setNegativeButtonText("Use Master Password")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()

        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    @Suppress("DEPRECATION")
    private fun generateFreshKey(alias: String): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (ks.containsAlias(alias)) {
            ks.deleteEntry(alias)
        }

        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }

        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        keyGen.init(builder.build())
        return keyGen.generateKey()
    }

    private fun aliasFor(vaultKey: String): String =
        "spm_bio_${AppPreferences.vaultDigestId(vaultKey)}"

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
    }
}
