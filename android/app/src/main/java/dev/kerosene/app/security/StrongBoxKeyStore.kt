package dev.kerosene.app.security

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Hardware-backed wrapping for this device's 160-byte canonical post-quantum
 * seeds (`FORMAT.md` section 13.2).
 *
 * The AES-256-GCM wrapping key lives non-extractably inside Android StrongBox
 * (or TEE if StrongBox is unavailable) and requires a fresh strong biometric
 * (`BIOMETRIC_STRONG`) per use. Plaintext seeds exist in JVM memory only for
 * the duration of the UniFFI call and are explicitly zeroized in `finally`.
 */
class StrongBoxKeyStore(context: Context) {

    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val uploaderPrefs = context.getSharedPreferences(UPLOADER_PREFS_NAME, Context.MODE_PRIVATE)
    private val appContext = context.applicationContext

    data class WrappedDeviceMeta(
        val deviceId: String,
        val deviceName: String,
        val fingerprintShort: String,
        val strongBoxBacked: Boolean,
    )

    fun isBiometricAvailable(): Boolean {
        val bm = BiometricManager.from(appContext)
        return bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS
    }

    fun enrolledDevice(): WrappedDeviceMeta? {
        val id = prefs.getString(KEY_DEVICE_ID, null) ?: return null
        val ct = prefs.getString(KEY_WRAPPED_SEEDS, null) ?: return null
        val iv = prefs.getString(KEY_WRAPPED_IV, null) ?: return null
        if (ct.isEmpty() || iv.isEmpty()) return null
        return WrappedDeviceMeta(
            deviceId = id,
            deviceName = prefs.getString(KEY_DEVICE_NAME, "This phone") ?: "This phone",
            fingerprintShort = prefs.getString(KEY_DEVICE_FP, "") ?: "",
            strongBoxBacked = prefs.getBoolean(KEY_IS_STRONGBOX, false),
        )
    }

    fun clearEnrolledDevice() {
        prefs.edit().clear().apply()
        runCatching {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE)
            ks.load(null)
            if (ks.containsAlias(KEY_ALIAS)) {
                ks.deleteEntry(KEY_ALIAS)
            }
        }
    }

    /**
     * Generates a fresh hardware-backed AES-256-GCM key, prompts the user for
     * biometric confirmation, wraps [seeds160], persists the ciphertext + IV,
     * and zeroes [seeds160] before returning.
     */
    fun wrapAndStoreSeeds(
        activity: FragmentActivity,
        deviceId: String,
        deviceName: String,
        fingerprintShort: String,
        seeds160: ByteArray,
        onSuccess: (WrappedDeviceMeta) -> Unit,
        onError: (String) -> Unit,
    ) {
        val strongBoxUsed: Boolean
        val cipher: Cipher
        try {
            strongBoxUsed = generateHardwareKey()
            val secretKey = loadKey() ?: error("Hardware key was not created")
            cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, secretKey)
        } catch (e: Exception) {
            seeds160.fill(0)
            onError("Hardware keystore unavailable: ${e.message ?: "unknown error"}")
            return
        }

        val executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    try {
                        val authedCipher = result.cryptoObject?.cipher
                            ?: error("Missing authenticated cipher")
                        val wrapped = authedCipher.doFinal(seeds160)
                        val iv = authedCipher.iv
                        prefs.edit()
                            .putString(KEY_DEVICE_ID, deviceId)
                            .putString(KEY_DEVICE_NAME, deviceName)
                            .putString(KEY_DEVICE_FP, fingerprintShort)
                            .putString(KEY_WRAPPED_SEEDS, Base64.encodeToString(wrapped, Base64.NO_WRAP))
                            .putString(KEY_WRAPPED_IV, Base64.encodeToString(iv, Base64.NO_WRAP))
                            .putBoolean(KEY_IS_STRONGBOX, strongBoxUsed)
                            .apply()
                        onSuccess(
                            WrappedDeviceMeta(
                                deviceId = deviceId,
                                deviceName = deviceName,
                                fingerprintShort = fingerprintShort,
                                strongBoxBacked = strongBoxUsed,
                            )
                        )
                    } catch (e: Exception) {
                        onError("Failed to seal device key: ${e.message ?: "keystore error"}")
                    } finally {
                        seeds160.fill(0)
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    seeds160.fill(0)
                    onError(errString.toString())
                }

                override fun onAuthenticationFailed() {
                    // User can retry inside the system biometric dialog.
                }
            },
        )

        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Protect PQ device key")
            .setSubtitle("Authenticate to seal this device's key in hardware")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButtonText("Cancel")
            .build()

        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    /**
     * Prompts for biometric authentication, unwraps the 160-byte PQ seeds,
     * invokes [onSeeds] (which MUST copy/pass to Rust immediately), and zeroes
     * the plaintext byte array in `finally`.
     */
    fun unwrapSeedsForUnlock(
        activity: FragmentActivity,
        onSeeds: (deviceId: String, seeds160: ByteArray) -> Unit,
        onError: (String) -> Unit,
    ) {
        val deviceId = prefs.getString(KEY_DEVICE_ID, null)
        val ctB64 = prefs.getString(KEY_WRAPPED_SEEDS, null)
        val ivB64 = prefs.getString(KEY_WRAPPED_IV, null)
        if (deviceId == null || ctB64 == null || ivB64 == null) {
            onError("No enrolled hardware device key found on this phone.")
            return
        }

        val cipher: Cipher
        val ciphertext: ByteArray
        try {
            val secretKey = loadKey()
                ?: error("Hardware key was invalidated (new biometric enrolled?)")
            val iv = Base64.decode(ivB64, Base64.NO_WRAP)
            ciphertext = Base64.decode(ctB64, Base64.NO_WRAP)
            cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
        } catch (e: Exception) {
            onError("Hardware key unavailable: ${e.message ?: "re-enroll with vault password"}")
            return
        }

        val executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    var plain: ByteArray? = null
                    try {
                        val authedCipher = result.cryptoObject?.cipher
                            ?: error("Missing authenticated cipher")
                        plain = authedCipher.doFinal(ciphertext)
                        onSeeds(deviceId, plain)
                    } catch (e: Exception) {
                        onError("Failed to unwrap device key: ${e.message ?: "keystore error"}")
                    } finally {
                        plain?.fill(0)
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    onError(errString.toString())
                }
            },
        )

        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Unlock Kerosene")
            .setSubtitle("Verify biometric to unlock with PQ device key")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButtonText("Use password")
            .build()

        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    // -----------------------------------------------------------------------
    // Role-3 background uploader key (no biometric prompt; cannot unlock vault)

    fun enrolledUploader(): WrappedDeviceMeta? {
        val id = uploaderPrefs.getString(KEY_DEVICE_ID, null) ?: return null
        val ct = uploaderPrefs.getString(KEY_WRAPPED_SEEDS, null) ?: return null
        val iv = uploaderPrefs.getString(KEY_WRAPPED_IV, null) ?: return null
        if (ct.isEmpty() || iv.isEmpty()) return null
        return WrappedDeviceMeta(
            deviceId = id,
            deviceName = uploaderPrefs.getString(KEY_DEVICE_NAME, "Background uploader")
                ?: "Background uploader",
            fingerprintShort = uploaderPrefs.getString(KEY_DEVICE_FP, "") ?: "",
            strongBoxBacked = uploaderPrefs.getBoolean(KEY_IS_STRONGBOX, false),
        )
    }

    fun clearEnrolledUploader() {
        uploaderPrefs.edit().clear().apply()
        runCatching {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE)
            ks.load(null)
            if (ks.containsAlias(UPLOADER_KEY_ALIAS)) {
                ks.deleteEntry(UPLOADER_KEY_ALIAS)
            }
        }
    }

    /**
     * Generates a non-exportable StrongBox/TEE AES-256-GCM wrapping key for
     * the phone's `role = 3` (upload-only) identity without requiring user
     * presence so background WorkManager runs can sign drop uploads while
     * locked. Always zeroes [seeds160] before returning.
     */
    fun wrapAndStoreUploaderSeeds(
        deviceId: String,
        deviceName: String,
        fingerprintShort: String,
        seeds160: ByteArray,
    ): WrappedDeviceMeta {
        try {
            val strongBoxUsed = generateHardwareKey(
                alias = UPLOADER_KEY_ALIAS,
                requireUserAuth = false,
            )
            val secretKey = loadKey(UPLOADER_KEY_ALIAS)
                ?: error("Hardware uploader key was not created")
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, secretKey)
            val wrapped = cipher.doFinal(seeds160)
            val iv = cipher.iv
            uploaderPrefs.edit()
                .putString(KEY_DEVICE_ID, deviceId)
                .putString(KEY_DEVICE_NAME, deviceName)
                .putString(KEY_DEVICE_FP, fingerprintShort)
                .putString(KEY_WRAPPED_SEEDS, Base64.encodeToString(wrapped, Base64.NO_WRAP))
                .putString(KEY_WRAPPED_IV, Base64.encodeToString(iv, Base64.NO_WRAP))
                .putBoolean(KEY_IS_STRONGBOX, strongBoxUsed)
                .apply()
            return WrappedDeviceMeta(
                deviceId = deviceId,
                deviceName = deviceName,
                fingerprintShort = fingerprintShort,
                strongBoxBacked = strongBoxUsed,
            )
        } finally {
            seeds160.fill(0)
        }
    }

    /**
     * Unwraps the `role = 3` uploader seeds into a temporary buffer, passes
     * them to [block], and zeroes the buffer in `finally`.
     */
    fun <T> unwrapUploaderSeeds(block: (deviceId: String, seeds160: ByteArray) -> T): T {
        val deviceId = uploaderPrefs.getString(KEY_DEVICE_ID, null)
            ?: error("No enrolled background uploader key on this phone")
        val ctB64 = uploaderPrefs.getString(KEY_WRAPPED_SEEDS, null)
            ?: error("Missing wrapped uploader key")
        val ivB64 = uploaderPrefs.getString(KEY_WRAPPED_IV, null)
            ?: error("Missing wrapped uploader IV")
        val secretKey = loadKey(UPLOADER_KEY_ALIAS)
            ?: error("Hardware uploader key unavailable")
        val iv = Base64.decode(ivB64, Base64.NO_WRAP)
        val ciphertext = Base64.decode(ctB64, Base64.NO_WRAP)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
        var plain: ByteArray? = null
        return try {
            plain = cipher.doFinal(ciphertext)
            block(deviceId, plain)
        } finally {
            plain?.fill(0)
        }
    }

    private fun loadKey(alias: String = KEY_ALIAS): SecretKey? {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE)
        ks.load(null)
        return ks.getKey(alias, null) as? SecretKey
    }

    /** Returns true if StrongBox hardware security module was used, false for TEE. */
    private fun generateHardwareKey(
        alias: String = KEY_ALIAS,
        requireUserAuth: Boolean = true,
    ): Boolean {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE)
        ks.load(null)
        if (ks.containsAlias(alias)) {
            ks.deleteEntry(alias)
        }
        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                kg.init(buildSpec(alias = alias, strongBox = true, requireUserAuth = requireUserAuth))
                kg.generateKey()
                return true
            } catch (_: StrongBoxUnavailableException) {
                // Fall back to TEE-backed Android Keystore.
            } catch (_: Exception) {
                // Some OEMs throw ProviderException for StrongBox; fall back to TEE.
            }
        }
        kg.init(buildSpec(alias = alias, strongBox = false, requireUserAuth = requireUserAuth))
        kg.generateKey()
        return false
    }

    private fun buildSpec(
        alias: String,
        strongBox: Boolean,
        requireUserAuth: Boolean,
    ): KeyGenParameterSpec {
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(requireUserAuth)

        if (requireUserAuth) {
            builder.setInvalidatedByBiometricEnrollment(true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setUserAuthenticationParameters(
                    0, // Require authentication on every single use.
                    KeyProperties.AUTH_BIOMETRIC_STRONG,
                )
            } else {
                @Suppress("DEPRECATION")
                builder.setUserAuthenticationValidityDurationSeconds(-1)
            }
        }

        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }
        return builder.build()
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "dev.kerosene.pq_device_wrap_v1"
        private const val UPLOADER_KEY_ALIAS = "dev.kerosene.pq_uploader_wrap_v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val PREFS_NAME = "kerosene_pq_device"
        private const val UPLOADER_PREFS_NAME = "kerosene_pq_uploader"
        private const val KEY_DEVICE_ID = "device_id"
        private const val KEY_DEVICE_NAME = "device_name"
        private const val KEY_DEVICE_FP = "device_fp"
        private const val KEY_WRAPPED_SEEDS = "wrapped_seeds"
        private const val KEY_WRAPPED_IV = "wrapped_iv"
        private const val KEY_IS_STRONGBOX = "is_strongbox"
    }
}
