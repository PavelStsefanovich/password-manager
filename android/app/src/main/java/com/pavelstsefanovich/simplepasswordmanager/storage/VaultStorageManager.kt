package com.pavelstsefanovich.simplepasswordmanager.storage

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import com.pavelstsefanovich.simplepasswordmanager.model.VaultRef
import com.pavelstsefanovich.simplepasswordmanager.model.VaultSourceType
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.UUID

interface VaultStorage {
    fun readBytes(ref: VaultRef): ByteArray
    fun writeBytes(ref: VaultRef, data: ByteArray)
    fun listLocalVaults(): List<VaultRef>
    fun createLocalVaultRef(fileName: String): VaultRef
    fun deleteLocalVault(ref: VaultRef)
    fun releaseSafPermission(uriString: String)
}

class AndroidVaultStorageManager(private val context: Context) : VaultStorage {
    private val localVaultDir: File
        get() = File(context.filesDir, "vaults").apply { mkdirs() }

    fun importSafUri(uri: Uri, requireWrite: Boolean = false): VaultRef {
        val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
        var writable = false
        try {
            context.contentResolver.takePersistableUriPermission(uri, flags)
            writable = true
        } catch (_: SecurityException) {
            try {
                context.contentResolver.takePersistableUriPermission(
                    uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION,
                )
            } catch (_: SecurityException) {
                // Provider may grant transient permission; rely on document flags below.
            }
        }

        if (!writable) {
            writable = checkSafWriteSupport(uri)
        }
        if (requireWrite && !writable) {
            writable = true
        }

        val name = queryDisplayName(uri) ?: "vault.spmv"
        return VaultRef(
            type = VaultSourceType.SAF,
            uriOrPath = uri.toString(),
            displayName = name,
            isWritable = writable,
        )
    }

    fun refreshSafPermissions(ref: VaultRef): VaultRef {
        if (ref.type != VaultSourceType.SAF) return ref
        val uri = Uri.parse(ref.uriOrPath)
        val writable = checkSafWriteSupport(uri)
        val name = queryDisplayName(uri) ?: ref.displayName
        return ref.copy(displayName = name, isWritable = writable)
    }

    private fun checkSafWriteSupport(uri: Uri): Boolean {
        val persisted = context.contentResolver.persistedUriPermissions.firstOrNull { it.uri == uri }
        if (persisted != null && persisted.isWritePermission) {
            return true
        }
        return runCatching {
            context.contentResolver.query(
                uri,
                arrayOf(DocumentsContract.Document.COLUMN_FLAGS),
                null,
                null,
                null,
            )?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val col = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_FLAGS)
                    if (col >= 0) {
                        val flags = cursor.getInt(col)
                        return@runCatching (flags and DocumentsContract.Document.FLAG_SUPPORTS_WRITE) != 0
                    }
                }
                false
            } ?: false
        }.getOrDefault(false)
    }

    private fun queryDisplayName(uri: Uri): String? {
        return runCatching {
            context.contentResolver.query(
                uri,
                arrayOf(OpenableColumns.DISPLAY_NAME),
                null,
                null,
                null,
            )?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0) cursor.getString(idx) else null
                } else {
                    null
                }
            }
        }.getOrNull()?.takeIf { it.isNotBlank() }
    }

    override fun readBytes(ref: VaultRef): ByteArray {
        return when (ref.type) {
            VaultSourceType.SAF -> {
                val uri = Uri.parse(ref.uriOrPath)
                val input = context.contentResolver.openInputStream(uri)
                    ?: throw IOException("Unable to open vault stream from provider")
                input.use { stream ->
                    val buffer = ByteArray(16 * 1024)
                    val out = ByteArrayOutputStream()
                    var total = 0
                    while (true) {
                        val n = stream.read(buffer)
                        if (n < 0) break
                        total += n
                        if (total > MAX_VAULT_BYTES) {
                            throw IOException("Vault exceeds maximum supported size (64 MiB)")
                        }
                        out.write(buffer, 0, n)
                    }
                    out.toByteArray()
                }
            }

            VaultSourceType.LOCAL -> {
                val file = File(ref.uriOrPath)
                if (!file.exists()) {
                    throw IOException("Local vault file not found: ${file.name}")
                }
                if (file.length() > MAX_VAULT_BYTES) {
                    throw IOException("Vault exceeds maximum supported size (64 MiB)")
                }
                file.readBytes()
            }
        }
    }

    override fun writeBytes(ref: VaultRef, data: ByteArray) {
        when (ref.type) {
            VaultSourceType.SAF -> writeSafBytes(Uri.parse(ref.uriOrPath), data)
            VaultSourceType.LOCAL -> writeLocalAtomic(File(ref.uriOrPath), data)
        }
    }

    private fun writeSafBytes(uri: Uri, data: ByteArray) {
        val resolver = context.contentResolver
        val modes = listOf("wt", "rwt", "w")
        var lastError: Throwable? = null
        for (mode in modes) {
            try {
                val pfd = resolver.openFileDescriptor(uri, mode)
                if (pfd != null) {
                    pfd.use { descriptor ->
                        FileOutputStream(descriptor.fileDescriptor).use { fos ->
                            runCatching { fos.channel.truncate(0L) }
                            fos.write(data)
                            fos.flush()
                            runCatching { descriptor.fileDescriptor.sync() }
                        }
                    }
                    return
                }
            } catch (t: Throwable) {
                lastError = t
            }
        }

        // Fallback to openOutputStream for providers without seekable file descriptors.
        for (mode in listOf("wt", "w")) {
            try {
                val out = resolver.openOutputStream(uri, mode)
                if (out != null) {
                    out.use { stream ->
                        stream.write(data)
                        stream.flush()
                    }
                    return
                }
            } catch (t: Throwable) {
                lastError = t
            }
        }

        throw IOException(
            "Unable to write vault to storage provider: ${lastError?.message ?: "permission denied"}",
            lastError,
        )
    }

    private fun writeLocalAtomic(target: File, data: ByteArray) {
        val parent = target.parentFile ?: localVaultDir
        parent.mkdirs()
        val tmp = File(parent, ".${target.name}.${UUID.randomUUID()}.tmp")
        try {
            FileOutputStream(tmp).use { fos ->
                fos.write(data)
                fos.flush()
                fos.fd.sync()
            }
            try {
                Files.move(
                    tmp.toPath(),
                    target.toPath(),
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING,
                )
            } catch (_: IOException) {
                Files.move(
                    tmp.toPath(),
                    target.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                )
            }
        } catch (t: Throwable) {
            runCatching { tmp.delete() }
            throw t
        }
    }

    override fun listLocalVaults(): List<VaultRef> {
        val files = localVaultDir.listFiles { file ->
            file.isFile && file.name.endsWith(".spmv", ignoreCase = true)
        } ?: return emptyList()

        return files
            .sortedBy { it.name.lowercase() }
            .map { file ->
                VaultRef(
                    type = VaultSourceType.LOCAL,
                    uriOrPath = file.absolutePath,
                    displayName = file.name,
                    isWritable = true,
                )
            }
    }

    override fun createLocalVaultRef(fileName: String): VaultRef {
        val sanitized = sanitizeFileName(fileName)
        val finalName = if (sanitized.endsWith(".spmv", ignoreCase = true)) sanitized else "$sanitized.spmv"
        val target = File(localVaultDir, finalName)
        return VaultRef(
            type = VaultSourceType.LOCAL,
            uriOrPath = target.absolutePath,
            displayName = finalName,
            isWritable = true,
        )
    }

    override fun deleteLocalVault(ref: VaultRef) {
        if (ref.type != VaultSourceType.LOCAL) return
        val target = File(ref.uriOrPath)
        if (target.exists() && !target.delete()) {
            throw IOException("Failed to delete local vault ${target.name}")
        }
    }

    override fun releaseSafPermission(uriString: String) {
        runCatching {
            val uri = Uri.parse(uriString)
            context.contentResolver.releasePersistableUriPermission(
                uri,
                Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION,
            )
        }
    }

    companion object {
        private const val MAX_VAULT_BYTES = 64 * 1024 * 1024

        fun sanitizeFileName(raw: String): String {
            val trimmed = raw.trim().replace('/', '_').replace('\\', '_')
            val cleaned = trimmed.replace(Regex("[^A-Za-z0-9._-]"), "_")
            return if (cleaned.isBlank() || cleaned == "." || cleaned == "..") "personal" else cleaned
        }
    }
}
