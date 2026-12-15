package com.nielcode.kupass.data.backup

import java.io.BufferedInputStream
import java.io.IOException
import java.io.InputStream
import java.nio.BufferUnderflowException
import java.util.zip.ZipInputStream

internal object ProtonPassArchive {
    sealed interface Content {
        class Json(val bytes: ByteArray) : Content

        class Encrypted(val armored: ByteArray) : Content
    }

    fun read(input: InputStream, reopen: (() -> InputStream)? = null): Content =
        try {
            if (
                reopen != null && input is BufferedInputStream && ProtonPassStoredZip.matches(input)
            ) {
                ProtonPassStoredZip.read(input, reopen)
            } else {
                ZipInputStream(input).use(::readContent)
            }
        } catch (_: IOException) {
            throw BackupException.Malformed()
        } catch (_: IllegalArgumentException) {
            throw BackupException.Malformed()
        } catch (_: BufferUnderflowException) {
            throw BackupException.Malformed()
        }

    fun isDataName(name: String): Boolean {
        val file = name.removePrefix("Proton Pass/")
        return file == "data.json" || file == "data.pgp"
    }

    fun content(name: String, bytes: ByteArray): Content =
        if (name.endsWith("data.json")) Content.Json(bytes) else Content.Encrypted(bytes)

    private fun readContent(zip: ZipInputStream): Content {
        while (true) {
            val entry =
                zip.nextEntry ?: throw BackupException.Unsupported("No Proton Pass data entry")
            if (!entry.isDirectory && isDataName(entry.name)) {
                return content(entry.name, BackupInput.readBytes(zip))
            }
        }
    }
}
