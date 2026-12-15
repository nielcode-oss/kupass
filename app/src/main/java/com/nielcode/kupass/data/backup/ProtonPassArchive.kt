package com.nielcode.kupass.data.backup

import java.io.IOException
import java.io.InputStream
import java.util.zip.ZipInputStream

internal object ProtonPassArchive {
    sealed interface Content {
        class Json(val bytes: ByteArray) : Content

        class Encrypted(val armored: ByteArray) : Content
    }

    fun read(input: InputStream): Content {
        try {
            ZipInputStream(input).use { zip ->
                while (true) {
                    val entry = zip.nextEntry ?: break
                    if (!entry.isDirectory) {
                        when (entry.name.removePrefix("Proton Pass/")) {
                            "data.json" -> return Content.Json(BackupInput.readBytes(zip))
                            "data.pgp" -> return Content.Encrypted(BackupInput.readBytes(zip))
                        }
                    }
                }
            }
        } catch (_: IOException) {
            throw BackupException.Malformed()
        } catch (_: IllegalArgumentException) {
            throw BackupException.Malformed()
        }
        throw BackupException.Unsupported("No Proton Pass data entry")
    }
}
