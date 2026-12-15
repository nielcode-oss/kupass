package com.nielcode.kupass.data.backup

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.util.Base64
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ProtonPassArchiveTest {
    @Test
    fun `stored Proton export reads past an attachment with a data descriptor`() {
        // STORED local headers have bit 3 set and zero sizes, as in Proton's client-zip output.
        val archive =
            Base64.getMimeDecoder()
                .decode(
                    """
                    UEsDBBQACAAAAHQRkF0AAAAAAAAAAAAAAAAgAAAAUHJvdG9uIFBhc3MvZmlsZXMvYXR0YWNobWVudC5iaW5hdHRh
                    Y2htZW50UEsHCLvZX3kKAAAACgAAAFBLAwQUAAgAAAB0EZBdAAAAAAAAAAAAAAAAFQAAAFByb3RvbiBQYXNzL2Rh
                    dGEuanNvbnt9UEsHCEO/pqMCAAAAAgAAAFBLAQIUABQACAAAAHQRkF272V95CgAAAAoAAAAgAAAAAAAAAAAAAACA
                    AQAAAABQcm90b24gUGFzcy9maWxlcy9hdHRhY2htZW50LmJpblBLAQIUABQACAAAAHQRkF1Dv6ajAgAAAAIAAAAV
                    AAAAAAAAAAAAAACAAVgAAABQcm90b24gUGFzcy9kYXRhLmpzb25QSwUGAAAAAAIAAgCRAAAAnQAAAAAA
                    """
                        .trimIndent()
                )

        val content =
            archive.inputStream().buffered().use {
                ProtonPassArchive.read(it) { archive.inputStream() }
            } as ProtonPassArchive.Content.Json

        assertArrayEquals("{}".toByteArray(), content.bytes)
    }

    @Test
    fun `data json inside Proton Pass folder`() {
        val bytes = "{}".toByteArray()
        val archive = zip { entry("Proton Pass/data.json", bytes) }

        val content =
            ProtonPassArchive.read(archive.inputStream()) as ProtonPassArchive.Content.Json

        assertArrayEquals(bytes, content.bytes)
    }

    @Test
    fun `data pgp returns Encrypted`() {
        val bytes = "armored fixture".toByteArray()
        val archive = zip { entry("Proton Pass/data.pgp", bytes) }

        val content =
            ProtonPassArchive.read(archive.inputStream()) as ProtonPassArchive.Content.Encrypted

        assertArrayEquals(bytes, content.armored)
    }

    @Test
    fun `entry without the folder prefix is accepted`() {
        val archive = zip { entry("data.json", "{}".toByteArray()) }

        assertTrue(ProtonPassArchive.read(archive.inputStream()) is ProtonPassArchive.Content.Json)
    }

    @Test
    fun `attachments larger than the cap are skipped`() {
        val archive = zip {
            putNextEntry(ZipEntry("Proton Pass/files/big.bin"))
            val mebibyte = ByteArray(1024 * 1024)
            repeat(33) { write(mebibyte) }
            closeEntry()
            entry("Proton Pass/data.json", "{}".toByteArray())
        }

        assertTrue(ProtonPassArchive.read(archive.inputStream()) is ProtonPassArchive.Content.Json)
    }

    @Test
    fun `data json over 32 MiB throws TooLarge`() {
        val archive = zip {
            putNextEntry(ZipEntry("Proton Pass/data.json"))
            val chunk = ByteArray(8192)
            repeat(BackupInput.MAX_BYTES / chunk.size) { write(chunk) }
            write(0)
            closeEntry()
        }

        assertThrows(BackupException.TooLarge::class.java) {
            ProtonPassArchive.read(archive.inputStream())
        }
    }

    @Test
    fun `zip without Proton data throws Unsupported`() {
        val archive = zip { entry("other/data.json", "{}".toByteArray()) }

        assertThrows(BackupException.Unsupported::class.java) {
            ProtonPassArchive.read(archive.inputStream())
        }
    }

    @Test
    fun `truncated zip throws Malformed`() {
        val archive = zip { entry("data.json", "{}".toByteArray()) }.copyOf(40)

        assertThrows(BackupException.Malformed::class.java) {
            ProtonPassArchive.read(archive.inputStream())
        }
    }

    @Test
    fun `isZip peeks without consuming the stream`() {
        val csv = "name,url".toByteArray()
        val header = byteArrayOf(0x50, 0x4b, 0x03, 0x04, 0x05)

        BufferedInputStream(header.inputStream()).use {
            assertTrue(BackupInput.isZip(it))
            assertArrayEquals(header, it.readBytes())
        }
        BufferedInputStream(csv.inputStream()).use {
            assertFalse(BackupInput.isZip(it))
            assertArrayEquals(csv, it.readBytes())
        }
    }

    private fun zip(write: ZipOutputStream.() -> Unit): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use(write)
        return out.toByteArray()
    }

    private fun ZipOutputStream.entry(name: String, bytes: ByteArray) {
        putNextEntry(ZipEntry(name))
        write(bytes)
        closeEntry()
    }
}
