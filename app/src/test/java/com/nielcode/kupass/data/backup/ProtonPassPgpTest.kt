package com.nielcode.kupass.data.backup

import com.nielcode.kupass.data.backup.PgpFixtureMode.AEAD
import com.nielcode.kupass.data.backup.PgpFixtureMode.MDC
import com.nielcode.kupass.data.backup.PgpFixtureMode.MDC_WITH_WRAPPED_KEY
import com.nielcode.kupass.data.backup.PgpFixtureMode.UNPROTECTED
import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.util.Date
import org.bouncycastle.bcpg.AEADAlgorithmTags
import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.CompressionAlgorithmTags
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.openpgp.PGPCompressedDataGenerator
import org.bouncycastle.openpgp.PGPEncryptedDataGenerator
import org.bouncycastle.openpgp.PGPLiteralData
import org.bouncycastle.openpgp.PGPLiteralDataGenerator
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.operator.bc.BcPBEKeyEncryptionMethodGenerator
import org.bouncycastle.openpgp.operator.bc.BcPGPDataEncryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class ProtonPassPgpTest {
    private val password
        get() = "test-passphrase".toCharArray()

    private val payload = """{"version":"1.30.0","vaults":{}}""".toByteArray()

    @Test
    fun `SEIPDv1 message decrypts`() {
        assertArrayEquals(
            payload,
            ProtonPassPgp.decrypt(protonPgpFixture(payload, password), password),
        )
    }

    @Test
    fun `SEIPDv2 AEAD message decrypts`() {
        val armored = protonPgpFixture(payload, password, AEAD)

        assertArrayEquals(payload, ProtonPassPgp.decrypt(armored, password))
    }

    @Test
    fun `compressed literal data decrypts`() {
        val armored = protonPgpFixture(payload, password, compressed = true)

        assertArrayEquals(payload, ProtonPassPgp.decrypt(armored, password))
    }

    @Test
    fun `wrong passphrase throws WrongPassword`() {
        for (mode in listOf(MDC, AEAD)) {
            val armored = protonPgpFixture(payload, password, mode)
            assertThrows(BackupException.WrongPassword::class.java) {
                ProtonPassPgp.decrypt(armored, "incorrect".toCharArray())
            }
        }
    }

    @Test
    fun `wrong passphrase for an encrypted v4 session key throws WrongPassword`() {
        val armored = protonPgpFixture(payload, password, MDC_WITH_WRAPPED_KEY)

        assertThrows(BackupException.WrongPassword::class.java) {
            ProtonPassPgp.decrypt(armored, "incorrect".toCharArray())
        }
    }

    @Test
    fun `tampered ciphertext is Malformed`() {
        for (mode in listOf(MDC, AEAD)) {
            val raw = dearmor(protonPgpFixture(payload, password, mode))
            val index = raw.lastIndex - 3
            raw[index] = (raw[index].toInt() xor 1).toByte()

            assertThrows(BackupException.Malformed::class.java) {
                ProtonPassPgp.decrypt(armor(raw), password)
            }
        }
    }

    @Test
    fun `truncated AEAD ciphertext is Malformed`() {
        val raw = dearmor(protonPgpFixture(payload, password, AEAD))

        assertThrows(BackupException.Malformed::class.java) {
            ProtonPassPgp.decrypt(armor(raw.copyOf(raw.size - 1)), password)
        }
    }

    @Test
    fun `message without integrity protection is Malformed`() {
        val armored = protonPgpFixture(payload, password, UNPROTECTED)

        assertThrows(BackupException.Malformed::class.java) {
            ProtonPassPgp.decrypt(armored, password)
        }
    }

    @Test
    fun `plaintext over 32 MiB throws TooLarge`() {
        val armored =
            protonPgpFixture(ByteArray(BackupInput.MAX_BYTES + 1), password, compressed = true)

        assertThrows(BackupException.TooLarge::class.java) {
            ProtonPassPgp.decrypt(armored, password)
        }
    }

    @Test
    fun `random bytes are Malformed`() {
        assertThrows(BackupException.Malformed::class.java) {
            ProtonPassPgp.decrypt(byteArrayOf(2, 32, 11), password)
        }
    }

    private fun dearmor(bytes: ByteArray): ByteArray =
        PGPUtil.getDecoderStream(bytes.inputStream()).use { it.readBytes() }
}

internal enum class PgpFixtureMode {
    MDC,
    MDC_WITH_WRAPPED_KEY,
    AEAD,
    UNPROTECTED,
}

internal fun protonPgpFixture(
    bytes: ByteArray,
    passphrase: CharArray,
    mode: PgpFixtureMode = MDC,
    compressed: Boolean = false,
): ByteArray {
    val builder =
        BcPGPDataEncryptorBuilder(SymmetricKeyAlgorithmTags.AES_256)
            .setWithIntegrityPacket(mode != UNPROTECTED)
    if (mode == AEAD) builder.setWithAEAD(AEADAlgorithmTags.OCB, 6).setUseV6AEAD()
    val encryption = PGPEncryptedDataGenerator(builder)
    encryption.setForceSessionKey(mode == AEAD || mode == MDC_WITH_WRAPPED_KEY)
    val digest = BcPGPDigestCalculatorProvider().get(HashAlgorithmTags.SHA256)
    encryption.addMethod(BcPBEKeyEncryptionMethodGenerator(passphrase, digest, 0xFF))
    val output = ByteArrayOutputStream()
    encryption.open(output, ByteArray(8192)).use { encrypted ->
        if (compressed) {
            PGPCompressedDataGenerator(CompressionAlgorithmTags.ZIP)
                .open(encrypted, ByteArray(8192))
                .use { writeLiteral(it, bytes) }
        } else {
            writeLiteral(encrypted, bytes)
        }
    }
    return armor(output.toByteArray())
}

private fun writeLiteral(output: OutputStream, bytes: ByteArray) {
    PGPLiteralDataGenerator()
        .open(output, PGPLiteralData.BINARY, "data.json", bytes.size.toLong(), Date(0))
        .use { it.write(bytes) }
}

private fun armor(bytes: ByteArray): ByteArray {
    val output = ByteArrayOutputStream()
    ArmoredOutputStream.builder().build(output).use { it.write(bytes) }
    return output.toByteArray()
}
