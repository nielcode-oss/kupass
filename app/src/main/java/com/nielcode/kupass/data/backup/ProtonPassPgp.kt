package com.nielcode.kupass.data.backup

import java.io.IOException
import java.io.InputStream
import org.bouncycastle.bcpg.S2K
import org.bouncycastle.bcpg.SymmetricKeyUtils
import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.openpgp.PGPCompressedData
import org.bouncycastle.openpgp.PGPDataValidationException
import org.bouncycastle.openpgp.PGPEncryptedDataList
import org.bouncycastle.openpgp.PGPException
import org.bouncycastle.openpgp.PGPLiteralData
import org.bouncycastle.openpgp.PGPMarker
import org.bouncycastle.openpgp.PGPPBEEncryptedData
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.bc.BcPGPObjectFactory
import org.bouncycastle.openpgp.operator.bc.BcPBEDataDecryptorFactory
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider

internal object ProtonPassPgp {
    fun decrypt(armored: ByteArray, passphrase: CharArray): ByteArray =
        try {
            PGPUtil.getDecoderStream(armored.inputStream()).use { decoder ->
                val packets = BcPGPObjectFactory(decoder)
                val list =
                    generateSequence(packets::nextObject)
                        .dropWhile { it is PGPMarker }
                        .firstOrNull() as? PGPEncryptedDataList ?: throw BackupException.Malformed()
                val encrypted =
                    list.firstOrNull { it is PGPPBEEncryptedData } as? PGPPBEEncryptedData
                        ?: throw BackupException.Malformed()
                if (!encrypted.isAEAD && !encrypted.isIntegrityProtected)
                    throw BackupException.Malformed()
                readVerified(encrypted, open(encrypted, passphrase))
            }
        } catch (_: IOException) {
            throw BackupException.Malformed()
        } catch (_: PGPException) {
            throw BackupException.Malformed()
        } catch (_: IllegalArgumentException) {
            throw BackupException.Malformed()
        }

    private fun open(encrypted: PGPPBEEncryptedData, passphrase: CharArray): InputStream =
        try {
            encrypted.getDataStream(ProtonDecryptor(passphrase))
        } catch (_: PGPDataValidationException) {
            throw BackupException.WrongPassword()
        } catch (e: PGPException) {
            if (e.cause is InvalidCipherTextException) throw BackupException.WrongPassword()
            throw e
        }

    private fun readVerified(encrypted: PGPPBEEncryptedData, stream: InputStream): ByteArray {
        val packet = BcPGPObjectFactory(stream).nextObject()
        val decompressed = (packet as? PGPCompressedData)?.dataStream
        val literal =
            (decompressed?.let { BcPGPObjectFactory(it).nextObject() } ?: packet) as? PGPLiteralData
                ?: throw BackupException.Malformed()
        val plaintext = BackupInput.readBytes(literal.inputStream)
        var verified = false
        try {
            // Reaching the end of the encrypted stream authenticates the final AEAD tag.
            if (decompressed != null && decompressed.read() != -1) throw BackupException.Malformed()
            if (stream.read() != -1) throw BackupException.Malformed()
            if (!encrypted.isAEAD && !encrypted.verify()) throw BackupException.Malformed()
            verified = true
            return plaintext
        } finally {
            if (!verified) plaintext.fill(0)
        }
    }

    private class ProtonDecryptor(passphrase: CharArray) :
        BcPBEDataDecryptorFactory(passphrase, BcPGPDigestCalculatorProvider()) {
        override fun makeKeyFromPassPhrase(keyAlgorithm: Int, s2k: S2K?): ByteArray {
            // Proton uses iterated-and-salted S2K. Argon2 parameters can request unbounded memory.
            if (s2k?.type == S2K.ARGON_2) throw PGPException("Unsupported string-to-key type")
            return super.makeKeyFromPassPhrase(keyAlgorithm, s2k)
        }

        override fun recoverSessionData(
            keyAlgorithm: Int,
            key: ByteArray,
            secKeyData: ByteArray?,
        ): ByteArray {
            val session =
                try {
                    super.recoverSessionData(keyAlgorithm, key, secKeyData)
                } finally {
                    key.fill(0)
                }
            // A v4 session-key packet has no checksum. Check the decoded key shape before use.
            val keySize =
                try {
                    SymmetricKeyUtils.getKeyLengthInOctets(session.first().toInt() and 0xFF)
                } catch (_: IllegalArgumentException) {
                    0
                }
            if (keySize == 0 || session.size != keySize + 1) {
                session.fill(0)
                throw PGPDataValidationException("Invalid session key")
            }
            return session
        }
    }
}
