package com.nielcode.kupass.data.backup

import java.io.BufferedInputStream
import java.io.DataInputStream
import java.io.EOFException
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.CRC32

private const val UINT_MAX = 0xFFFF_FFFFL
private const val USHORT_MAX = 0xFFFF

/** Proton's ZIP writer leaves the size of stored files in the central directory. */
internal object ProtonPassStoredZip {
    private const val LOCAL = 0x04034B50
    private const val CENTRAL = 0x02014B50
    private const val END = 0x06054B50
    private const val ZIP64_END = 0x06064B50
    private const val ZIP64_LOCATOR = 0x07064B50
    private const val ZIP64_END_SIZE = 56
    private const val ZIP64_LOCATOR_SIZE = 20
    private const val END_SIZE = 22
    private const val CENTRAL_SIZE = 46
    private const val LOCAL_SIZE = 30
    private const val LOCAL_FLAGS = 6
    private const val LOCAL_METHOD = 8
    private const val LOCAL_NAME_LENGTH = 26
    private const val LOCAL_EXTRA_LENGTH = 28
    private const val END_COMMENT_LENGTH = 20
    private const val END_DISK_NUMBERS = 4
    private const val END_DISK_ENTRIES = 8
    private const val END_TOTAL_ENTRIES = 10
    private const val END_CENTRAL_SIZE = 12
    private const val END_CENTRAL_OFFSET = 16
    private const val LOCATOR_DISK_NUMBER = 4
    private const val LOCATOR_END_OFFSET = 8
    private const val LOCATOR_DISK_COUNT = 16
    private const val ZIP64_END_DISK_NUMBERS = 16
    private const val ZIP64_END_DISK_ENTRIES = 24
    private const val ZIP64_END_TOTAL_ENTRIES = 32
    private const val ZIP64_END_CENTRAL_SIZE = 40
    private const val ZIP64_END_CENTRAL_OFFSET = 48
    private const val CENTRAL_FLAGS = 8
    private const val CENTRAL_METHOD = 10
    private const val CENTRAL_CRC = 16
    private const val CENTRAL_COMPRESSED_SIZE = 20
    private const val CENTRAL_UNCOMPRESSED_SIZE = 24
    private const val CENTRAL_NAME_LENGTH = 28
    private const val CENTRAL_EXTRA_LENGTH = 30
    private const val CENTRAL_COMMENT_LENGTH = 32
    private const val CENTRAL_DISK_NUMBER = 34
    private const val CENTRAL_LOCAL_OFFSET = 42
    private const val DESCRIPTOR = 8
    private const val ENCRYPTED = 1
    private const val STORED = 0
    private const val TAIL_SIZE = USHORT_MAX + END_SIZE + ZIP64_LOCATOR_SIZE + ZIP64_END_SIZE

    fun matches(input: BufferedInputStream): Boolean {
        val header = ByteArray(LOCAL_METHOD + Short.SIZE_BYTES)
        input.mark(header.size)
        return try {
            DataInputStream(input).readFully(header)
            val fields = header.le()
            fields.getInt(0) == LOCAL &&
                fields.word(LOCAL_METHOD) == STORED &&
                fields.word(LOCAL_FLAGS) and DESCRIPTOR != 0
        } catch (_: EOFException) {
            false
        } finally {
            header.fill(0)
            input.reset()
        }
    }

    fun read(input: InputStream, reopen: () -> InputStream): ProtonPassArchive.Content {
        val directory = readDirectoryEnd(input)
        val entry = DataInputStream(reopen()).use { readDirectory(it, directory) }
        val bytes = readEntry(reopen, directory.offset, entry)
        return ProtonPassArchive.content(entry.name, bytes)
    }

    private fun readDirectoryEnd(input: InputStream): Directory {
        var length = 0L
        var cursor = 0
        val window = ByteArray(TAIL_SIZE)
        try {
            while (true) {
                val count = input.read(window, cursor, window.size - cursor)
                if (count < 0) break
                length += count
                cursor = (cursor + count) % window.size
            }
            val size = minOf(length, window.size.toLong()).toInt()
            val tail = ByteArray(size)
            try {
                val start = if (length >= window.size) cursor else 0
                val segment = minOf(size, window.size - start)
                window.copyInto(tail, 0, start, start + segment)
                window.copyInto(tail, segment, 0, size - segment)
                return parseDirectoryEnd(tail.le(), length - size)
            } finally {
                tail.fill(0)
            }
        } finally {
            window.fill(0)
        }
    }

    private fun parseDirectoryEnd(tail: ByteBuffer, baseOffset: Long): Directory {
        val end =
            (tail.limit() - END_SIZE downTo 0).firstOrNull {
                tail.getInt(it) == END &&
                    it + END_SIZE + tail.word(it + END_COMMENT_LENGTH) == tail.limit()
            } ?: throw BackupException.Malformed()
        require(tail.getInt(end + END_DISK_NUMBERS) == 0)
        val locator = end - ZIP64_LOCATOR_SIZE
        if (locator >= 0 && tail.getInt(locator) == ZIP64_LOCATOR) {
            val zip64 = locator - ZIP64_END_SIZE
            require(zip64 >= 0 && tail.getInt(zip64) == ZIP64_END)
            require(
                tail.getInt(locator + LOCATOR_DISK_NUMBER) == 0 &&
                    tail.getInt(locator + LOCATOR_DISK_COUNT) == 1
            )
            require(tail.getLong(locator + LOCATOR_END_OFFSET) == baseOffset + zip64)
            require(tail.getLong(zip64 + ZIP64_END_DISK_NUMBERS) == 0L)
            val entries = tail.getLong(zip64 + ZIP64_END_TOTAL_ENTRIES)
            require(entries == tail.getLong(zip64 + ZIP64_END_DISK_ENTRIES))
            return Directory(
                tail.getLong(zip64 + ZIP64_END_CENTRAL_OFFSET),
                tail.getLong(zip64 + ZIP64_END_CENTRAL_SIZE),
                entries,
                baseOffset + zip64,
            )
        }
        val entries = tail.word(end + END_TOTAL_ENTRIES)
        require(entries == tail.word(end + END_DISK_ENTRIES))
        return Directory(
            tail.uint(end + END_CENTRAL_OFFSET),
            tail.uint(end + END_CENTRAL_SIZE),
            entries.toLong(),
            baseOffset + end,
        )
    }

    private fun readDirectory(input: DataInputStream, directory: Directory): Entry {
        input.skipFully(directory.offset)
        var remaining = directory.size
        val header = ByteArray(CENTRAL_SIZE)
        var entries = directory.entries
        while (entries-- > 0) {
            input.readFully(header)
            val fields = header.le()
            require(fields.getInt(0) == CENTRAL)
            val nameSize = fields.word(CENTRAL_NAME_LENGTH)
            val extraSize = fields.word(CENTRAL_EXTRA_LENGTH)
            val commentSize = fields.word(CENTRAL_COMMENT_LENGTH)
            remaining -= CENTRAL_SIZE + nameSize + extraSize + commentSize
            require(remaining >= 0)
            val name = input.readField(nameSize).decodeToString()
            if (ProtonPassArchive.isDataName(name)) {
                return readDirectoryEntry(fields, input.readField(extraSize).le(), name)
            }
            input.skipFully((extraSize + commentSize).toLong())
        }
        throw BackupException.Unsupported("No Proton Pass data entry")
    }

    private fun readDirectoryEntry(fields: ByteBuffer, extra: ByteBuffer, name: String): Entry {
        require(
            fields.word(CENTRAL_METHOD) == STORED && fields.word(CENTRAL_FLAGS) and ENCRYPTED == 0
        )
        require(fields.word(CENTRAL_DISK_NUMBER) == 0)
        val size = fields.uint(CENTRAL_UNCOMPRESSED_SIZE)
        val compressed = fields.uint(CENTRAL_COMPRESSED_SIZE)
        val offset = fields.uint(CENTRAL_LOCAL_OFFSET)
        val zip64 = if (UINT_MAX in listOf(size, compressed, offset)) zip64Extra(extra) else extra
        val length = if (size == UINT_MAX) zip64.long else size
        val stored = if (compressed == UINT_MAX) zip64.long else compressed
        val local = if (offset == UINT_MAX) zip64.long else offset
        require(length >= 0 && length == stored && local >= 0)
        if (length > BackupInput.MAX_BYTES) throw BackupException.TooLarge()
        return Entry(name, local, length.toInt(), fields.uint(CENTRAL_CRC))
    }

    private fun zip64Extra(fields: ByteBuffer): ByteBuffer {
        while (fields.remaining() >= Short.SIZE_BYTES * 2) {
            val id = fields.short.toInt() and USHORT_MAX
            val size = fields.short.toInt() and USHORT_MAX
            require(fields.remaining() >= size)
            val end = fields.position() + size
            if (id == 1) return fields.apply { limit(end) }
            fields.position(end)
        }
        throw BackupException.Malformed()
    }

    private fun seekToEntry(input: DataInputStream, directoryOffset: Long, entry: Entry) {
        require(entry.offset <= directoryOffset - LOCAL_SIZE)
        input.skipFully(entry.offset)
        val header = input.readField(LOCAL_SIZE).le()
        val nameSize = header.word(LOCAL_NAME_LENGTH)
        val extraSize = header.word(LOCAL_EXTRA_LENGTH)
        require(header.getInt(0) == LOCAL && header.word(LOCAL_METHOD) == STORED)
        require(header.word(LOCAL_FLAGS) and ENCRYPTED == 0)
        require(entry.size <= directoryOffset - entry.offset - LOCAL_SIZE - nameSize - extraSize)
        require(input.readField(nameSize).decodeToString() == entry.name)
        input.skipFully(extraSize.toLong())
    }

    private fun readEntry(
        reopen: () -> InputStream,
        directoryOffset: Long,
        entry: Entry,
    ): ByteArray {
        val bytes = ByteArray(entry.size)
        var verified = false
        try {
            DataInputStream(reopen()).use { input ->
                seekToEntry(input, directoryOffset, entry)
                input.readFully(bytes)
                require(CRC32().apply { update(bytes) }.value == entry.crc)
            }
            verified = true
            return bytes
        } finally {
            if (!verified) bytes.fill(0)
        }
    }

    private fun DataInputStream.skipFully(length: Long) {
        var remaining = length
        while (remaining > 0) {
            val skipped = skip(remaining)
            if (skipped > 0) remaining -= skipped
            else if (read() >= 0) remaining-- else throw EOFException()
        }
    }

    private fun DataInputStream.readField(size: Int): ByteArray = ByteArray(size).also(::readFully)

    private data class Directory(
        val offset: Long,
        val size: Long,
        val entries: Long,
        val end: Long,
    ) {
        init {
            require(offset >= 0 && offset <= end && size == end - offset)
            require(entries >= 0 && entries <= size / CENTRAL_SIZE)
        }
    }

    private data class Entry(val name: String, val offset: Long, val size: Int, val crc: Long)
}

private fun ByteArray.le(): ByteBuffer = ByteBuffer.wrap(this).order(ByteOrder.LITTLE_ENDIAN)

private fun ByteBuffer.word(offset: Int): Int = getShort(offset).toInt() and USHORT_MAX

private fun ByteBuffer.uint(offset: Int): Long = getInt(offset).toLong() and UINT_MAX
