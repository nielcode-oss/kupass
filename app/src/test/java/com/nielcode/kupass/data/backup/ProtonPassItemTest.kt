package com.nielcode.kupass.data.backup

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class ProtonPassItemTest {
    private val login =
        ProtonPassItem(
            type = "login",
            trashed = false,
            name = "Example",
            note = "",
            email = "",
            username = "alice",
            password = "fake-password",
            urls = emptyList(),
            totpUri = "",
            extraFields = emptyList(),
        )

    @Test
    fun `login maps email first and keeps username in notes`() {
        val entry = requireNotNull(login.copy(email = "a@x.com", note = "hi").toEntry())

        assertEquals("a@x.com", entry.username)
        assertEquals("hi\n\nUsername: alice", entry.notes)
    }

    @Test
    fun `only username is used when email is blank`() {
        val entry = requireNotNull(login.copy(email = " ").toEntry())

        assertEquals("alice", entry.username)
        assertEquals("", entry.notes)
    }

    @Test
    fun `first valid url is the url and the rest go to notes`() {
        val entry =
            requireNotNull(
                login.copy(urls = listOf("not a url", "https://a.com", "https://b.com")).toEntry()
            )

        assertEquals("https://a.com", entry.url)
        assertEquals("URL: not a url\nURL: https://b.com", entry.notes)
    }

    @Test
    fun `totp and extra fields go to notes in order`() {
        val entry =
            requireNotNull(
                login
                    .copy(
                        note = "hi",
                        totpUri = "otpauth://totp/x?secret=ABC",
                        extraFields = listOf("PIN" to "1234", "Recovery" to "abc"),
                    )
                    .toEntry()
            )

        assertEquals(
            "hi\n\nTOTP: otpauth://totp/x?secret=ABC\nPIN: 1234\nRecovery: abc",
            entry.notes,
        )
    }

    @Test
    fun `blank name uses first url host`() {
        val entry =
            requireNotNull(
                login.copy(name = "", urls = listOf("https://login.example.com/path")).toEntry()
            )

        assertEquals("login.example.com", entry.siteName)
    }

    @Test
    fun `no name and no url is skipped`() {
        assertNull(login.copy(name = "").toEntry())
    }

    @Test
    fun `secure notes retain custom fields`() {
        val entry =
            requireNotNull(
                login
                    .copy(type = "note", note = "test note", extraFields = listOf("PIN" to "1234"))
                    .toEntry()
            )

        assertEquals("test note\n\nPIN: 1234", entry.notes)
    }

    @Test
    fun `note item keeps name and note only`() {
        val entry =
            requireNotNull(
                login
                    .copy(type = "note", note = "test note", urls = listOf("https://a.com"))
                    .toEntry()
            )

        assertEquals("Example", entry.siteName)
        assertEquals("test note", entry.notes)
        assertEquals("", entry.username)
        assertEquals("", entry.password)
        assertEquals("", entry.url)
    }

    @Test
    fun `wifi item keeps name and password`() {
        val entry =
            requireNotNull(
                login.copy(type = "wifi", extraFields = listOf("SSID" to "TestWiFi")).toEntry()
            )

        assertEquals("Example", entry.siteName)
        assertEquals("fake-password", entry.password)
        assertEquals("SSID: TestWiFi", entry.notes)
    }

    @Test
    fun `alias creditCard identity sshKey custom and unknown types are skipped`() {
        for (type in listOf("alias", "creditCard", "identity", "sshKey", "custom", "unknown")) {
            assertNull(type, login.copy(type = type).toEntry())
        }
    }

    @Test
    fun `trashed login is skipped`() {
        assertNull(login.copy(trashed = true).toEntry())
    }

    @Test
    fun `blank values add no lines and empty note has no leading blank line`() {
        val entry =
            requireNotNull(
                login
                    .copy(
                        email = "a@x.com",
                        username = " ",
                        urls = listOf(""),
                        totpUri = " ",
                        extraFields = listOf("Empty" to "", "Recovery" to "abc"),
                    )
                    .toEntry()
            )

        assertEquals("Recovery: abc", entry.notes)
    }

    @Test
    fun `toImportResult counts skipped items`() {
        val result =
            listOf(login, login.copy(trashed = true), login.copy(type = "alias")).toImportResult()

        assertEquals(1, result.entries.size)
        assertEquals(2, result.skipped)
    }

    @Test
    fun `more than MAX_ENTRIES items throws TooLarge`() {
        val items = List(BackupCodec.MAX_ENTRIES + 1) { login.copy(trashed = true) }

        assertThrows(BackupException.TooLarge::class.java) { items.toImportResult() }
    }
}
