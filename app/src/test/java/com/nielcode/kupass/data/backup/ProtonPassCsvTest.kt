package com.nielcode.kupass.data.backup

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class ProtonPassCsvTest {
    private val header =
        "type,name,url,autofillUrls,email,username,password,note,totp,createTime,modifyTime,vault"

    @Test
    fun `login row maps through ProtonPassItem`() {
        val row =
            "login,Example,\"https://a.com, https://b.com\",,a@x.com,alice,fake-password,hi,otpauth://totp/x?secret=ABC,,,Personal"
        val result = GooglePasswordCsv.decode("$header\n$row")
        val entry = result.entries.single()

        assertEquals(0, result.skipped)
        assertEquals("a@x.com", entry.username)
        assertEquals("fake-password", entry.password)
        assertEquals("https://a.com", entry.url)
        assertEquals(
            "hi\n\nUsername: alice\nURL: https://b.com\nTOTP: otpauth://totp/x?secret=ABC",
            entry.notes,
        )
    }

    @Test
    fun `header without autofillUrls works`() {
        val oldHeader = header.replace("autofillUrls,", "")
        val row = "login,Example,https://a.com,,alice,fake-password,,,,,Personal"

        assertEquals(
            "alice",
            GooglePasswordCsv.decode("$oldHeader\n$row").entries.single().username,
        )
    }

    @Test
    fun `note wifi alias and creditCard rows`() {
        val csv =
            """
            $header
            note,Secure note,,,,,,test note,,,,Personal
            wifi,Wi-Fi,,,,,fake-wifi-password,,,,,Personal
            alias,Alias,,,,,,,,,,Personal
            creditCard,Card,,,,,,,,,,Personal
        """
                .trimIndent()

        val result = GooglePasswordCsv.decode(csv)

        assertEquals(listOf("Secure note", "Wi-Fi"), result.entries.map { it.siteName })
        assertEquals("test note", result.entries.first().notes)
        assertEquals("fake-wifi-password", result.entries.last().password)
        assertEquals(2, result.skipped)
    }

    @Test
    fun `quoted multiline note is preserved`() {
        val row = "note,Secure note,,,,,,\"first line\r\nsecond line\",,,,Personal"

        val entry = GooglePasswordCsv.decode("$header\r\n$row").entries.single()

        assertEquals("first line\r\nsecond line", entry.notes)
    }

    @Test
    fun `non-Proton header keeps the generic path`() {
        assertThrows(BackupException.InvalidCsv::class.java) {
            GooglePasswordCsv.decode(
                "name,url,email,username,password\nExample,https://a.com,a@x.com,alice,p"
            )
        }
    }

    @Test
    fun `Proton header detection ignores case BOM and quotes`() {
        val quotedHeader = header.split(',').joinToString(",") { "\" ${it.uppercase()} \"" }
        val row = "login,Example,https://a.com,,a@x.com,alice,fake-password,,,,,Personal"

        val entry = GooglePasswordCsv.decode("\uFEFF$quotedHeader\n$row").entries.single()

        assertEquals("a@x.com", entry.username)
    }
}
