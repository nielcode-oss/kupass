package com.nielcode.kupass.data.backup

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class ProtonPassJsonTest {
    @Test
    fun `current export maps login with autofillUrls and extraFields`() {
        val login =
            item(
                """
                "itemEmail":"a@x.com","itemUsername":"","password":"p",
                "autofillUrls":[{"url":"https://a.com","mode":0}],"totpUri":""
                """
                    .trimIndent(),
                fields = """{"fieldName":"PIN","type":"hidden","data":{"content":"1234"}}""",
            )

        val entry = ProtonPassJson.decode(export(login)).entries.single()

        assertEquals("Example", entry.siteName)
        assertEquals("a@x.com", entry.username)
        assertEquals("p", entry.password)
        assertEquals("https://a.com", entry.url)
        assertEquals("PIN: 1234", entry.notes)
    }

    @Test
    fun `legacy urls array is used when autofillUrls is missing`() {
        val login = item(""""urls":["https://legacy.example/path"]""")

        assertEquals(
            "https://legacy.example/path",
            ProtonPassJson.decode(export(login)).entries.single().url,
        )
    }

    @Test
    fun `version below 1 18 0 treats content username as email`() {
        val login = item(""""username":"legacy@example.com","itemUsername":"alice"""")

        val entry = ProtonPassJson.decode(export(login, version = "1.17.10")).entries.single()

        assertEquals("legacy@example.com", entry.username)
        assertEquals("Username: alice", entry.notes)
    }

    @Test
    fun `items across several vaults are all read`() {
        val login = item(name = "Work")
        val note = item(name = "Personal", type = "note")
        val json =
            """{"version":"1.30.0","vaults":{"work":{"items":[$login]},"personal":{"items":[$note]}}}"""

        assertEquals(
            listOf("Work", "Personal"),
            ProtonPassJson.decode(json).entries.map { it.siteName },
        )
    }

    @Test
    fun `trashed state 2 is skipped`() {
        val result = ProtonPassJson.decode(export("${item()},${item(state = 2)}"))

        assertEquals(1, result.entries.size)
        assertEquals(1, result.skipped)
    }

    @Test
    fun `extra field types text hidden totp timestamp`() {
        val fields =
            """
            {"fieldName":"Text","type":"text","data":{"content":"hello"}},
            {"fieldName":"PIN","type":"hidden","data":{"content":"1234"}},
            {"fieldName":"Work OTP","type":"totp","data":{"totpUri":"otpauth://totp/work"}},
            {"fieldName":"Expires","type":"timestamp","data":{"timestamp":1700}},
            {"fieldName":"Updated","type":"timestamp","data":{"timestamp":{"seconds":1800}}}
            """
                .trimIndent()

        val entry = ProtonPassJson.decode(export(item(fields = fields))).entries.single()

        assertEquals(
            "Text: hello\nPIN: 1234\nWork OTP: otpauth://totp/work\nExpires: 1700\nUpdated: 1800",
            entry.notes,
        )
    }

    @Test
    fun `wifi preserves network fields in notes`() {
        val wifi =
            item(
                """
                "ssid":"Guest","security":"WPA2","password":"fake-wifi-password",
                "sections":[{"sectionName":"Router","sectionFields":[
                  {"fieldName":"Admin","type":"text","data":{"content":"guest-admin"}}
                ]}]
                """
                    .trimIndent(),
                type = "wifi",
            )

        val entry = ProtonPassJson.decode(export(wifi)).entries.single()

        assertEquals("fake-wifi-password", entry.password)
        assertEquals("SSID: Guest\nSecurity: WPA2\nAdmin: guest-admin", entry.notes)
    }

    @Test
    fun `unknown keys are ignored`() {
        val login = item(""""future":{"newField":true}""")

        assertEquals("Example", ProtonPassJson.decode(export(login)).entries.single().siteName)
    }

    @Test
    fun `missing vaults is Malformed`() {
        assertThrows(BackupException.Malformed::class.java) {
            ProtonPassJson.decode("""{"version":"1.30.0"}""")
        }
    }

    @Test
    fun `not JSON is Malformed`() {
        assertThrows(BackupException.Malformed::class.java) { ProtonPassJson.decode("not JSON") }
    }

    private fun export(items: String, version: String = "1.30.0"): String =
        """{"version":"$version","vaults":{"s1":{"name":"Personal","items":[$items]}}}"""

    private fun item(
        fieldsInContent: String = "",
        fields: String = "",
        state: Int = 1,
        name: String = "Example",
        type: String = "login",
    ): String =
        """{"state":$state,"data":{"type":"$type","metadata":{"name":"$name"},"content":{$fieldsInContent},"extraFields":[$fields]}}"""
}
