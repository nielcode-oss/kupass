package com.nielcode.kupass.data.backup

import com.nielcode.kupass.data.local.db.PasswordEntity
import java.net.URI
import java.net.URISyntaxException

internal data class ProtonPassItem(
    val type: String,
    val trashed: Boolean,
    val name: String,
    val note: String,
    val email: String,
    val username: String,
    val password: String,
    val urls: List<String>,
    val totpUri: String,
    val extraFields: List<Pair<String, String>>,
) {
    override fun toString(): String = "ProtonPassItem"
}

internal fun ProtonPassItem.toEntry(): PasswordEntity? {
    val siteName = name.ifBlank { urls.firstOrNull()?.urlHost().orEmpty() }
    if (trashed || siteName.isBlank()) return null
    return when (type) {
        "login" -> loginEntry(siteName)
        "note" -> PasswordEntity(siteName = siteName, password = "", notes = notesWith(extraFields))
        "wifi" ->
            PasswordEntity(siteName = siteName, password = password, notes = notesWith(extraFields))
        else -> null
    }
}

internal fun List<ProtonPassItem>.toImportResult(): GooglePasswordCsv.Result {
    if (size > BackupCodec.MAX_ENTRIES) throw BackupException.TooLarge()
    val entries = mapNotNull(ProtonPassItem::toEntry)
    return GooglePasswordCsv.Result(entries, skipped = size - entries.size)
}

private fun ProtonPassItem.loginEntry(siteName: String): PasswordEntity {
    val primary = urls.indexOfFirst { it.isNotBlank() && GooglePasswordCsv.validUrl(it.trim()) }
    val fields = buildList {
        if (email.isNotBlank()) add("Username" to username)
        urls.forEachIndexed { index, url -> if (index != primary) add("URL" to url) }
        add("TOTP" to totpUri)
        addAll(extraFields)
    }
    return PasswordEntity(
        siteName = siteName,
        url = urls.getOrNull(primary)?.trim().orEmpty(),
        username = email.ifBlank { username },
        password = password,
        notes = notesWith(fields),
    )
}

private fun ProtonPassItem.notesWith(fields: List<Pair<String, String>>): String {
    val extras =
        fields
            .filter { (label, value) -> label.isNotBlank() && value.isNotBlank() }
            .joinToString("\n") { (label, value) -> "$label: $value" }
    if (extras.isEmpty()) return note
    return if (note.isBlank()) extras else "$note\n\n$extras"
}

private fun String.urlHost(): String? =
    try {
        val url = trim()
        URI(if ("://" in url) url else "https://$url").host
    } catch (_: URISyntaxException) {
        null
    }
