package com.nielcode.kupass.data.backup

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

internal object ProtonPassJson {
    private const val TRASHED = 2
    private val legacyVersion = listOf(1, 18, 0)
    private val supportedTypes = setOf("login", "note", "wifi")

    fun decode(json: String): GooglePasswordCsv.Result =
        try {
            val root = Json.parseToJsonElement(json.removePrefix("\uFEFF")).jsonObject
            val legacy = isLegacy(root.required("version").jsonPrimitive.content)
            val items = buildList {
                for (vault in root.required("vaults").jsonObject.values) {
                    for (item in vault.required("items").jsonArray) {
                        if (size == BackupCodec.MAX_ENTRIES) throw BackupException.TooLarge()
                        add(decodeItem(item, legacy))
                    }
                }
            }
            items.toImportResult()
        } catch (_: IllegalArgumentException) {
            // JSON exceptions may include part of the export.
            throw BackupException.Malformed()
        }

    private fun decodeItem(item: JsonElement, legacy: Boolean): ProtonPassItem {
        val trashed = item.required("state").jsonPrimitive.int == TRASHED
        val data = item.required("data")
        val type = data.required("type").jsonPrimitive.content
        if (trashed || type !in supportedTypes) {
            return ProtonPassItem(type, trashed, "", "", "", "", "", emptyList(), "", emptyList())
        }
        val metadata = data.required("metadata")
        val content = data.required("content")
        val urls =
            content.jsonObject["autofillUrls"]?.jsonArray?.map { it.text("url") }
                ?: content.jsonObject["urls"]?.jsonArray?.map { it.jsonPrimitive.content }.orEmpty()
        val extraFields = data.array("extraFields").mapNotNull(::decodeField)
        val wifiFields =
            if (type == "wifi") {
                listOf("SSID" to content.text("ssid"), "Security" to content.text("security")) +
                    content.array("sections").flatMap { section ->
                        section.array("sectionFields").mapNotNull(::decodeField)
                    }
            } else emptyList()

        return ProtonPassItem(
            type = type,
            trashed = false,
            name = metadata.text("name"),
            note = metadata.text("note"),
            email =
                if (legacy) content.text("username").ifBlank { content.text("itemEmail") }
                else content.text("itemEmail"),
            username = content.text("itemUsername"),
            password = content.text("password"),
            urls = urls,
            totpUri = content.text("totpUri"),
            extraFields = wifiFields + extraFields,
        )
    }

    private fun decodeField(field: JsonElement): Pair<String, String>? {
        val key =
            when (field.text("type")) {
                "text",
                "hidden" -> "content"
                "totp" -> "totpUri"
                "timestamp" -> "timestamp"
                else -> return null
            }
        val value = field.required("data").jsonObject[key]
        val contents =
            if (value is JsonObject) value.text("seconds")
            else value?.jsonPrimitive?.contentOrNull.orEmpty()
        return field.text("fieldName") to contents
    }

    private fun isLegacy(version: String): Boolean {
        val current = version.substringBefore('-').substringBefore('+').split('.')
        for ((index, minimum) in legacyVersion.withIndex()) {
            val part = current.getOrNull(index)?.toIntOrNull() ?: throw BackupException.Malformed()
            if (part != minimum) return part < minimum
        }
        return false
    }

    private fun JsonElement.required(key: String): JsonElement =
        jsonObject[key] ?: throw BackupException.Malformed()

    private fun JsonElement.text(key: String): String =
        jsonObject[key]?.jsonPrimitive?.contentOrNull.orEmpty()

    private fun JsonElement.array(key: String): List<JsonElement> =
        jsonObject[key]?.takeUnless { it is JsonNull }?.jsonArray.orEmpty()
}
