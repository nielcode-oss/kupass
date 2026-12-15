package com.nielcode.kupass.data.backup

internal object ProtonPassCsv {
    private val required = setOf("type", "name", "email", "username", "password", "vault")

    fun isHeader(raw: List<String>): Boolean = raw.map(::columnName).containsAll(required)

    fun decode(header: List<String>, reader: CsvReader): GooglePasswordCsv.Result {
        val columns = header.map(::columnName).withIndex().associate { it.value to it.index }
        val items = buildList {
            while (true) {
                val row = reader.nextRow() ?: break
                if (size == BackupCodec.MAX_ENTRIES) throw BackupException.TooLarge()
                fun cell(column: String): String = columns[column]?.let(row::getOrNull).orEmpty()
                add(
                    ProtonPassItem(
                        type = cell("type"),
                        trashed = false,
                        name = cell("name"),
                        note = cell("note"),
                        email = cell("email"),
                        username = cell("username"),
                        password = cell("password"),
                        urls = cell("url").split(", "),
                        totpUri = cell("totp"),
                        extraFields = emptyList(),
                    )
                )
            }
        }
        return items.toImportResult()
    }

    private fun columnName(cell: String): String =
        cell.removePrefix("\uFEFF").trim().trim('"', '\'', '`').trim().lowercase()
}
