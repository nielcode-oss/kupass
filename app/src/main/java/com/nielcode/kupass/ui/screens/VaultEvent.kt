package com.nielcode.kupass.ui.screens

import android.content.Context
import com.nielcode.kupass.R
import com.nielcode.kupass.ui.screens.data.BackupViewModel.ImportFormat

/** One-shot results from [HomeViewModel] that the UI shows once (e.g. as a toast). */
sealed interface VaultEvent {
    data object ExportSucceeded : VaultEvent

    data object ExportFailed : VaultEvent

    data object NothingToExport : VaultEvent

    /** [skipped] counts duplicates and invalid rows that were not inserted. */
    data class ImportSucceeded(val imported: Int, val skipped: Int) : VaultEvent

    data object ImportFailed : VaultEvent

    data object ImportReadFailed : VaultEvent

    data object ImportStoreFailed : VaultEvent

    data object CsvImportFailed : VaultEvent

    /** The file is not the [format] the user chose in Data › Import. */
    data class ImportWrongFormat(val format: ImportFormat) : VaultEvent

    data object ImportTooLarge : VaultEvent

    data object BackupFromOtherDevice : VaultEvent

    data object BackupUnsupported : VaultEvent

    data object VaultReadFailed : VaultEvent
}

/** User-facing text for [event]. */
fun VaultEvent.message(context: Context): String =
    when (this) {
        VaultEvent.ExportSucceeded -> context.getString(R.string.toast_success_export)
        VaultEvent.ExportFailed -> context.getString(R.string.toast_failed_export)
        VaultEvent.NothingToExport -> context.getString(R.string.toast_no_data)
        is VaultEvent.ImportSucceeded -> importResult(context)

        VaultEvent.ImportFailed -> context.getString(R.string.toast_failed_import)
        VaultEvent.ImportReadFailed -> context.getString(R.string.toast_import_read_failed)
        VaultEvent.ImportStoreFailed -> context.getString(R.string.toast_import_store_failed)
        VaultEvent.CsvImportFailed -> context.getString(R.string.toast_failed_csv_import)
        is VaultEvent.ImportWrongFormat -> context.getString(format.wrongFormatMessage())

        VaultEvent.ImportTooLarge -> context.getString(R.string.toast_import_too_large)
        VaultEvent.BackupFromOtherDevice -> context.getString(R.string.toast_backup_foreign_device)
        VaultEvent.BackupUnsupported -> context.getString(R.string.toast_backup_unsupported)
        VaultEvent.VaultReadFailed -> context.getString(R.string.toast_vault_read_failed)
    }

private fun ImportFormat.wrongFormatMessage(): Int =
    when (this) {
        ImportFormat.Kupass -> R.string.toast_import_not_kupass
        ImportFormat.Google -> R.string.toast_import_not_google
        ImportFormat.Proton -> R.string.toast_import_not_proton
        // Auto accepts every format, so it never refuses a file.
        ImportFormat.Auto -> R.string.toast_failed_import
    }

private fun VaultEvent.ImportSucceeded.importResult(context: Context): String {
    val result =
        context.resources.getQuantityString(R.plurals.toast_import_result, imported, imported)
    if (skipped == 0) return result
    val skippedText =
        context.resources.getQuantityString(R.plurals.toast_import_skipped, skipped, skipped)
    return "$result $skippedText"
}
