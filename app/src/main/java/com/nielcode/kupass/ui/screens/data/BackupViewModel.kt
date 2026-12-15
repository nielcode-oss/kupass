package com.nielcode.kupass.ui.screens.data

import android.content.ContentResolver
import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import com.nielcode.kupass.data.backup.BackupCodec
import com.nielcode.kupass.data.backup.BackupException
import com.nielcode.kupass.data.backup.BackupInput
import com.nielcode.kupass.data.backup.GooglePasswordCsv
import com.nielcode.kupass.data.backup.ProtonPassArchive
import com.nielcode.kupass.data.backup.ProtonPassJson
import com.nielcode.kupass.data.backup.ProtonPassPgp
import com.nielcode.kupass.data.repository.PasswordRepository
import com.nielcode.kupass.di.appContainer
import com.nielcode.kupass.security.EntryAuthenticationViewModel
import com.nielcode.kupass.security.ExportConsent
import com.nielcode.kupass.ui.screens.VaultEvent
import com.nielcode.kupass.ui.screens.recoverable
import java.io.BufferedInputStream
import java.io.IOException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

enum class BackupOperation {
    Import,
    Export,
}

/**
 * ViewModel for backup export and import: holds the backup password only as long as needed, prompts
 * for the password of encrypted backups, and reports results as [VaultEvent]s.
 */
class BackupViewModel(
    private val repository: PasswordRepository,
    private val contentResolver: ContentResolver,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val cpuDispatcher: CoroutineDispatcher = Dispatchers.Default,
    private val authentication: EntryAuthenticationViewModel? = null,
) : ViewModel() {

    private val _events = Channel<VaultEvent>(Channel.BUFFERED)

    /** One-shot results for the UI; each event is delivered once. */
    val events: Flow<VaultEvent> = _events.receiveAsFlow()

    /** Backup password held only between the password dialog and the file picker result. */
    private var pendingExportPassword: CharArray? = null
    private var importJob: Job? = null
    private var pendingExportToken: Long? = null

    private val _importPrompt = MutableStateFlow<ImportPrompt?>(null)

    /** Non-null while an encrypted backup is waiting for its password. */
    val importPrompt: StateFlow<ImportPrompt?> = _importPrompt.asStateFlow()

    private val _backupBusy = MutableStateFlow(false)

    /** True during reads, parsing, crypto, and writes; blocks duplicate operations. */
    val backupBusy: StateFlow<Boolean> = _backupBusy.asStateFlow()
    private val _operation = MutableStateFlow<BackupOperation?>(null)
    val operation: StateFlow<BackupOperation?> = _operation.asStateFlow()

    private val _progress = MutableStateFlow<BackupProgress?>(null)
    val progress: StateFlow<BackupProgress?> = _progress.asStateFlow()

    private val operationPending: Boolean
        get() = _backupBusy.value || _importPrompt.value != null

    init {
        authentication?.let { owner ->
            viewModelScope.launch {
                owner.state.collect { clearRevokedExport() }
            }
        }
    }

    /** Step 1 of export: remember the chosen password until the user picks a file. */
    fun prepareExport(password: CharArray) {
        val consent = authentication?.state?.value?.export
        if (
            consent?.phase != ExportConsent.Phase.Picker ||
                operationPending ||
                password.size < BackupCodec.MIN_PASSWORD_LENGTH
        ) {
            password.fill('\u0000')
            cancelExport()
            return
        }
        pendingExportPassword?.fill('\u0000')
        pendingExportPassword = password
        pendingExportToken = consent.token
    }

    /** The user dismissed the file picker. */
    fun cancelExport() {
        pendingExportPassword?.fill('\u0000')
        pendingExportPassword = null
        pendingExportToken = null
    }

    private fun clearRevokedExport() {
        val token = pendingExportToken ?: return
        if (authentication?.state?.value?.export?.token != token) cancelExport()
    }

    /** Step 2 of export: write an encrypted v2 backup to [uri]. */
    fun exportPasswords(uri: Uri) {
        if (operationPending) {
            cancelExport()
            return
        }
        val password = pendingExportPassword ?: return
        val token = pendingExportToken
        pendingExportPassword = null
        pendingExportToken = null
        if (authentication?.consumeExportForWrite(token) == true) {
            _operation.value = BackupOperation.Export
            _backupBusy.value = true
            viewModelScope.launch(start = CoroutineStart.UNDISPATCHED) {
                try {
                    _events.send(
                        recoverable { writeBackup(uri, password) } ?: VaultEvent.ExportFailed
                    )
                } catch (_: BackupException) {
                    _events.send(VaultEvent.ExportFailed)
                } finally {
                    password.fill('\u0000')
                    _backupBusy.value = false
                    _operation.value = null
                }
            }
        } else {
            password.fill('\u0000')
        }
    }

    private suspend fun writeBackup(uri: Uri, password: CharArray): VaultEvent {
        val allPasswords = repository.getAllPasswords().first()
        if (allPasswords.isEmpty()) return VaultEvent.NothingToExport
        val backup = withContext(cpuDispatcher) { BackupCodec.encode(allPasswords, password) }
        withContext(ioDispatcher) {
            val stream =
                contentResolver.openOutputStream(uri, "wt") ?: throw IOException("No output stream")
            stream.use { it.write(backup.toByteArray(Charsets.UTF_8)) }
        }
        return VaultEvent.ExportSucceeded
    }

    /**
     * Reads Kupass backups, Google CSV, or Proton Pass exports by content, regardless of the
     * provider's name or MIME. Any [format] other than [ImportFormat.Auto] refuses the others.
     */
    fun importPasswords(uri: Uri, format: ImportFormat = ImportFormat.Auto) {
        clearRevokedExport()
        val authState = authentication?.state?.value
        val nativeExportPending =
            authState?.pending?.action == EntryAuthenticationViewModel.Action.Export ||
                authState?.nativeRequest?.action == EntryAuthenticationViewModel.Action.Export
        val exportPending =
            pendingExportPassword != null || authState?.export != null || nativeExportPending
        if (operationPending || exportPending) return
        _operation.value = BackupOperation.Import
        _backupBusy.value = true
        importJob =
            viewModelScope
                .launch(start = CoroutineStart.UNDISPATCHED) {
                    try {
                        importFromFile(uri, format)
                    } catch (e: BackupException) {
                        _events.send(e.toEvent())
                    } finally {
                        _progress.value = null
                        _backupBusy.value = false
                        _operation.value = null
                        importJob = null
                    }
                }
                .takeIf { it.isActive }
    }

    private suspend fun importFromFile(uri: Uri, format: ImportFormat) {
        var archive: ProtonPassArchive.Content? = null
        try {
            val text = recoverable {
                withContext(ioDispatcher) {
                    val open = {
                        contentResolver.openInputStream(uri) ?: throw IOException("No input stream")
                    }
                    BufferedInputStream(open()).use {
                        if (BackupInput.isZip(it)) {
                            archive = ProtonPassArchive.read(it, open)
                            ""
                        } else BackupInput.read(it)
                    }
                }
            }
            if (text == null) {
                _events.send(VaultEvent.ImportReadFailed)
                return
            }
            if (format != ImportFormat.Auto && format != detectFormat(archive != null, text)) {
                _events.send(VaultEvent.ImportWrongFormat(format))
                return
            }
            when (val content = archive) {
                is ProtonPassArchive.Content.Json ->
                    decodeAndInsert {
                        archive = null
                        decodeProtonJson(content.bytes)
                    }
                is ProtonPassArchive.Content.Encrypted -> {
                    _importPrompt.value = ImportPrompt(ImportSource.ProtonPgp(content.armored))
                    archive = null
                }
                null -> {
                    if (withContext(cpuDispatcher) { BackupCodec.isPasswordProtected(text) }) {
                        _importPrompt.value = ImportPrompt(ImportSource.KupassBackup(text))
                    } else {
                        decodeAndInsert { decodeText(text, password = null) }
                    }
                }
            }
        } finally {
            // Keep ownership here until the passphrase prompt takes the encrypted bytes.
            when (val content = archive) {
                is ProtonPassArchive.Content.Json -> content.bytes.fill(0)
                is ProtonPassArchive.Content.Encrypted -> content.armored.fill(0)
                null -> Unit
            }
        }
    }

    /** Password or passphrase entered for the pending encrypted import. */
    fun submitImportPassword(password: CharArray) {
        val prompt = _importPrompt.value
        if (prompt == null || _backupBusy.value) {
            password.fill('\u0000')
            return
        }
        _operation.value = BackupOperation.Import
        _backupBusy.value = true
        importJob =
            viewModelScope
                .launch(start = CoroutineStart.UNDISPATCHED) {
                    try {
                        decodeAndInsert {
                            when (val source = prompt.source) {
                                is ImportSource.KupassBackup -> decodeText(source.content, password)
                                is ImportSource.ProtonPgp ->
                                    decodeProtonJson(
                                        ProtonPassPgp.decrypt(source.armored, password)
                                    )
                            }
                        }
                    } finally {
                        password.fill('\u0000')
                        _progress.value = null
                        _backupBusy.value = false
                        _operation.value = null
                        importJob = null
                    }
                }
                .takeIf { it.isActive }
    }

    fun cancelImport() {
        importJob?.cancel()
        _importPrompt.clearImportPrompt()
    }

    private suspend fun decodeAndInsert(decode: () -> GooglePasswordCsv.Result) {
        try {
            val decoded = withContext(cpuDispatcher) { decode() }
            val result = recoverable {
                val inserted =
                    repository.importPasswords(decoded.entries) { current, total ->
                        _progress.value = BackupProgress(current, total)
                    }
                inserted.copy(skipped = inserted.skipped + decoded.skipped)
            }
            _importPrompt.clearImportPrompt()
            _events.send(
                result?.let {
                    VaultEvent.ImportSucceeded(imported = it.imported, skipped = it.skipped)
                } ?: VaultEvent.ImportStoreFailed
            )
        } catch (_: BackupException.WrongPassword) {
            // Keep the prompt open so the user can retry.
            _importPrompt.value = _importPrompt.value?.copy(wrongPassword = true)
        } catch (e: BackupException) {
            _importPrompt.clearImportPrompt()
            _events.send(e.toEvent())
        }
    }

    override fun onCleared() {
        cancelExport()
        cancelImport()
    }

    /** The Data › Import option the user chose. */
    enum class ImportFormat {
        Auto,
        Kupass,
        Google,
        Proton,
    }

    /** An encrypted import waiting for its password or passphrase. */
    data class ImportPrompt(val source: ImportSource, val wrongPassword: Boolean = false) {
        val proton: Boolean
            get() = source is ImportSource.ProtonPgp
    }

    sealed interface ImportSource {
        data class KupassBackup(val content: String) : ImportSource {
            override fun toString(): String = "KupassBackup"
        }

        class ProtonPgp(val armored: ByteArray) : ImportSource
    }

    /** Progress of an ongoing import operation. */
    data class BackupProgress(val current: Int, val total: Int)

    companion object {
        val Factory: ViewModelProvider.Factory = viewModelFactory {
            initializer {
                val container = appContainer()
                BackupViewModel(container.passwordRepository, container.contentResolver)
            }
        }

        /** Native consent is activity-retained, never process-wide or saved. */
        fun factory(authentication: EntryAuthenticationViewModel): ViewModelProvider.Factory =
            viewModelFactory {
                initializer {
                    val container = appContainer()
                    BackupViewModel(
                        container.passwordRepository,
                        container.contentResolver,
                        authentication = authentication,
                    )
                }
            }
    }
}

private fun MutableStateFlow<BackupViewModel.ImportPrompt?>.clearImportPrompt() {
    val source = value?.source
    value = null
    if (source is BackupViewModel.ImportSource.ProtonPgp) source.armored.fill(0)
}

private fun isKupassJson(content: String): Boolean =
    content.firstOrNull { !it.isWhitespace() } in listOf('[', '{')

/** The same routing [BackupViewModel] uses to decode, so a specific option matches Auto. */
private fun detectFormat(zip: Boolean, text: String): BackupViewModel.ImportFormat =
    when {
        zip -> BackupViewModel.ImportFormat.Proton
        isKupassJson(text) -> BackupViewModel.ImportFormat.Kupass
        GooglePasswordCsv.isProtonPass(text) -> BackupViewModel.ImportFormat.Proton
        else -> BackupViewModel.ImportFormat.Google
    }

private fun decodeText(content: String, password: CharArray?): GooglePasswordCsv.Result =
    if (isKupassJson(content)) {
        GooglePasswordCsv.Result(BackupCodec.decode(content, password), skipped = 0)
    } else GooglePasswordCsv.decode(content)

private fun decodeProtonJson(bytes: ByteArray): GooglePasswordCsv.Result =
    try {
        ProtonPassJson.decode(BackupInput.utf8(bytes))
    } finally {
        bytes.fill(0)
    }

private fun BackupException.toEvent(): VaultEvent =
    when (this) {
        is BackupException.ForeignDevice -> VaultEvent.BackupFromOtherDevice
        is BackupException.Unsupported -> VaultEvent.BackupUnsupported
        is BackupException.TooLarge -> VaultEvent.ImportTooLarge
        is BackupException.InvalidCsv -> VaultEvent.CsvImportFailed
        else -> VaultEvent.ImportFailed
    }
