# NW-ScriptId: ps-20261026-selective-chat-packet-smoke
# NW-Revision: 7
# Focused product tests; does not open the tray, use clipboard, or upload.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Repo,
    [Parameter(Mandatory)][string]$EvidenceRoot,
    [Parameter(Mandatory)][string]$ExpectedHead
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if (-not $IsWindows) { throw 'WINDOWS_REQUIRED' }

$Repo = [IO.Path]::GetFullPath($Repo)
$Git = (Get-Command git.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$Head = (& $Git -C $Repo rev-parse HEAD).Trim()
$Dirty = @(& $Git -C $Repo status --porcelain=v1 --untracked-files=all)
if ($LASTEXITCODE -ne 0 -or $Head -cne $ExpectedHead -or $Dirty.Count -ne 0) {
    throw 'EXACT_CLEAN_SOURCE_REQUIRED'
}
if (-not (Test-Path -LiteralPath $EvidenceRoot -PathType Container)) {
    throw 'EXISTING_EVIDENCE_ROOT_REQUIRED'
}
$Run = Join-Path $EvidenceRoot (
    'chat-packet-qualification-' + [guid]::NewGuid().ToString('N').Substring(0,8))
$null = New-Item -ItemType Directory -Path $Run -ErrorAction Stop
$Logs = Join-Path $Run 'logs'
$null = New-Item -ItemType Directory -Path $Logs -ErrorAction Stop
$OutboxExe = Join-Path $Repo 'tools\Nobodyworld.ArtifactHandoff.Outbox\bin\Release\net10.0-windows\nw-artifact-outbox.exe'
$InspectorExe = Join-Path $Repo 'src\Nobodyworld.ArtifactHandoff\bin\Release\net10.0\nw-artifact-handoff.exe'
$Publish = Join-Path $Repo 'scripts\Publish-ChatArtifact.ps1'
foreach ($Path in @($OutboxExe,$InspectorExe,$Publish)) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "BUILT_TOOL_MISSING: $Path"
    }
}
$Pass = 0
$Failure = $null
$State = 'BLOCKED'
$ExpectedCompletionUtc = $null
$ObservedCompletionUtc = $null
$ObservedFirstHandled = $null
$ObservedFirstHandleKind = $null
function Assert([bool]$Ok,[string]$Code) {
    if (-not $Ok) { throw $Code }
}
function Check-Zip {
    param([string]$Path,[hashtable]$ExpectedText,[string[]]$ExpectedArtifacts)
    $Stream = [IO.File]::OpenRead($Path)
    $Zip = [IO.Compression.ZipArchive]::new(
        $Stream,[IO.Compression.ZipArchiveMode]::Read,$false)
    try {
        $Names = @($Zip.Entries | ForEach-Object { $_.FullName })
        $ExpectedNames = @($ExpectedArtifacts) + @($ExpectedText.Keys) + @('manifest.json')
        Assert ($Names.Count -eq $ExpectedNames.Count) 'ZIP_ENTRY_COUNT_MISMATCH'
        foreach ($Name in $ExpectedNames) {
            Assert ($Name -cin $Names) "ZIP_ENTRY_MISSING_$Name"
        }
        foreach ($Name in $ExpectedText.Keys) {
            $Entry = $Zip.GetEntry($Name)
            $Reader = [IO.StreamReader]::new($Entry.Open(),[Text.Encoding]::UTF8)
            try {
                $Text = $Reader.ReadToEnd()
                Assert ($Text -ceq $ExpectedText[$Name]) "ZIP_TEXT_MISMATCH_$Name"
            }
            finally { $Reader.Dispose() }
        }
        $ManifestEntry = $Zip.GetEntry('manifest.json')
        $Reader = [IO.StreamReader]::new($ManifestEntry.Open(),[Text.Encoding]::UTF8)
        try { $Manifest = $Reader.ReadToEnd() | ConvertFrom-Json }
        finally { $Reader.Dispose() }
        Assert ($Manifest.SelectionPolicy -ceq 'EXPLICIT_FILES_ONLY_NO_RECURSION') 'MANIFEST_POLICY'
        Assert ($Manifest.SourcePathsInManifest -eq $false) 'MANIFEST_PATH_POLICY'
        Assert (@($Manifest.Artifacts).Count -eq $ExpectedArtifacts.Count) 'MANIFEST_COUNT'
        foreach ($Declared in @($Manifest.Artifacts) + @($Manifest.ExecutionFileSources)) {
            Assert ($Declared.ZipEntry -cin $Names) 'MANIFEST_MEMBER_MISSING'
            $Member = $Zip.GetEntry($Declared.ZipEntry)
            $Src = $Member.Open()
            $Hash = [Security.Cryptography.SHA256]::Create()
            try {
                $Digest = [Convert]::ToHexString($Hash.ComputeHash($Src)).ToLowerInvariant()
                Assert ($Digest -ceq $Declared.Sha256) 'MEMBER_HASH_MISMATCH'
            }
            finally { $Hash.Dispose(); $Src.Dispose() }
        }
        Assert (-not ($Names | Where-Object { $_ -match 'UNSELECTED' })) 'UNSELECTED_FILE_LEAKED'
    }
    finally { $Zip.Dispose(); $Stream.Dispose() }
}
try {
    $A = Join-Path $Run 'included-a.txt'
    $B = Join-Path $Run 'included-b.json'
    $Excluded = Join-Path $Run 'UNSELECTED-private.txt'
    [IO.File]::WriteAllText($A,'INCLUDED_A',[Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText($B,'{"ok":true}',[Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText($Excluded,'DO_NOT_SHARE',[Text.UTF8Encoding]::new($false))
    $Command = 'pwsh -NoProfile -File .\qualification.ps1'
    $Output = 'PASS 17 checks; FAIL 0'
    $ExpectedCompletionUtc = [DateTime]::UtcNow.AddSeconds(-1)
    $Base = @{
        ArtifactPaths = @($A,$B)
        ContextKey = 'sys-artifact-handoff.packet'
        ContextLabel = 'Explicit packet qualification'
        OriginRepo = 'Nobodyworld/sys-artifact-handoff'
        RunId = 'chat-packet-fixture'
        CompletedUtc = $ExpectedCompletionUtc.ToString('O')
        QueueRoot = $Run
        OutboxExe = $OutboxExe
        InspectorExe = $InspectorExe
        NoShow = $true
    }

    $Preview = & $Publish @Base -CommandText $Command -OutputText $Output -PreviewOnly
    Assert ($Preview.Status -ceq 'PREVIEW_ONLY_NOT_PUBLISHED') 'PREVIEW_FAILED'
    Assert (-not (Test-Path -LiteralPath (Join-Path $Run 'packets'))) 'PREVIEW_CREATED_PACKET'
    Assert (-not (Test-Path -LiteralPath (Join-Path $Run 'outbox.json'))) 'PREVIEW_ENQUEUED'
    Write-Host 'PASS preview does not package or enqueue'
    $Pass++

    foreach ($Case in @('wrong-pin','changed-output','changed-file','single-file')) {
        $Bad = @{} + $Base
        $BadOutput = $Output
        $Expected = $Preview.SelectionSha256
        if ($Case -ceq 'wrong-pin') { $Expected = '0' * 64 }
        if ($Case -ceq 'changed-output') { $BadOutput += ' CHANGED' }
        if ($Case -ceq 'changed-file') {
            [IO.File]::WriteAllText($A,'CHANGED',[Text.UTF8Encoding]::new($false))
        }
        if ($Case -ceq 'single-file') { $Bad.ArtifactPaths = @($A) }
        $Refused = $false
        try {
            if ($Case -ceq 'single-file') {
                & $Publish @Bad -ExpectedSelectionSha256 $Expected *> (Join-Path $Logs "$Case.txt")
            } else {
                & $Publish @Bad -CommandText $Command -OutputText $BadOutput -ExpectedSelectionSha256 $Expected *> (Join-Path $Logs "$Case.txt")
            }
        }
        catch {
            $ExpectedError = if ($Case -ceq 'single-file') {
                'EXPECTED_SELECTION_REQUIRES_PACKET_PUBLICATION'
            } else { 'PACKET_SELECTION_CHANGED_OR_NOT_EXPLICITLY_APPROVED' }
            $Refused = $_.Exception.Message -eq $ExpectedError
        }
        finally {
            if ($Case -ceq 'changed-file') {
                [IO.File]::WriteAllText($A,'INCLUDED_A',[Text.UTF8Encoding]::new($false))
            }
        }
        Assert $Refused "REVIEW_PIN_REFUSAL_MISSING_$Case"
        Assert (-not (Test-Path -LiteralPath (Join-Path $Run 'packets'))) 'REVIEW_REFUSAL_CREATED_PACKET'
        Assert (-not (Test-Path -LiteralPath (Join-Path $Run 'outbox.json'))) 'REVIEW_REFUSAL_ENQUEUED'
    }
    Write-Host 'PASS reviewed selection refused before packet/queue mutation'
    $Pass++

    $PublishedLog = Join-Path $Logs 'publish.txt'
    $Published = & $Publish @Base -CommandText $Command -OutputText $Output -ExpectedSelectionSha256 $Preview.SelectionSha256 -PassThru 6> $PublishedLog
    $Reply = @(& $OutboxExe status --root $Run) |
        ConvertFrom-Json -ErrorAction Stop
    Assert ($LASTEXITCODE -eq 0 -and $Reply.Pending -eq 1) 'QUEUE_AFTER_PACKAGE'
    $Item = @($Reply.Items | Where-Object { $_.ContextKey -ceq $Base.ContextKey })
    Assert ($Item.Count -eq 1 -and $Item[0].FileName -like 'chat-evidence-*.zip') 'ONE_PACKET_EXPECTED'
    $PacketLine = @(Get-Content -LiteralPath $PublishedLog |
        Where-Object { $_ -like 'OUTBOX_PACKET=*' })
    Assert ($PacketLine.Count -eq 1) 'PACKET_PATH_NOT_REPORTED'
    $PacketPath = [string]$PacketLine[0].Substring('OUTBOX_PACKET='.Length)
    Assert ((Test-Path -LiteralPath $PacketPath -PathType Leaf)) 'PACKET_MISSING'
    Assert ($Published.SchemaVersion -eq 1 -and
        $Published.Status -ceq 'QUEUED_LOCALLY_VERIFIED' -and
        $Published.BrowserUpload -ceq 'NOT_VERIFIED' -and
        $Published.SelectionSha256 -ceq $Preview.SelectionSha256 -and
        $Published.ContextKey -ceq $Base.ContextKey -and
        $Published.ContextLabel -ceq $Base.ContextLabel -and
        $Published.OriginRepo -ceq $Base.OriginRepo -and
        $Published.RunId -ceq $Base.RunId -and
        $Published.Items.Count -eq 1 -and
        $Published.Items[0].Id -ceq $Item[0].Id -and
        $Published.Items[0].Sha256 -ceq $Item[0].Sha256 -and
        $Published.Items[0].ItemStatus -ceq 'READY' -and
        $Published.Items[0].FileName -ceq $Item[0].FileName -and
        $Published.Items[0].PSObject.Properties.Name -cnotcontains 'FilePath' -and
        (Get-FileHash -LiteralPath $PacketPath -Algorithm SHA256).Hash -ieq
            $Published.Items[0].Sha256) 'STRUCTURED_PUBLICATION_RECEIPT_MISMATCH'
    # Read the actual wire representation rather than comparing an implicitly
    # JSON-converted DateTime with a PowerShell string-to-DateTime cast. Those
    # conversions may normalize to different local/UTC wall clocks. Compare
    # exact UTC ticks, preserve the seven-digit precision, and require null
    # handling fields separately. Works with PowerShell 7.4+ without -DateKind.
    $QueueDocument = [System.Text.Json.JsonDocument]::Parse(
        [IO.File]::ReadAllText((Join-Path $Run 'outbox.json')),
        [System.Text.Json.JsonDocumentOptions]::new())
    try {
        $StoredItems = @(foreach ($Entry in $QueueDocument.RootElement.GetProperty('Items').EnumerateArray()) {
            if ($Entry.GetProperty('Id').GetString() -ceq $Published.Items[0].Id) {
                $Entry
            }
        })
        Assert ($StoredItems.Count -eq 1) 'PERSISTED_PUBLICATION_ITEM_MISMATCH'
        $Completion = $StoredItems[0].GetProperty('CompletedUtc')
        $ObservedCompletionUtc = $Completion.GetRawText()
        $ObservedFirstHandled = $StoredItems[0].GetProperty('FirstHandledUtc').GetRawText()
        $ObservedFirstHandleKind = $StoredItems[0].GetProperty('FirstHandleKind').GetRawText()
        Assert ($Completion.ValueKind -eq [System.Text.Json.JsonValueKind]::String) 'PRODUCER_COMPLETION_MISSING'
        $ActualCompletionUtc = $Completion.GetDateTime()
        Assert ($ActualCompletionUtc.Kind -eq [DateTimeKind]::Utc -and
            $ActualCompletionUtc.Ticks -eq $ExpectedCompletionUtc.Ticks) 'PRODUCER_COMPLETION_UTC_MISMATCH'
        Assert ($ObservedFirstHandled -ceq 'null' -and
            $ObservedFirstHandleKind -ceq 'null') 'PRODUCER_UNREAD_STATE_MISMATCH'
    }
    finally { $QueueDocument.Dispose() }
    Write-Host 'PASS structured receipt matches independently read queue and packet'
    $Pass++
    $ExpectedText = @{
        'powershell/command.txt' = $Command
        'powershell/output.txt' = $Output
    }
    Check-Zip -Path $PacketPath -ExpectedText $ExpectedText -ExpectedArtifacts @(
        'artifacts/01-included-a.txt','artifacts/02-included-b.json')
    Write-Host 'PASS explicit artifacts and command/output retained byte-for-byte'
    $Pass++

    # A repeated producer publication of identical reviewed content must reuse
    # the same verified ZIP and existing queue entry, not accumulate duplicates.
    $FirstHash = (Get-FileHash -LiteralPath $PacketPath -Algorithm SHA256).Hash
    $CountBeforeRetry = @(
        Get-ChildItem -LiteralPath (Join-Path $Run 'packets') -File
    ).Count
    $RetryLog = Join-Path $Logs 'retry-publish.txt'
    $RetryReceipt = & $Publish @Base -CommandText $Command -OutputText $Output -ExpectedSelectionSha256 $Preview.SelectionSha256 -PassThru 6> $RetryLog
    $RetryPaths = @(Get-Content -LiteralPath $RetryLog |
        Where-Object { $_ -like 'OUTBOX_PACKET=*' })
    Assert ($RetryPaths.Count -eq 1) 'RETRY_PACKET_NOT_REPORTED'
    $RetryPath = $RetryPaths[0].Substring('OUTBOX_PACKET='.Length)
    $RetryStatus = & $OutboxExe status --root $Run | ConvertFrom-Json
    Assert ($LASTEXITCODE -eq 0 -and
        $RetryPath -ceq $PacketPath -and
        $RetryStatus.Items.Count -eq 1 -and
        $RetryReceipt.Items.Count -eq 1 -and
        $RetryReceipt.Items[0].Id -ceq $Published.Items[0].Id -and
        $RetryReceipt.SelectionSha256 -ceq $Published.SelectionSha256 -and
        @(Get-ChildItem -LiteralPath (Join-Path $Run 'packets') -File).Count -eq
            $CountBeforeRetry -and
        (Get-FileHash -LiteralPath $PacketPath -Algorithm SHA256).Hash -ceq
            $FirstHash) 'RETRY_CREATED_DUPLICATE_OR_CHANGED_BYTES'
    Write-Host 'PASS exact retry reuses byte-verified ZIP and one queued item'
    $Pass++

    $CountBefore = @(Get-ChildItem -LiteralPath (Join-Path $Run 'packets') -File).Count
    $Rejected = $false
    $Bad = @{}
    foreach ($Key in $Base.Keys) { $Bad[$Key] = $Base[$Key] }
    $Bad.ArtifactPaths = @($A,$Excluded,$Run)
    try {
        & $Publish @Bad -CommandText $Command *> (Join-Path $Logs 'negative.txt')
    }
    catch { $Rejected = $true }
    Assert $Rejected 'INVALID_DIRECTORY_WAS_NOT_REFUSED'
    Assert (@(Get-ChildItem -LiteralPath (Join-Path $Run 'packets') -File).Count -eq $CountBefore) 'REFUSAL_CREATED_PACKET'
    Write-Host 'PASS invalid source rejected before creating packet'
    $Pass++

    $CmdFile = Join-Path $Run 'executed-command.ps1'
    $OutputFile = Join-Path $Run 'reviewed-output.txt'
    [IO.File]::WriteAllText($CmdFile, $Command, [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText($OutputFile, $Output, [Text.UTF8Encoding]::new($false))
    $FileBase = @{}
    foreach ($Key in $Base.Keys) { $FileBase[$Key] = $Base[$Key] }
    $FileBase.RunId = 'file-result-example'
    $FileBase.ContextKey = 'sys-artifact-handoff.files'
    $FileLog = Join-Path $Logs 'file-result-publish.txt'
    & $Publish @FileBase -CommandFile $CmdFile -OutputFile $OutputFile *> $FileLog
    $FileLine = @(Get-Content -LiteralPath $FileLog |
        Where-Object { $_ -like 'OUTBOX_PACKET=*' })
    Assert ($FileLine.Count -eq 1) 'FILE_RESULT_PACKET_NOT_REPORTED'
    $FileZip = [string]$FileLine[0].Substring('OUTBOX_PACKET='.Length)
    Check-Zip -Path $FileZip -ExpectedText @{
        'powershell/command.txt' = $Command
        'powershell/output.txt' = $Output
    } -ExpectedArtifacts @('artifacts/01-included-a.txt','artifacts/02-included-b.json')
    Write-Host 'PASS explicit command/output files retained and attributed'
    $Pass++

    # Simulates the exact field names supplied by accepted Invoke-NwCli;
    # the result is consumed as inert structured data, never executed.
    $Cli = [pscustomobject]@{
        FilePath = 'pwsh.exe'
        Arguments = @('-NoProfile','-File','.\qualification.ps1')
        StandardOutput = 'TOOLKIT_STDOUT_PASS'
        StandardError = 'TOOLKIT_STDERR_REVIEW'
        ExitCode = 0
        TimedOut = $false
        Succeeded = $true
        OutputCaptureIncomplete = $false
    }
    $CliBase = @{}
    foreach ($Key in $Base.Keys) { $CliBase[$Key] = $Base[$Key] }
    $CliBase.RunId = 'cli-result-example'
    $CliBase.ContextKey = 'sys-artifact-handoff.cli'
    $CliLog = Join-Path $Logs 'toolkit-publish.txt'
    & $Publish @CliBase -CliResult $Cli *> $CliLog
    $CliLine = @(Get-Content -LiteralPath $CliLog |
        Where-Object { $_ -like 'OUTBOX_PACKET=*' })
    Assert ($CliLine.Count -eq 1) 'CLI_PACKET_NOT_REPORTED'
    $CliZip = [string]$CliLine[0].Substring('OUTBOX_PACKET='.Length)
    $Stream = [IO.File]::OpenRead($CliZip)
    $Archive = [IO.Compression.ZipArchive]::new(
        $Stream,[IO.Compression.ZipArchiveMode]::Read,$false)
    try {
        foreach ($Name in @('powershell/command.txt','powershell/output.txt',
                'powershell/stderr.txt','powershell/execution.json','manifest.json')) {
            Assert ($null -ne $Archive.GetEntry($Name)) "CLI_MEMBER_MISSING_$Name"
        }
        $ObservedText = @{}
        foreach ($Name in @('powershell/command.txt','powershell/output.txt',
                'powershell/stderr.txt','powershell/execution.json')) {
            $Reader = [IO.StreamReader]::new(
                $Archive.GetEntry($Name).Open(),[Text.Encoding]::UTF8)
            try { $ObservedText[$Name] = $Reader.ReadToEnd() }
            finally { $Reader.Dispose() }
        }
        Assert ($ObservedText['powershell/command.txt'] -match 'pwsh\.exe' -and
            $ObservedText['powershell/command.txt'] -match 'NoProfile') 'CLI_COMMAND_NOT_RECORDED'
        Assert ($ObservedText['powershell/output.txt'] -ceq 'TOOLKIT_STDOUT_PASS') 'CLI_STDOUT_MISMATCH'
        Assert ($ObservedText['powershell/stderr.txt'] -ceq 'TOOLKIT_STDERR_REVIEW') 'CLI_STDERR_MISMATCH'
        $Execution = $ObservedText['powershell/execution.json'] | ConvertFrom-Json
        Assert ($Execution.ExitCode -eq 0 -and $Execution.TimedOut -eq $false -and
            $Execution.OutputCaptureIncomplete -eq $false) 'CLI_EXECUTION_METADATA_MISMATCH'
    }
    finally { $Archive.Dispose(); $Stream.Dispose() }
    Write-Host 'PASS Toolkit-compatible result metadata/stdout/stderr packaged'
    $Pass++
    # Unannotated single-file requests remain zero-copy, including when the
    # optional origin/run and new receipt switch are not used.
    $Single = @{} + $Base
    $Single.ArtifactPaths = @($A)
    $Single.ContextKey = 'sys-artifact-handoff.single'
    $Single.Remove('OriginRepo')
    $Single.Remove('RunId')
    $BeforeSingle = @(Get-ChildItem -LiteralPath (Join-Path $Run 'packets') -File).Count
    $SingleReceipt = & $Publish @Single -PassThru 6> (Join-Path $Logs 'single.txt')
    $Legacy = @(& $Publish @Single 6> (Join-Path $Logs 'single-retry.txt'))
    $SingleQueue = & $OutboxExe status --root $Run | ConvertFrom-Json
    $SingleItem = @($SingleQueue.Items | Where-Object { $_.ContextKey -ceq $Single.ContextKey })
    Assert ($LASTEXITCODE -eq 0 -and $Legacy.Count -eq 0 -and
        $SingleReceipt.Status -ceq 'QUEUED_LOCALLY_VERIFIED' -and
        $null -eq $SingleReceipt.SelectionSha256 -and
        $SingleReceipt.Items.Count -eq 1 -and $SingleItem.Count -eq 1 -and
        $SingleReceipt.Items[0].Id -ceq $SingleItem[0].Id -and
        $SingleReceipt.Items[0].FileName -ceq 'included-a.txt' -and
        (Get-FileHash -LiteralPath $A -Algorithm SHA256).Hash -ieq $SingleReceipt.Items[0].Sha256 -and
        @(Get-ChildItem -LiteralPath (Join-Path $Run 'packets') -File).Count -eq $BeforeSingle) 'SINGLE_FILE_OR_LEGACY_COMPATIBILITY_MISMATCH'
    Write-Host 'PASS single-file receipt and legacy zero-copy retry'
    $Pass++
    Assert ($Pass -eq 9) 'EXPECTED_PACKET_CHECK_COUNT_MISMATCH'
    $State = 'PASS'
}
catch {
    $Failure = $_.Exception.Message
    Write-Host "PACKET_TEST_ERROR=$Failure"
}
finally {
    $Hashes = [ordered]@{}
    foreach ($Log in @(Get-ChildItem -LiteralPath $Logs -File)) {
        $Hashes[$Log.Name] = (Get-FileHash -LiteralPath $Log.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    [pscustomobject]@{
        SchemaVersion = 1
        SourceHead = $ExpectedHead
        Qualification = $State
        ChecksPassed = $Pass
        ExpectedChecks = 9
        Failure = $Failure
        ExpectedCompletionUtc = $(if ($null -ne $ExpectedCompletionUtc) { $ExpectedCompletionUtc.ToString('O') } else { $null })
        ObservedCompletionJson = $ObservedCompletionUtc
        ObservedFirstHandledJson = $ObservedFirstHandled
        ObservedFirstHandleKindJson = $ObservedFirstHandleKind
        LogSha256 = $Hashes
        ClipboardModified = $false
        BrowserUploadAttempted = $false
    } | ConvertTo-Json -Depth 6 |
        Set-Content -LiteralPath (Join-Path $Run 'packet-qualification.json') -Encoding utf8
    Write-Host "CHAT_PACKET_QUALIFICATION=$State"
    Write-Host "CHAT_PACKET_TESTS_PASS=$Pass"
    Write-Host "EVIDENCE=$Run"
}
if ($State -cne 'PASS') { throw "CHAT_PACKET_TEST_BLOCKED: $Failure" }