# NW-ScriptId: ps-20261026-explicit-chat-evidence-packet
# NW-Revision: 4
# Data-only, explicit allowlist: no directory scan, shell evaluation, or upload.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string[]]$ArtifactPaths,
    [Parameter(Mandatory)][string]$QueueRoot,
    [Parameter(Mandatory)][string]$OutboxExe,
    [Parameter(Mandatory)][string]$InspectorExe,
    [Parameter(Mandatory)][string]$ContextKey,
    [Parameter(Mandatory)][string]$ContextLabel,
    [string]$OriginRepo,
    [string]$RunId,
    [string]$CommandText,
    [string]$OutputText,
    [string]$CommandFile,
    [string]$OutputFile,
    [object]$CliResult,
    [switch]$PreviewOnly,
    [ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedSelectionSha256
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

$MaxPacketBytes = 512MB
$MaxInputBytes = 510MB
$MaxTextBytes = 1MB
$Utf8 = [Text.UTF8Encoding]::new($false)
if (-not $IsWindows) { throw 'WINDOWS_REQUIRED' }
if ($ArtifactPaths.Count -lt 1 -or $ArtifactPaths.Count -gt 32) {
    throw 'EXPLICIT_ARTIFACT_COUNT_REQUIRED_1_TO_32'
}
if (-not (Test-Path -LiteralPath $InspectorExe -PathType Leaf) -or
    -not (Test-Path -LiteralPath $OutboxExe -PathType Leaf)) {
    throw 'QUALIFIED_HANDOFF_BINARIES_REQUIRED'
}
$Manual = @('CommandText', 'OutputText', 'CommandFile', 'OutputFile')
if ($PSBoundParameters.ContainsKey('CliResult') -and
    @($Manual | Where-Object { $PSBoundParameters.ContainsKey($_) }).Count -gt 0) {
    throw 'CLI_RESULT_AND_MANUAL_EXECUTION_INPUTS_ARE_EXCLUSIVE'
}
if ($PSBoundParameters.ContainsKey('CommandFile') -and
    $PSBoundParameters.ContainsKey('CommandText')) { throw 'DUPLICATE_COMMAND_SOURCE' }
if ($PSBoundParameters.ContainsKey('OutputFile') -and
    $PSBoundParameters.ContainsKey('OutputText')) { throw 'DUPLICATE_OUTPUT_SOURCE' }
if ([string]::IsNullOrWhiteSpace($ContextKey) -or
    [string]::IsNullOrWhiteSpace($ContextLabel)) {
    throw 'EXPLICIT_CHAT_CONTEXT_REQUIRED'
}

# Delegate root and input admission to the existing qualified binaries.
$RootReply = & $OutboxExe status --root $QueueRoot
if ($LASTEXITCODE -ne 0 -or
    ($RootReply | ConvertFrom-Json -ErrorAction Stop).Status -cne 'LOCAL_QUEUE_ONLY') {
    throw 'OUTBOX_ROOT_REFUSED'
}
function Get-AdmittedSource {
    param([Parameter(Mandatory)][string]$Path)
    $RawReply = & $InspectorExe inspect --file $Path
    if ($LASTEXITCODE -ne 0) { throw 'UNSHAREABLE_SOURCE_REFUSED' }
    $Reply = $RawReply | ConvertFrom-Json -ErrorAction Stop
    if ($Reply.Status -cne 'INSPECTED' -or
        $Reply.Artifact.Sha256 -cnotmatch '^[0-9a-f]{64}$' -or
        $Reply.Artifact.Bytes -lt 0 -or $Reply.Artifact.Bytes -gt 512MB) {
        throw 'SOURCE_SNAPSHOT_INVALID'
    }
    return [pscustomobject]@{
        Path = $Path
        Name = [string]$Reply.Artifact.Name
        Bytes = [long]$Reply.Artifact.Bytes
        Sha256 = [string]$Reply.Artifact.Sha256
    }
}

$Seen = [Collections.Generic.HashSet[string]]::new(
    [StringComparer]::OrdinalIgnoreCase)
$Sources = [Collections.Generic.List[object]]::new()
$i = 0
foreach ($Path in $ArtifactPaths) {
    if (-not $Seen.Add($Path)) { throw 'DUPLICATE_EXPLICIT_ARTIFACT' }
    $Source = Get-AdmittedSource -Path $Path
    $i++
    $Sources.Add([pscustomobject]@{
        Entry = ('artifacts/{0:d2}-{1}' -f $i, $Source.Name)
        Snapshot = $Source
    })
}
$ExecutionFiles = [Collections.Generic.List[object]]::new()
foreach ($Pair in @(
    @{ Key = 'CommandFile'; Path = $CommandFile; Entry = 'powershell/command.txt' },
    @{ Key = 'OutputFile'; Path = $OutputFile; Entry = 'powershell/output.txt' }
)) {
    if (-not $PSBoundParameters.ContainsKey($Pair.Key)) { continue }
    if (-not $Seen.Add($Pair.Path)) { throw 'DUPLICATE_EXECUTION_SOURCE' }
    $ExecutionFiles.Add([pscustomobject]@{
        Entry = $Pair.Entry
        Snapshot = (Get-AdmittedSource -Path $Pair.Path)
    })
}
$ExtraJson = $null
$ErrorText = $null
if ($PSBoundParameters.ContainsKey('CliResult')) {
    # An explicitly supplied Invoke-NwCli result is data, never a command to run.
    foreach ($Key in @('FilePath', 'Arguments', 'StandardOutput',
            'StandardError', 'ExitCode', 'TimedOut', 'Succeeded')) {
        if ($null -eq $CliResult -or
            $null -eq $CliResult.PSObject.Properties[$Key]) {
            throw "CLI_RESULT_FIELD_MISSING_$Key"
        }
    }
    $CommandText = @(
        ('Tool: ' + [string]$CliResult.FilePath)
        'Argument vector (JSON; informational, not executable):'
        (ConvertTo-Json -InputObject @($CliResult.Arguments) -Depth 5)
    ) -join [Environment]::NewLine
    $OutputText = [string]$CliResult.StandardOutput
    $ErrorText = [string]$CliResult.StandardError
    $ExtraJson = [ordered]@{
        ExitCode = $CliResult.ExitCode
        Succeeded = [bool]$CliResult.Succeeded
        TimedOut = [bool]$CliResult.TimedOut
        OutputCaptureIncomplete = (
            $null -ne $CliResult.PSObject.Properties['OutputCaptureIncomplete'] -and
            [bool]$CliResult.OutputCaptureIncomplete)
    } | ConvertTo-Json -Depth 4
}
$TextRecords = [Collections.Generic.List[object]]::new()
foreach ($Pair in @(
    @{
        Entry = 'powershell/command.txt'
        Value = $CommandText
        Include = ($PSBoundParameters.ContainsKey('CommandText') -or
            $PSBoundParameters.ContainsKey('CliResult'))
    },
    @{
        Entry = 'powershell/output.txt'
        Value = $OutputText
        Include = ($PSBoundParameters.ContainsKey('OutputText') -or
            $PSBoundParameters.ContainsKey('CliResult'))
    },
    @{
        Entry = 'powershell/stderr.txt'
        Value = $ErrorText
        Include = $PSBoundParameters.ContainsKey('CliResult')
    },
    @{
        Entry = 'powershell/execution.json'
        Value = $ExtraJson
        Include = $PSBoundParameters.ContainsKey('CliResult')
    }
)) {
    # Do not infer intent from a typed parameter's default empty string.
    # File-backed command/output must never acquire duplicate ZIP entry names.
    if (-not $Pair.Include) { continue }
    $Bytes = $Utf8.GetBytes([string]$Pair.Value)
    if ($Bytes.Length -gt $MaxTextBytes) {
        throw 'EXECUTION_TEXT_TOO_LARGE_REVIEW_AND_EXCERPT'
    }
    $TextRecords.Add([pscustomobject]@{
        Entry = $Pair.Entry
        Bytes = $Bytes
    })
}
if ($Sources.Count -eq 1 -and $ExecutionFiles.Count -eq 0 -and
    $TextRecords.Count -eq 0) {
    throw 'PACKET_NOT_NEEDED_FOR_SINGLE_UNANNOTATED_FILE'
}
$Total = [long]0
foreach ($Item in $Sources) { $Total += $Item.Snapshot.Bytes }
foreach ($Item in $ExecutionFiles) { $Total += $Item.Snapshot.Bytes }
foreach ($Item in $TextRecords) { $Total += $Item.Bytes.Length }
if ($Total -gt $MaxInputBytes) { throw 'PACKET_INPUT_BYTES_LIMIT' }

# Stable identity for retries of the same explicit selection. CreatedUtc is
# deliberately excluded; the first created packet retains its original time.
$Identity = [ordered]@{
    Version = 1
    ContextKey = $ContextKey
    ContextLabel = $ContextLabel
    OriginRepo = $OriginRepo
    RunId = $RunId
    Artifacts = @($Sources | ForEach-Object {
        [ordered]@{
            ZipEntry = $_.Entry
            Sha256 = $_.Snapshot.Sha256
            Bytes = $_.Snapshot.Bytes
        }
    })
    ExecutionFileSources = @($ExecutionFiles | ForEach-Object {
        [ordered]@{
            ZipEntry = $_.Entry
            Sha256 = $_.Snapshot.Sha256
            Bytes = $_.Snapshot.Bytes
        }
    })
    ExecutionText = @($TextRecords | ForEach-Object {
        [ordered]@{
            ZipEntry = $_.Entry
            Sha256 = [Convert]::ToHexString(
                [Security.Cryptography.SHA256]::HashData($_.Bytes)).ToLowerInvariant()
            Bytes = $_.Bytes.Length
        }
    })
}
$IdentityBytes = $Utf8.GetBytes(($Identity | ConvertTo-Json -Depth 8 -Compress))
$SelectionSha256 = [Convert]::ToHexString(
    [Security.Cryptography.SHA256]::HashData($IdentityBytes)).ToLowerInvariant()

# Bind the snapshot used for packaging to the already reviewed selection.
if ($PSBoundParameters.ContainsKey('ExpectedSelectionSha256') -and
    ($PreviewOnly -or $ExpectedSelectionSha256 -cne $SelectionSha256)) {
    throw 'PACKET_SELECTION_CHANGED_OR_NOT_EXPLICITLY_APPROVED'
}

$Manifest = [ordered]@{
    SchemaVersion = 1
    Kind = 'CHAT_EVIDENCE_PACKET'
    SelectionSha256 = $SelectionSha256
    CreatedUtc = [DateTime]::UtcNow.ToString('o')
    ContextKey = $ContextKey
    ContextLabel = $ContextLabel
    OriginRepo = $OriginRepo
    RunId = $RunId
    SelectionPolicy = 'EXPLICIT_FILES_ONLY_NO_RECURSION'
    BrowserUploadVerified = $false
    SourcePathsInManifest = $false
    Artifacts = @($Sources | ForEach-Object {
        [ordered]@{
            ZipEntry = $_.Entry
            Name = $_.Snapshot.Name
            Bytes = $_.Snapshot.Bytes
            Sha256 = $_.Snapshot.Sha256
        }
    })
    ExecutionFileSources = @($ExecutionFiles | ForEach-Object {
        [ordered]@{
            ZipEntry = $_.Entry
            Name = $_.Snapshot.Name
            Bytes = $_.Snapshot.Bytes
            Sha256 = $_.Snapshot.Sha256
        }
    })
    ExecutionEntries = @(
        @($ExecutionFiles | ForEach-Object { $_.Entry }) +
        @($TextRecords | ForEach-Object { $_.Entry })
    )
}
$ManifestBytes = $Utf8.GetBytes(($Manifest | ConvertTo-Json -Depth 6))
if ($PreviewOnly) {
    return [pscustomobject]@{
        Status = 'PREVIEW_ONLY_NOT_PUBLISHED'
        SelectionSha256 = $SelectionSha256
        InputCount = $Sources.Count
        InputBytes = $Total
        ZipEntries = @($Sources | ForEach-Object { $_.Entry }) +
            @($Manifest.ExecutionEntries) + @('manifest.json')
        ContextKey = $ContextKey
    }
}
function Add-BytesEntry {
    param([IO.Compression.ZipArchive]$Archive, [string]$Name, [byte[]]$Bytes)
    $Entry = $Archive.CreateEntry($Name, [IO.Compression.CompressionLevel]::Optimal)
    $Stream = $Entry.Open()
    try { $Stream.Write($Bytes, 0, $Bytes.Length) }
    finally { $Stream.Dispose() }
}
function Add-VerifiedFileEntry {
    param([IO.Compression.ZipArchive]$Archive, [string]$Name, $Snapshot)
    $Entry = $Archive.CreateEntry($Name, [IO.Compression.CompressionLevel]::Optimal)
    $Input = [IO.File]::Open(
        [string]$Snapshot.Path, [IO.FileMode]::Open,
        [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $Output = $null
    $Hash = [Security.Cryptography.IncrementalHash]::CreateHash(
        [Security.Cryptography.HashAlgorithmName]::SHA256)
    try {
        if ($Input.Length -ne $Snapshot.Bytes) { throw 'SOURCE_CHANGED_DURING_PACKAGE' }
        $Output = $Entry.Open()
        $Buffer = [byte[]]::new(131072)
        $Count = [long]0
        while (($Read = $Input.Read($Buffer, 0, $Buffer.Length)) -gt 0) {
            $Hash.AppendData($Buffer, 0, $Read)
            $Output.Write($Buffer, 0, $Read)
            $Count += $Read
        }
        $Digest = [Convert]::ToHexString($Hash.GetHashAndReset()).ToLowerInvariant()
        if ($Count -ne $Snapshot.Bytes -or $Digest -cne $Snapshot.Sha256) {
            throw 'SOURCE_CHANGED_DURING_PACKAGE'
        }
    }
    finally {
        if ($null -ne $Output) { $Output.Dispose() }
        $Hash.Dispose()
        $Input.Dispose()
    }
}
function Assert-MatchingExistingPacket {
    param([Parameter(Mandatory)][string]$Path)
    # Only the exactly named already-created packet may be reused. Its own
    # bytes and all selected members are re-read and hash-verified; a filename
    # collision or stale/tampered packet is a hard failure, never overwrite.
    $File = Get-AdmittedSource -Path $Path
    if ($File.Bytes -gt $MaxPacketBytes) { throw 'EXISTING_PACKET_TOO_LARGE' }
    $Expected = @{}
    foreach ($Selected in $Sources) {
        $Expected[$Selected.Entry] = [pscustomobject]@{
            Bytes = $Selected.Snapshot.Bytes
            Sha256 = $Selected.Snapshot.Sha256
        }
    }
    foreach ($Selected in $ExecutionFiles) {
        $Expected[$Selected.Entry] = [pscustomobject]@{
            Bytes = $Selected.Snapshot.Bytes
            Sha256 = $Selected.Snapshot.Sha256
        }
    }
    foreach ($Selected in $TextRecords) {
        $Expected[$Selected.Entry] = [pscustomobject]@{
            Bytes = $Selected.Bytes.Length
            Sha256 = [Convert]::ToHexString(
                [Security.Cryptography.SHA256]::HashData($Selected.Bytes)
            ).ToLowerInvariant()
        }
    }
    $Stream = [IO.File]::Open(
        $Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $Archive = [IO.Compression.ZipArchive]::new(
        $Stream, [IO.Compression.ZipArchiveMode]::Read, $false)
    try {
        if ($Archive.Entries.Count -ne $Expected.Count + 1) {
            throw 'EXISTING_PACKET_ENTRY_COUNT_MISMATCH'
        }
        foreach ($Name in $Expected.Keys) {
            $Member = $Archive.GetEntry([string]$Name)
            if ($null -eq $Member -or $Member.Length -ne $Expected[$Name].Bytes) {
                throw 'EXISTING_PACKET_MEMBER_MISMATCH'
            }
            $EntryStream = $Member.Open()
            try {
                $Digest = [Convert]::ToHexString(
                    [Security.Cryptography.SHA256]::HashData($EntryStream)
                ).ToLowerInvariant()
                if ($Digest -cne $Expected[$Name].Sha256) {
                    throw 'EXISTING_PACKET_MEMBER_DIGEST_MISMATCH'
                }
            }
            finally { $EntryStream.Dispose() }
        }
        $ManifestEntry = $Archive.GetEntry('manifest.json')
        if ($null -eq $ManifestEntry -or $ManifestEntry.Length -gt 1MB) {
            throw 'EXISTING_PACKET_MANIFEST_MISSING'
        }
        $Reader = [IO.StreamReader]::new($ManifestEntry.Open(), $Utf8)
        try { $Stored = $Reader.ReadToEnd() | ConvertFrom-Json -ErrorAction Stop }
        finally { $Reader.Dispose() }
        if ($Stored.SchemaVersion -ne 1 -or
            $Stored.SelectionSha256 -cne $SelectionSha256 -or
            $Stored.ContextKey -cne $ContextKey -or
            $Stored.ContextLabel -cne $ContextLabel -or
            $Stored.OriginRepo -cne $OriginRepo -or
            $Stored.RunId -cne $RunId -or
            $Stored.SelectionPolicy -cne 'EXPLICIT_FILES_ONLY_NO_RECURSION' -or
            $Stored.SourcePathsInManifest -ne $false -or
            $Stored.BrowserUploadVerified -ne $false -or
            @($Stored.Artifacts).Count -ne $Sources.Count -or
            @($Stored.ExecutionFileSources).Count -ne $ExecutionFiles.Count -or
            @($Stored.ExecutionEntries).Count -ne
                $ExecutionFiles.Count + $TextRecords.Count) {
            throw 'EXISTING_PACKET_MANIFEST_MISMATCH'
        }
        foreach ($i in 0..($Sources.Count - 1)) {
            $Recorded = $Stored.Artifacts[$i]
            $Selected = $Sources[$i]
            if ($Recorded.ZipEntry -cne $Selected.Entry -or
                $Recorded.Name -cne $Selected.Snapshot.Name -or
                $Recorded.Bytes -ne $Selected.Snapshot.Bytes -or
                $Recorded.Sha256 -cne $Selected.Snapshot.Sha256) {
                throw 'EXISTING_PACKET_ARTIFACT_MANIFEST_MISMATCH'
            }
        }
        if ($ExecutionFiles.Count -gt 0) {
            foreach ($i in 0..($ExecutionFiles.Count - 1)) {
                $Recorded = $Stored.ExecutionFileSources[$i]
                $Selected = $ExecutionFiles[$i]
                if ($Recorded.ZipEntry -cne $Selected.Entry -or
                    $Recorded.Name -cne $Selected.Snapshot.Name -or
                    $Recorded.Bytes -ne $Selected.Snapshot.Bytes -or
                    $Recorded.Sha256 -cne $Selected.Snapshot.Sha256) {
                    throw 'EXISTING_PACKET_EXECUTION_MANIFEST_MISMATCH'
                }
            }
        }
        $Named = @($ExecutionFiles | ForEach-Object { $_.Entry }) +
            @($TextRecords | ForEach-Object { $_.Entry })
        for ($i = 0; $i -lt $Named.Count; $i++) {
            if ($Stored.ExecutionEntries[$i] -cne $Named[$i]) {
                throw 'EXISTING_PACKET_EXECUTION_ENTRY_MISMATCH'
            }
        }
        foreach ($Member in $Archive.Entries) {
            if ($Member.FullName -cne 'manifest.json' -and
                -not $Expected.ContainsKey($Member.FullName)) {
                throw 'EXISTING_PACKET_UNEXPECTED_MEMBER'
            }
        }
    }
    finally { $Archive.Dispose(); $Stream.Dispose() }
}

$PacketFolder = Join-Path $QueueRoot 'packets'
if (-not (Test-Path -LiteralPath $PacketFolder)) {
    $null = New-Item -ItemType Directory -Path $PacketFolder -ErrorAction Stop
}
$FolderItem = Get-Item -LiteralPath $PacketFolder -ErrorAction Stop
if (-not $FolderItem.PSIsContainer -or
    ($FolderItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'PACKET_FOLDER_NOT_ADMISSIBLE'
}
$PacketPath = Join-Path $PacketFolder ('chat-evidence-' + $SelectionSha256 + '.zip')
$ReusedExisting = Test-Path -LiteralPath $PacketPath -PathType Leaf
if ($ReusedExisting) {
    Assert-MatchingExistingPacket -Path $PacketPath
}
if (-not $ReusedExisting) {
$Partial = $PacketPath + '.' + [guid]::NewGuid().ToString('N') + '.partial'
$FileStream = $null
$Archive = $null
try {
    $FileStream = [IO.File]::Open(
        $Partial, [IO.FileMode]::CreateNew,
        [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    $Archive = [IO.Compression.ZipArchive]::new(
        $FileStream, [IO.Compression.ZipArchiveMode]::Create, $true)
    foreach ($Item in $Sources) {
        Add-VerifiedFileEntry -Archive $Archive -Name $Item.Entry -Snapshot $Item.Snapshot
    }
    foreach ($Item in $ExecutionFiles) {
        Add-VerifiedFileEntry -Archive $Archive -Name $Item.Entry -Snapshot $Item.Snapshot
    }
    foreach ($Item in $TextRecords) {
        Add-BytesEntry -Archive $Archive -Name $Item.Entry -Bytes $Item.Bytes
    }
    Add-BytesEntry -Archive $Archive -Name 'manifest.json' -Bytes $ManifestBytes
    $Archive.Dispose()
    $Archive = $null
    $FileStream.Dispose()
    $FileStream = $null
    if ((Get-Item -LiteralPath $Partial).Length -gt $MaxPacketBytes) {
        throw 'PACKET_EXCEEDS_HANDOFF_MAXIMUM'
    }
    [IO.File]::Move($Partial, $PacketPath)
}
finally {
    if ($null -ne $Archive) { $Archive.Dispose() }
    if ($null -ne $FileStream) { $FileStream.Dispose() }
    if (Test-Path -LiteralPath $Partial -PathType Leaf) {
        Remove-Item -LiteralPath $Partial -Force
    }
}
}
$RawPacket = & $InspectorExe inspect --file $PacketPath
if ($LASTEXITCODE -ne 0) {
    throw 'CREATED_PACKET_REFUSED_PRESERVED_FOR_REVIEW'
}
$Packet = $RawPacket | ConvertFrom-Json -ErrorAction Stop
if ($Packet.Status -cne 'INSPECTED') {
    throw 'CREATED_PACKET_INSPECTION_MISMATCH'
}
return [pscustomobject]@{
    Status = 'PACKAGED_EXPLICIT_SELECTION'
    SelectionSha256 = $SelectionSha256
    ReusedExisting = [bool]$ReusedExisting
    PacketPath = $PacketPath
    Sha256 = [string]$Packet.Artifact.Sha256
    Bytes = [long]$Packet.Artifact.Bytes
    IncludedFiles = $Sources.Count
    IncludedExecutionEntries = @($Manifest.ExecutionEntries).Count
    ContextKey = $ContextKey
}