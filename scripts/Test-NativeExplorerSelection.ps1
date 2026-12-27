# NW-ScriptId: ps-20261022-artifact-handoff-native-selection
# NW-Revision: 1
# Runs on the already selected Windows host. No Edge, clipboard, registry, or service changes.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Repo,
    [Parameter(Mandatory = $true)][string]$ExpectedHead,
    [Parameter(Mandatory = $true)][string]$EvidenceRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

if (-not $IsWindows) { throw 'Windows interactive host required.' }
if (-not [Environment]::UserInteractive) { throw 'Interactive Windows user session required.' }
if ($ExpectedHead -notmatch '^[0-9a-f]{40}$') { throw 'ExpectedHead must be a full SHA.' }

$Git = (Get-Command git.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$Repo = [IO.Path]::GetFullPath($Repo)
$ActualHead = (& $Git -C $Repo rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $ActualHead -cne $ExpectedHead) {
    throw 'Exact repository HEAD mismatch. Native request not attempted.'
}
$Dirty = @(& $Git -C $Repo status --porcelain=v1 --untracked-files=all)
if ($LASTEXITCODE -ne 0 -or $Dirty.Count -gt 0) {
    throw 'Repository checkout is not clean. Native request not attempted.'
}
$Cli = Join-Path $Repo 'src\Nobodyworld.ArtifactHandoff\bin\Release\net10.0\nw-artifact-handoff.exe'
if (-not (Test-Path -LiteralPath $Cli -PathType Leaf)) {
    throw 'Already-built CLI is missing. Native request not attempted.'
}

function Find-ExactExplorerSelection {
    param([Parameter(Mandatory)][object]$Shell, [Parameter(Mandatory)][string]$Target)
    # Query the real Explorer ShellFolderView selected items, not the process launch receipt.
    $Windows = $Shell.Windows()
    for ($WindowIndex = 0; $WindowIndex -lt [int]$Windows.Count; $WindowIndex++) {
        try {
            $Window = $Windows.Item($WindowIndex)
            if ($null -eq $Window) { continue }
            if ([IO.Path]::GetFileName([string]$Window.FullName) -ine 'explorer.exe') {
                continue
            }
            $Selection = $Window.Document.SelectedItems()
            if ($null -eq $Selection) { continue }
            for ($ItemIndex = 0; $ItemIndex -lt [int]$Selection.Count; $ItemIndex++) {
                $Selected = $Selection.Item($ItemIndex)
                if ($null -eq $Selected) { continue }
                if ([string]::Equals([string]$Selected.Path, $Target,
                    [StringComparison]::OrdinalIgnoreCase)) {
                    return [pscustomobject]@{
                        WindowHandle = [string]$Window.HWND
                        SelectedCount = [int]$Selection.Count
                    }
                }
            }
        }
        catch {
            # Other Explorer windows and non-filesystem views may not expose SelectedItems.
            continue
        }
    }
    return $null
}

$EvidenceRoot = [IO.Path]::GetFullPath($EvidenceRoot)
if (-not (Test-Path -LiteralPath $EvidenceRoot -PathType Container)) {
    throw 'Caller-owned evidence root must already exist.'
}
$Tag = [guid]::NewGuid().ToString('N').Substring(0, 8)
$Pilot = Join-Path $EvidenceRoot "native-shell-selection-$Tag"
$Fixture = Join-Path $Pilot 'fixture'
New-Item -ItemType Directory -Path $Fixture -ErrorAction Stop | Out-Null

$Zip = Join-Path $Pilot 'handoff-shell-test.zip'
$Png = Join-Path $Pilot 'handoff-shell-test.png'
[IO.File]::WriteAllText((Join-Path $Fixture 'test.txt'),
    'Disposable artifact handoff native-selection fixture.')
[IO.Compression.ZipFile]::CreateFromDirectory($Fixture, $Zip)
$PngBase64 = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII='
[IO.File]::WriteAllBytes($Png, [Convert]::FromBase64String($PngBase64))

$Cases = @(
    [pscustomobject]@{ Name = 'ZIP'; Path = $Zip }
    [pscustomobject]@{ Name = 'PNG'; Path = $Png }
)
$Results = [System.Collections.Generic.List[object]]::new()
try {
    $Shell = New-Object -ComObject Shell.Application -ErrorAction Stop
}
catch {
    throw "Explorer Shell COM inspection unavailable. Evidence root: $Pilot"
}

foreach ($Case in $Cases) {
    $Digest = (Get-FileHash -LiteralPath $Case.Path -Algorithm SHA256).Hash.ToLowerInvariant()
    $Status = 'NOT_VERIFIED'
    $Requested = $false
    $WindowHandle = $null
    $ErrorCode = $null

    $Output = @(& $Cli present --file $Case.Path --expected-sha256 $Digest 2>&1)
    $ExitCode = $LASTEXITCODE
    if ($ExitCode -eq 0) {
        try {
            $Payload = ($Output -join [Environment]::NewLine) | ConvertFrom-Json
            if ($Payload.Status -eq 'EXPLORER_SELECTION_REQUESTED' -and
                $Payload.Artifact.Name -ceq [IO.Path]::GetFileName($Case.Path) -and
                $Payload.Artifact.Sha256 -ieq $Digest) {
                $Requested = $true
            }
            else {
                $ErrorCode = 'UNEXPECTED_PRESENTATION_RECEIPT'
            }
        }
        catch {
            $ErrorCode = 'INVALID_PRESENTATION_RECEIPT'
        }
    }
    else {
        $ErrorCode = "PRESENT_EXIT_$ExitCode"
    }

    if ($Requested) {
        $Deadline = [DateTime]::UtcNow.AddSeconds(12)
        while ([DateTime]::UtcNow -lt $Deadline) {
            try {
                $Observed = Find-ExactExplorerSelection -Shell $Shell -Target $Case.Path
                if ($null -ne $Observed) {
                    $Status = 'CONFIRMED'
                    $WindowHandle = $Observed.WindowHandle
                    break
                }
            }
            catch {
                $ErrorCode = 'SHELL_OBSERVATION_UNAVAILABLE'
                break
            }
            Start-Sleep -Milliseconds 250
        }
        if ($Status -ne 'CONFIRMED' -and $null -eq $ErrorCode) {
            $ErrorCode = 'SHELL_SELECTION_NOT_OBSERVED'
        }
    }

    $Results.Add([pscustomobject]@{
        Case = $Case.Name
        FileName = [IO.Path]::GetFileName($Case.Path)
        Bytes = (Get-Item -LiteralPath $Case.Path).Length
        Sha256 = $Digest
        ExplorerRequestAccepted = $Requested
        ExplorerSelection = $Status
        ExplorerWindowHandle = $WindowHandle
        Error = $ErrorCode
    })
    Write-Host "$($Case.Name)_EXPLORER_SELECTION=$Status"
}

$Report = [pscustomobject]@{
    SchemaVersion = 1
    SourceHead = $ActualHead
    Host = $env:COMPUTERNAME
    Observation = 'Shell.Application.Windows / ShellFolderView.SelectedItems'
    EdgeUploadAttempted = $false
    ClipboardModified = $false
    Cases = @($Results.ToArray())
}
$ReportPath = Join-Path $Pilot 'native-selection.json'
$Report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ReportPath -Encoding utf8
Write-Host "EVIDENCE=$Pilot"
$Unconfirmed = @($Results | Where-Object { $_.ExplorerSelection -ne 'CONFIRMED' })
if ($Results.Count -ne 2 -or $Unconfirmed.Count -gt 0) {
    Write-Host 'NATIVE_SELECTION=NOT_VERIFIED'
    throw "Explorer native selection could not be verified. See $ReportPath"
}
Write-Host 'NATIVE_SELECTION=PASS_2'
