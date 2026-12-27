# NW-ScriptId: ps-20261023-artifact-handoff-security-boundaries
# NW-Revision: 0
# Product-owned, non-elevated native refusal tests. Never alter non-fixture ACLs.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Repo,
    [Parameter(Mandatory)][string]$ExpectedHead,
    [Parameter(Mandatory)][string]$EvidenceRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

if (-not $IsWindows) { throw 'Windows required.' }
if ($ExpectedHead -cnotmatch '^[0-9a-f]{40}$') { throw 'Full exact source SHA required.' }
$Git = (Get-Command git.exe -CommandType Application -ErrorAction Stop |
    Select-Object -First 1).Source
$Repo = [IO.Path]::GetFullPath($Repo)
$Head = (& $Git -C $Repo rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $Head -cne $ExpectedHead) {
    throw 'Exact source HEAD mismatch; no fixture created.'
}
$Dirty = @(& $Git -C $Repo status --porcelain=v1 --untracked-files=all)
if ($LASTEXITCODE -ne 0 -or $Dirty.Count -gt 0) {
    throw 'Checkout dirty; no fixture created.'
}
$Cli = Join-Path $Repo 'src\Nobodyworld.ArtifactHandoff\bin\Release\net10.0\nw-artifact-handoff.exe'
if (-not (Test-Path -LiteralPath $Cli -PathType Leaf)) {
    throw 'Built CLI missing; no fixture created.'
}
$EvidenceRoot = [IO.Path]::GetFullPath($EvidenceRoot)
if (-not (Test-Path -LiteralPath $EvidenceRoot -PathType Container)) {
    throw 'Caller-owned evidence root missing.'
}
if ($EvidenceRoot.TrimEnd('\') -ieq $Repo.TrimEnd('\') -or
    $EvidenceRoot.StartsWith($Repo.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Evidence may not be written inside source checkout.'
}
$Root = Join-Path $EvidenceRoot ('security-boundaries-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $Root -ErrorAction Stop | Out-Null
$Fixture = Join-Path $Root 'fixtures'
New-Item -ItemType Directory -Path $Fixture -ErrorAction Stop | Out-Null
$Results = [System.Collections.Generic.List[object]]::new()
$SparsePath = Join-Path $Fixture 'over-limit-sparse.bin'
$AclPath = Join-Path $Fixture 'access-denied.txt'
$Junction = Join-Path $Fixture 'junction-alias'
$LockPath = Join-Path $Fixture 'exclusive-lock.txt'
$ReportPath = Join-Path $Root 'security-boundaries.json'

function Assert-Refusal {
    param([string]$Case, [string]$Path, [string]$ExpectedError)
    $Out = Join-Path $Root "$Case-stdout.txt"
    $Err = Join-Path $Root "$Case-stderr.json"
    & $Cli present --file $Path 1> $Out 2> $Err
    $Exit = $LASTEXITCODE
    $TextOut = [IO.File]::ReadAllText($Out).Trim()
    $TextErr = [IO.File]::ReadAllText($Err).Trim()
    if ($TextOut.Length -ne 0) { throw "Unexpected stdout for $Case." }
    if ($TextErr.Contains($Path, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Private path leaked in $Case error."
    }
    try { $ErrorObject = $TextErr | ConvertFrom-Json -ErrorAction Stop }
    catch { throw "Unparseable error receipt for $Case." }
    if ($Exit -ne 3 -or $ErrorObject.ok -ne $false -or
        $ErrorObject.error -cne $ExpectedError) {
        throw "Refusal mismatch: $Case, exit=$Exit, error=$($ErrorObject.error)."
    }
}

function Add-Result {
    param([System.Collections.Specialized.OrderedDictionary]$Record)
    $Results.Add([pscustomobject]$Record)
    Write-Host "$($Record['Case'])=$($Record['Status'])"
}

# A real, sparse >512 MiB file tests the production length gate without
# allocating 512 MiB of payload or hashing it. No admin or fsutil is required.
$Size = [ordered]@{ Case = 'OVERSIZE'; Status = 'BLOCKED'; Stage = 'SETUP';
    ExpectedError = 'FILE_TOO_LARGE'; LogicalBytes = 536870913L;
    Cleanup = 'PENDING'; Detail = $null }
try {
    if ($null -eq ('NwHandoffSparseFileApi' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class NwHandoffSparseFileApi
{
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle handle, uint code,
        IntPtr input, uint inputLength, IntPtr output, uint outputLength,
        out uint bytesReturned, IntPtr overlapped);
    public static bool SetSparse(SafeFileHandle handle)
    {
        return DeviceIoControl(handle, 0x000900C4u, IntPtr.Zero, 0,
            IntPtr.Zero, 0, out _, IntPtr.Zero);
    }
}
'@ -ErrorAction Stop
    }
    $Stream = [IO.FileStream]::new($SparsePath, [IO.FileMode]::CreateNew,
        [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    try {
        if (-not [NwHandoffSparseFileApi]::SetSparse($Stream.SafeFileHandle)) {
            throw 'FSCTL_SET_SPARSE was refused by the selected volume.'
        }
        $Stream.SetLength($Size['LogicalBytes'])
    }
    finally { $Stream.Dispose() }
    $LargeInfo = Get-Item -LiteralPath $SparsePath -Force
    if ($LargeInfo.Length -ne $Size['LogicalBytes'] -or
        -not ($LargeInfo.Attributes -band [IO.FileAttributes]::SparseFile)) {
        throw 'Sparse length/attribute was not verified.'
    }
    $Size['Stage'] = 'ASSERTION'
    Assert-Refusal -Case 'oversize' -Path $SparsePath -ExpectedError $Size['ExpectedError']
    $Size['Status'] = 'PASS'
}
catch {
    $Size['Status'] = if ($Size['Stage'] -eq 'SETUP') { 'BLOCKED' } else { 'FAIL' }
    $Size['Detail'] = $_.Exception.Message
}
finally {
    try {
        if (Test-Path -LiteralPath $SparsePath -PathType Leaf) {
            Remove-Item -LiteralPath $SparsePath -Force -ErrorAction Stop
        }
        $Size['Cleanup'] = 'SPARSE_FIXTURE_REMOVED'
    }
    catch {
        $Size['Cleanup'] = 'FAILED'
        $Size['Status'] = 'FAIL'
        $Size['Detail'] = 'Sparse fixture cleanup failed: ' + $_.Exception.Message
    }
}
Add-Result -Record $Size

# Deny ReadData only on a private fixture owned by this run. Restore its
# original DACL in finally even if execution/inspection fails.
$AclCase = [ordered]@{ Case = 'ACCESS_DENIED'; Status = 'BLOCKED'; Stage = 'SETUP';
    ExpectedError = 'FILE_ACCESS_FAILED'; Cleanup = 'PENDING'; Detail = $null }
$OriginalAcl = $null
$RestoreAcl = $false
try {
    [IO.File]::WriteAllText($AclPath, 'One private, reversible ACL test fixture.')
    $OriginalAcl = Get-Acl -LiteralPath $AclPath -ErrorAction Stop
    $TestAcl = Get-Acl -LiteralPath $AclPath -ErrorAction Stop
    $Sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $DenyRule = [Security.AccessControl.FileSystemAccessRule]::new(
        $Sid, [Security.AccessControl.FileSystemRights]::ReadData,
        [Security.AccessControl.AccessControlType]::Deny)
    $TestAcl.AddAccessRule($DenyRule)
    $RestoreAcl = $true
    Set-Acl -LiteralPath $AclPath -AclObject $TestAcl -ErrorAction Stop
    $ReadWasDenied = $false
    try {
        $ReadHandle = [IO.File]::OpenRead($AclPath)
        $ReadHandle.Dispose()
    }
    catch [UnauthorizedAccessException] { $ReadWasDenied = $true }
    if (-not $ReadWasDenied) { throw 'Effective read denial was not demonstrated.' }
    $AclCase['Stage'] = 'ASSERTION'
    Assert-Refusal -Case 'access-denied' -Path $AclPath -ExpectedError $AclCase['ExpectedError']
    $AclCase['Status'] = 'PASS'
}
catch {
    $AclCase['Status'] = if ($AclCase['Stage'] -eq 'SETUP') { 'BLOCKED' } else { 'FAIL' }
    $AclCase['Detail'] = $_.Exception.Message
}
finally {
    try {
        if ($RestoreAcl -and $null -ne $OriginalAcl) {
            Set-Acl -LiteralPath $AclPath -AclObject $OriginalAcl -ErrorAction Stop
        }
        if (([IO.File]::ReadAllText($AclPath)) -cne
            'One private, reversible ACL test fixture.') {
            throw 'Read access not restored to test fixture.'
        }
        $AclCase['Cleanup'] = 'ORIGINAL_DACL_RESTORED_AND_READ_VERIFIED'
    }
    catch {
        $AclCase['Cleanup'] = 'FAILED'
        $AclCase['Status'] = 'FAIL'
        $AclCase['Detail'] = 'ACL restore/read verification failed: ' + $_.Exception.Message
    }
}
Add-Result -Record $AclCase

# PowerShell Junction does not require Developer Mode for ordinary NTFS
# test directories. Reparse ancestry is mandatory; do not silently skip.
$Reparse = [ordered]@{ Case = 'REPARSE_ANCESTOR'; Status = 'BLOCKED'; Stage = 'SETUP';
    ExpectedError = 'REPARSE_PATH_REFUSED'; Cleanup = 'PENDING'; Detail = $null }
try {
    $RealDir = Join-Path $Fixture 'junction-target'
    New-Item -ItemType Directory -Path $RealDir -ErrorAction Stop | Out-Null
    $TargetFile = Join-Path $RealDir 'ordinary.txt'
    [IO.File]::WriteAllText($TargetFile, 'A real file under a reparse alias.')
    New-Item -ItemType Junction -Path $Junction -Target $RealDir -ErrorAction Stop | Out-Null
    $Attributes = (Get-Item -LiteralPath $Junction -Force -ErrorAction Stop).Attributes
    if (-not ($Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Junction reparse attribute not present.'
    }
    $Reparse['Stage'] = 'ASSERTION'
    Assert-Refusal -Case 'reparse-ancestor' -Path (Join-Path $Junction 'ordinary.txt') -ExpectedError $Reparse['ExpectedError']
    $Reparse['Status'] = 'PASS'
}
catch {
    $Reparse['Status'] = if ($Reparse['Stage'] -eq 'SETUP') { 'BLOCKED' } else { 'FAIL' }
    $Reparse['Detail'] = $_.Exception.Message
}
finally {
    try {
        $Item = Get-Item -LiteralPath $Junction -Force -ErrorAction SilentlyContinue
        if ($null -ne $Item) {
            if (-not ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw 'Refusing to delete a non-reparse directory.'
            }
            Remove-Item -LiteralPath $Junction -Force -ErrorAction Stop
        }
        $Reparse['Cleanup'] = 'JUNCTION_REMOVED_TARGET_PRESERVED'
    }
    catch {
        $Reparse['Cleanup'] = 'FAILED'
        $Reparse['Status'] = 'FAIL'
        $Reparse['Detail'] = 'Junction removal failed: ' + $_.Exception.Message
    }
}
Add-Result -Record $Reparse

# Separate access refusal: a live exclusive handle, without changing ACLs.
$Sharing = [ordered]@{ Case = 'SHARING_DENIED'; Status = 'BLOCKED'; Stage = 'SETUP';
    ExpectedError = 'FILE_ACCESS_FAILED'; Cleanup = 'PENDING'; Detail = $null }
$Lock = $null
try {
    $Lock = [IO.FileStream]::new($LockPath, [IO.FileMode]::CreateNew,
        [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    $Lock.WriteByte(0x51)
    $Lock.Flush()
    $Sharing['Stage'] = 'ASSERTION'
    Assert-Refusal -Case 'sharing-denied' -Path $LockPath -ExpectedError $Sharing['ExpectedError']
    $Sharing['Status'] = 'PASS'
}
catch {
    $Sharing['Status'] = if ($Sharing['Stage'] -eq 'SETUP') { 'BLOCKED' } else { 'FAIL' }
    $Sharing['Detail'] = $_.Exception.Message
}
finally {
    try {
        if ($null -ne $Lock) { $Lock.Dispose() }
        $Sharing['Cleanup'] = 'EXCLUSIVE_HANDLE_RELEASED'
    }
    catch {
        $Sharing['Cleanup'] = 'FAILED'
        $Sharing['Status'] = 'FAIL'
        $Sharing['Detail'] = 'Handle release failed: ' + $_.Exception.Message
    }
}
Add-Result -Record $Sharing

$PassCount = @($Results | Where-Object Status -eq 'PASS').Count
$Report = [pscustomobject]@{
    SchemaVersion = 1
    SourceHead = $Head
    Host = $env:COMPUTERNAME
    CliSha256 = (Get-FileHash -LiteralPath $Cli -Algorithm SHA256).Hash.ToLowerInvariant()
    Tests = @($Results.ToArray())
    PassCount = $PassCount
    RequiredCount = 4
    Passed = ($PassCount -eq 4 -and $Results.Count -eq 4)
    ExplorerLaunchAllowed = $false
    BrowserInteracted = $false
    ClipboardModified = $false
}
$Report | ConvertTo-Json -Depth 6 |
    Set-Content -LiteralPath $ReportPath -Encoding utf8 -ErrorAction Stop
Write-Host "EVIDENCE=$Root"
Write-Host "SECURITY_BOUNDARIES=$(if ($Report.Passed) { 'PASS_4' } else { 'BLOCKED' })"
if (-not $Report.Passed) { throw "Security-boundary qualification blocked. See $ReportPath" }
