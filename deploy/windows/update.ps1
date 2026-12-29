#Requires -Version 7
<#
.SYNOPSIS
  Install or update filebrowser on Windows from GitHub releases.

.DESCRIPTION
  Verifies signed SHA256SUMS and the version they are signed for, refuses a
  release older than the installed one, backs up the database with pg_dump
  when available, swaps the binary, restarts the service, waits for the
  health check and rolls back automatically if it fails.

  Settings: $env:ProgramData\filebrowser\update.psd1 (Repo, GitHubToken).

.EXAMPLE
  update.ps1                 # update to the latest release if newer
  update.ps1 -Check          # report only (exit 10 if an update is available)
  update.ps1 -Version v1.2.3 # a specific release, not older than the installed one
  update.ps1 -From C:\dl     # install downloaded release files (offline)
  update.ps1 -Rollback       # switch back to the previously installed binary

.PARAMETER AllowDowngrade
  With -Version or -From: a deliberate rollback. Also installs a release older
  than the installed one, or one published before SHA256SUMS named its version.

.PARAMETER MinVersion
  Refuse a release older than this one (install.ps1 passes its own version).
#>
[CmdletBinding()]
param(
    [switch]$Check,
    [string]$Version,
    [string]$From,
    [switch]$Rollback,
    [switch]$AllowDowngrade,
    [string]$MinVersion,
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'filebrowser'),
    [string]$DataDir = (Join-Path $env:ProgramData 'filebrowser')
)
$ErrorActionPreference = 'Stop'

$Etc = $DataDir
$Prog = $InstallDir
$Exe = Join-Path $Prog 'filebrowser.exe'
$Prev = Join-Path $Prog 'previous\filebrowser.exe'
$Config = Join-Path $Etc 'filebrowser.toml'
$Service = 'filebrowser'
$Asset = 'filebrowser-windows-amd64.exe'

. (Join-Path $PSScriptRoot 'trust.ps1')
Initialize-FilebrowserTrust -Path $Etc

$settings = @{ Repo = 'optocloud/filebrowser'; GitHubToken = ''; PgDump = ''; DatabaseUrl = '' }
$settingsFile = Join-Path $Etc 'update.psd1'
if (Test-Path $settingsFile) { (Import-PowerShellDataFile $settingsFile).GetEnumerator() | ForEach-Object { $settings[$_.Key] = $_.Value } }

function Write-Log($msg) { Write-Host "filebrowser-update: $msg" }

function Invoke-Api($path, $accept = 'application/vnd.github+json', $outFile) {
    $h = @{ Accept = $accept; 'X-GitHub-Api-Version' = '2022-11-28' }
    if ($settings.GitHubToken) { $h.Authorization = "Bearer $($settings.GitHubToken)" }
    $uri = "https://api.github.com/repos/$($settings.Repo)/$path"
    try {
        if ($outFile) { Invoke-WebRequest -Uri $uri -Headers $h -OutFile $outFile -UseBasicParsing | Out-Null }
        else { Invoke-RestMethod -Uri $uri -Headers $h }
    } catch {
        throw "cannot read $path of $($settings.Repo) (private repository? set GitHubToken in $settingsFile): $($_.Exception.Message)"
    }
}

# A release version is vMAJOR.MINOR.PATCH without leading zeros, as release.yml
# requires of a tag. Nothing else is ever compared.
function ConvertTo-Release([string]$text) {
    if ($text -cmatch '\Av(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\z') {
        [version]::new([int]$Matches[1], [int]$Matches[2], [int]$Matches[3])
    }
}

# 'none' before the first install, 'unknown' when the installed binary does not answer.
function Get-InstalledVersion {
    if (-not (Test-Path $Exe)) { return 'none' }
    try { $out = "$(& $Exe version)".Trim() } catch { return 'unknown' }
    if ($LASTEXITCODE -ne 0 -or -not $out) { return 'unknown' }
    return $out
}

# Throws unless $new may replace the installed $cur. A signed release stays
# validly signed for ever, so without this whoever can edit the repository's
# releases, but cannot sign one, could move hosts back to a release with known holes.
function Assert-Acceptable([string]$new, [string]$cur) {
    $n = ConvertTo-Release $new
    if ($MinVersion -and (-not $n -or $n -lt (ConvertTo-Release $MinVersion))) {
        throw "$new is older than $MinVersion, the oldest release accepted (-MinVersion)"
    }
    if ($AllowDowngrade -or $cur -ceq 'none' -or $new -ceq $cur) { return }
    if (-not $n) { throw "'$new' is not a release version" }
    $c = ConvertTo-Release $cur
    if (-not $c) {
        throw "the installed version '$cur' is not a release, so $new cannot be compared with it (-Version $new -AllowDowngrade installs it anyway)"
    }
    if ($n -lt $c) { throw "$new is older than the installed $cur (a deliberate rollback needs -AllowDowngrade)" }
}

function Test-Healthy {
    for ($i = 0; $i -lt 30; $i++) {
        & $Exe -config $Config health *> $null
        if ($LASTEXITCODE -eq 0) { return $true }
        Start-Sleep -Seconds 2
    }
    return $false
}

function Test-ServiceInstalled { [bool](Get-Service $Service -ErrorAction SilentlyContinue) }

function Switch-Binary($source) {
    if (Test-ServiceInstalled) { Stop-Service $Service -Force }
    Copy-Item $source $Exe -Force
    if (Test-ServiceInstalled) { Start-Service $Service }
}

# Checks the signature and the checksum, and returns the release the checksums
# are signed for ($null for a release from before they named one).
function Confirm-Release($dir) {
    $sums = Join-Path $dir 'SHA256SUMS'
    $signers = Join-Path $Etc 'release_signers'
    if (-not (Test-Path -LiteralPath $signers -PathType Leaf)) { throw "Missing trusted $signers" }
    # Feed the original bytes to OpenSSH. A PowerShell text pipeline adds a newline.
    $verify = Start-Process -FilePath ssh-keygen.exe -WindowStyle Hidden -Wait -PassThru `
        -ArgumentList "-Y verify -f `"$signers`" -I filebrowser-release -n filebrowser-release -s `"$sums.sig`"" `
        -RedirectStandardInput $sums
    if ($verify.ExitCode -ne 0) { throw 'SHA256SUMS signature is invalid' }
    $pattern = "^([0-9a-f]{64}) [ *]$([regex]::Escape($Asset))$"
    $line = Get-Content $sums | Where-Object { $_ -match $pattern } | Select-Object -First 1
    if (-not $line -or $line -notmatch $pattern) { throw "SHA256SUMS has no entry for $Asset" }
    $want = $Matches[1]
    $got = (Get-FileHash (Join-Path $dir $Asset) -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($got -ne $want) { throw 'checksum mismatch' }
    # "# filebrowser-release vX.Y.Z" is the line that ties these checksums to one release.
    $mark = '# filebrowser-release '
    $marked = @(Get-Content $sums | Where-Object { $_.StartsWith($mark, [StringComparison]::Ordinal) })
    if (-not $marked) { return $null }
    $signed = $marked[0].Substring($mark.Length)
    if ($marked.Count -ne 1 -or -not (ConvertTo-Release $signed)) { throw 'SHA256SUMS is signed for an invalid version' }
    return $signed
}

function Backup-Database($tag) {
    if (-not ($settings.PgDump -and $settings.DatabaseUrl) -or -not (Test-Path $Exe)) { return $null }
    $dir = Join-Path $Etc 'backups'
    New-Item -ItemType Directory -Force $dir | Out-Null
    $file = Join-Path $dir ("before-$tag-{0:yyyyMMdd-HHmmss}.dump" -f (Get-Date))
    & $settings.PgDump -Fc -f $file $settings.DatabaseUrl
    if ($LASTEXITCODE -ne 0) { throw 'database backup failed; not updating' }
    Get-ChildItem $dir -Filter 'before-*.dump' | Sort-Object LastWriteTime -Descending | Select-Object -Skip 5 | Remove-Item
    Write-Log "database backed up to $file"
    return $file
}

# Installs the release files in $src, which must be release $want when the
# files were asked for by tag.
function Install-FromDir($src, $want) {
    # Work on a private copy, so what is verified is what gets installed.
    $work = Join-Path ([IO.Path]::GetTempPath()) ("fb-update-" + [guid]::NewGuid())
    New-Item -ItemType Directory $work | Out-Null
    try {
        foreach ($f in $Asset, 'SHA256SUMS', 'SHA256SUMS.sig') {
            if (Test-Path (Join-Path $src $f)) { Copy-Item (Join-Path $src $f) $work }
        }
        $signed = Confirm-Release $work
        $cur = Get-InstalledVersion
        if ($signed) {
            # Decided on the signed version, before the downloaded binary is run at all.
            if ($want -and $signed -cne $want) { throw "release $want holds the files of $signed" }
            Assert-Acceptable $signed $cur
        } elseif (-not $AllowDowngrade) {
            throw 'SHA256SUMS does not name the version it is signed for, as in releases older than this updater (installing one deliberately needs -AllowDowngrade)'
        }
        $new = Join-Path $work $Asset
        $ver = "$(& $new version)".Trim()
        if ($ver -cnotmatch '\Av[0-9A-Za-z.+-]+\z') { throw "unexpected version string '$ver'" }
        if ($signed -and $ver -cne $signed) { throw "the binary reports $ver but is signed as $signed" }
        if ($want -and $ver -cne $want) { throw "the binary reports $ver but $want was asked for" }
        Assert-Acceptable $ver $cur
        if ($ver -ceq $cur) { Write-Log "$ver is already installed"; return }
        $backup = Backup-Database $ver
        New-Item -ItemType Directory -Force (Split-Path $Prev) | Out-Null
        $hadPrevious = Test-Path $Exe
        if ($hadPrevious) { Copy-Item $Exe $Prev -Force }
        Switch-Binary $new
        if ((Test-ServiceInstalled) -and -not (Test-Healthy)) {
            Write-Log "$ver failed its health check"
            if ($hadPrevious) {
                Write-Log 'rolling back'
                Switch-Binary $Prev
                if (Test-Healthy) { Write-Log 'rolled back' } else { Write-Log 'the previous version is not healthy either' }
                if ($backup) { Write-Log "if a migration ran, restore with: pg_restore --clean -d <database> $backup" }
            }
            exit 1
        }
        Write-Log "installed $ver"
    } finally {
        Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
    }
}

# Never the default: a rollback names the release it goes back to.
if ($AllowDowngrade -and -not ($Version -or $From)) { throw '-AllowDowngrade needs -Version or -From' }
if ($MinVersion -and -not (ConvertTo-Release $MinVersion)) { throw "-MinVersion needs vMAJOR.MINOR.PATCH, got '$MinVersion'" }
if ($Version -and -not (ConvertTo-Release $Version)) { throw "-Version needs vMAJOR.MINOR.PATCH, got '$Version'" }

New-Item -ItemType Directory -Force $Prog | Out-Null

if ($Rollback) {
    if (-not (Test-Path $Prev)) { throw 'no previous version' }
    $tmp = Join-Path $Prog 'rollback.tmp'
    Copy-Item $Exe $tmp -Force
    Switch-Binary $Prev
    Move-Item $tmp $Prev -Force
    if ((Test-ServiceInstalled) -and -not (Test-Healthy)) { throw 'the previous version is not healthy' }
    Write-Log "rolled back to $(Get-InstalledVersion)"
    exit 0
}
if ($From) { Install-FromDir $From $null; exit 0 }

$rel = if ($Version) { Invoke-Api "releases/tags/$Version" } else { Invoke-Api 'releases/latest' }
$tag = [string]$rel.tag_name
if (-not (ConvertTo-Release $tag)) { throw "could not determine the release to install (got '$tag')" }
if ($Version -and $tag -cne $Version) { throw "asked for $Version, got $tag" }
$cur = Get-InstalledVersion
if ($tag -ceq $cur -and ($Check -or -not $Version)) { Write-Log "up to date ($cur)"; exit 0 }
if (-not $Version) {
    # Which release is "latest" is not signed: one that is not newer is never an update.
    $installed = ConvertTo-Release $cur
    if ($installed -and (ConvertTo-Release $tag) -lt $installed) {
        Write-Log "up to date ($cur); the latest release, $tag, is older and is ignored"
        exit 0
    }
}
if ($Check) {
    Write-Log "update available: $cur -> $tag"
    exit 10
}
# Refused here before anything is downloaded, and again on what the release is signed for.
Assert-Acceptable $tag $cur

$dl = Join-Path ([IO.Path]::GetTempPath()) ("fb-dl-" + [guid]::NewGuid())
New-Item -ItemType Directory $dl | Out-Null
try {
    Write-Log "downloading $tag"
    foreach ($name in $Asset, 'SHA256SUMS', 'SHA256SUMS.sig') {
        $a = $rel.assets | Where-Object name -EQ $name
        if (-not $a) { throw "release has no $name" }
        Invoke-Api "releases/assets/$($a.id)" 'application/octet-stream' (Join-Path $dl $name)
    }
    Install-FromDir $dl $tag
} finally {
    Remove-Item -Recurse -Force $dl -ErrorAction SilentlyContinue
}
