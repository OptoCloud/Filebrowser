#Requires -Version 7.3
<#
  Exercises deploy/windows/update.ps1 against release files made here and signed
  with a throwaway key, with stand-ins for the GitHub API: a release is
  installed only when it is signed for its own version and is not older than
  the installed one. Needs Go (for binaries that report a version), OpenSSH and,
  for the real trust.ps1, an elevated prompt.
#>
param([string]$Deploy = (Join-Path $PSScriptRoot '../../deploy/windows'))
$ErrorActionPreference = 'Stop'
. (Join-Path $Deploy 'trust.ps1')
$update = Join-Path $Deploy 'update.ps1'
$asset = 'filebrowser-windows-amd64.exe'

$root = Join-Path ($env:RUNNER_TEMP ?? [IO.Path]::GetTempPath()) ("fb-update-" + [guid]::NewGuid())
$data = Join-Path $root 'data'
$prog = Join-Path $root 'prog'
$releases = Join-Path $root 'releases'
$source = Join-Path $root 'source'
New-Item -ItemType Directory $root, $prog, $releases, $source | Out-Null
Initialize-FilebrowserTrust -Path $data -Create

$key = Join-Path $root 'key'
ssh-keygen -q -t ed25519 -N '' -C '' -f $key
if ($LASTEXITCODE) { throw 'cannot create the test key' }
[IO.File]::WriteAllText((Join-Path $data 'release_signers'),
    "filebrowser-release namespaces=`"filebrowser-release`" $("$(Get-Content "$key.pub")".Trim())`n")

Set-Content -LiteralPath (Join-Path $source 'go.mod') -Value "module standin`n`ngo 1.21"
Set-Content -LiteralPath (Join-Path $source 'main.go') -Value @'
package main

import "fmt"

var version = "dev"

func main() { fmt.Println(version) }
'@

function New-Binary([string]$reports, [string]$path) {
    Push-Location $source
    try { go build -ldflags "-X main.version=$reports" -o $path . } finally { Pop-Location }
    if ($LASTEXITCODE) { throw 'cannot build the stand-in binary' }
}

# Release files in $releases\$name. The binary reports version $reports, and
# SHA256SUMS carries one version line per $signed, as release.yml writes it.
function New-Release([string]$name, [string]$reports, [string[]]$signed) {
    $dir = Join-Path $releases $name
    New-Item -ItemType Directory $dir | Out-Null
    New-Binary $reports (Join-Path $dir $asset)
    $sums = "$((Get-FileHash (Join-Path $dir $asset) -Algorithm SHA256).Hash.ToLowerInvariant())  $asset`n"
    foreach ($v in $signed) { $sums += "# filebrowser-release $v`n" }
    [IO.File]::WriteAllText((Join-Path $dir 'SHA256SUMS'), $sums)
    ssh-keygen -q -Y sign -f $key -n filebrowser-release (Join-Path $dir 'SHA256SUMS')
    if ($LASTEXITCODE) { throw 'cannot sign the test release' }
}

# The repository as the stand-ins below serve it: path -> release, or -> asset file.
$fakeApi = @{}
$fakeAssets = 0
function Publish-Release([string]$name, [string]$tag) {
    $assets = foreach ($f in $asset, 'SHA256SUMS', 'SHA256SUMS.sig') {
        $script:fakeAssets++
        $fakeApi["releases/assets/$fakeAssets"] = Join-Path $releases $name $f
        [pscustomobject]@{ name = $f; id = $fakeAssets }
    }
    $fakeApi["releases/tags/$tag"] = [pscustomobject]@{ tag_name = $tag; assets = @($assets) }
}
function Set-Latest([string]$tag) { $fakeApi['releases/latest'] = $fakeApi["releases/tags/$tag"] }

# update.ps1 resolves these functions before the cmdlets of the same name.
function Get-FakeApi([string]$uri) {
    $path = $uri -replace '^https://api\.github\.com/repos/optocloud/filebrowser/', ''
    if (-not $fakeApi.ContainsKey($path)) { throw "404: $uri" }
    $fakeApi[$path]
}
function Invoke-RestMethod { param($Uri, $Headers) Get-FakeApi $Uri }
function Invoke-WebRequest { param($Uri, $Headers, $OutFile, [switch]$UseBasicParsing) Copy-Item (Get-FakeApi $Uri) $OutFile }

function Get-Installed {
    $exe = Join-Path $prog 'filebrowser.exe'
    if (Test-Path $exe) { "$(& $exe version)".Trim() } else { 'none' }
}

# The updater ends with $status, says $message and leaves $version installed.
function Assert-Update([int]$status, [string]$version, [string]$message, [hashtable]$with = @{}) {
    $global:LASTEXITCODE = 0
    try {
        $out = & $update @with -InstallDir $prog -DataDir $data 6>&1 | Out-String
        $got = $LASTEXITCODE
    } catch {
        $out = "$_"
        $got = 1
    }
    $now = Get-Installed
    $call = ($with.GetEnumerator() | ForEach-Object { "-$($_.Key) $($_.Value)" }) -join ' '
    if ($got -ne $status -or -not $out.Contains($message) -or $now -cne $version) {
        throw "update.ps1 $call`n  want: exit $status, `"$message`", $version installed`n  got:  exit $got, $now installed, output:`n$out"
    }
    Write-Host "ok: update.ps1 $call ($message)"
}
function Get-ReleaseDir([string]$name) { Join-Path $releases $name }

New-Release v1.0.0 v1.0.0 v1.0.0
New-Release v1.1.0 v1.1.0 v1.1.0
New-Release v2.0.0 v2.0.0 v2.0.0
New-Release legacy v1.5.0 @()                 # as published before SHA256SUMS named its version
New-Release relabelled v1.0.0 v3.0.0          # signed for a version its binary is not
New-Release twice v2.1.0 v2.1.0, v2.2.0       # two version lines
New-Release malformed v2.1.0 v2.1             # not vMAJOR.MINOR.PATCH
Copy-Item -Recurse (Get-ReleaseDir v2.0.0) (Get-ReleaseDir edited) # the version line changed after signing
$editedSums = Join-Path (Get-ReleaseDir edited) 'SHA256SUMS'
[IO.File]::WriteAllText($editedSums, [IO.File]::ReadAllText($editedSums).Replace('release v2.0.0', 'release v9.0.0'))

Write-Host '== offline (-From)'
Assert-Update 1 none 'v1.1.0 is older than v2.0.0, the oldest release accepted' @{ MinVersion = 'v2.0.0'; From = Get-ReleaseDir v1.1.0 }
Assert-Update 0 v1.1.0 'installed v1.1.0' @{ MinVersion = 'v1.1.0'; From = Get-ReleaseDir v1.1.0 }
Assert-Update 1 v1.1.0 'v1.0.0 is older than the installed v1.1.0' @{ From = Get-ReleaseDir v1.0.0 }
Assert-Update 1 v1.1.0 'does not name the version it is signed for' @{ From = Get-ReleaseDir legacy }
Assert-Update 1 v1.1.0 'the binary reports v1.0.0 but is signed as v3.0.0' @{ From = Get-ReleaseDir relabelled }
Assert-Update 1 v1.1.0 'signed for an invalid version' @{ From = Get-ReleaseDir twice }
Assert-Update 1 v1.1.0 'signed for an invalid version' @{ From = Get-ReleaseDir malformed }
Assert-Update 1 v1.1.0 'SHA256SUMS signature is invalid' @{ From = Get-ReleaseDir edited }
Assert-Update 0 v1.1.0 'v1.1.0 is already installed' @{ From = Get-ReleaseDir v1.1.0 }

Write-Host '== a deliberate rollback (-AllowDowngrade)'
Assert-Update 1 v1.1.0 '-AllowDowngrade needs -Version or -From' @{ AllowDowngrade = $true }
Assert-Update 1 v1.1.0 'v1.0.0 is older than v1.1.0, the oldest release accepted' @{ MinVersion = 'v1.1.0'; From = Get-ReleaseDir v1.0.0; AllowDowngrade = $true }
Assert-Update 0 v1.0.0 'installed v1.0.0' @{ From = Get-ReleaseDir v1.0.0; AllowDowngrade = $true }
Assert-Update 0 v1.5.0 'installed v1.5.0' @{ From = Get-ReleaseDir legacy; AllowDowngrade = $true }

Write-Host '== online'
Publish-Release v1.0.0 v1.0.0
Publish-Release v1.1.0 v1.1.0
Publish-Release v2.0.0 v2.0.0
Set-Latest v2.0.0
Assert-Update 10 v1.5.0 'update available: v1.5.0 -> v2.0.0' @{ Check = $true }
Assert-Update 0 v2.0.0 'installed v2.0.0'
Assert-Update 0 v2.0.0 'up to date (v2.0.0)'

# Whoever can edit releases, but cannot sign one, points "latest" back at an older release.
Set-Latest v1.1.0
Assert-Update 0 v2.0.0 'the latest release, v1.1.0, is older and is ignored'
Assert-Update 0 v2.0.0 'the latest release, v1.1.0, is older and is ignored' @{ Check = $true }

# The same person publishes an older release's complete, validly signed files under a new tag.
Publish-Release v1.1.0 v3.0.0
Set-Latest v3.0.0
Assert-Update 1 v2.0.0 'release v3.0.0 holds the files of v1.1.0'
Publish-Release legacy v3.1.0
Set-Latest v3.1.0
Assert-Update 1 v2.0.0 'does not name the version it is signed for'
Assert-Update 1 v2.0.0 'does not name the version it is signed for' @{ Version = 'v3.1.0' }

Assert-Update 1 v2.0.0 'v1.1.0 is older than the installed v2.0.0' @{ Version = 'v1.1.0' }
Assert-Update 1 v2.0.0 '-Version needs vMAJOR.MINOR.PATCH' @{ Version = 'latest' }
Assert-Update 0 v1.1.0 'installed v1.1.0' @{ Version = 'v1.1.0'; AllowDowngrade = $true }
Set-Latest v2.0.0
Assert-Update 0 v2.0.0 'installed v2.0.0'

# An installed binary that is no release cannot be compared: nothing replaces it unasked.
New-Binary dev (Join-Path $prog 'filebrowser.exe')
Assert-Update 1 dev "the installed version 'dev' is not a release"
Assert-Update 10 dev 'update available: dev -> v2.0.0' @{ Check = $true }

Remove-Item -Recurse -Force $root
Write-Host 'all updater checks passed'
