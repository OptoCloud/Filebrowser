#Requires -Version 7
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../../deploy/windows/trust.ps1')

function Assert-TrustRejected([string]$Path, [string]$Reason) {
    try {
        Initialize-FilebrowserTrust -Path $Path -Create
    } catch {
        if ($_.Exception.Message -notlike "$Reason*") { throw }
        return
    }
    throw "Accepted unsafe settings at $Path"
}

$root = Join-Path $env:RUNNER_TEMP ("fb-trust-" + [guid]::NewGuid())
Initialize-FilebrowserTrust -Path $root -Create
$settings = Join-Path $root 'update.psd1'
$signers = Join-Path $root 'release_signers'
Set-Content -LiteralPath $settings -Value '@{}'
Set-Content -LiteralPath $signers -Value 'test'
New-Item -ItemType Directory -Path (Join-Path $root 'backups') | Out-Null
Initialize-FilebrowserTrust -Path $root -Create
Initialize-FilebrowserTrust -Path $root

# An attacker-owned settings directory, an unexpected file grant and a
# redirected backup directory must all fail before an elevated update.
$untrusted = Join-Path $root 'untrusted'
Initialize-FilebrowserTrust -Path $untrusted -Create
icacls $untrusted /setowner '*S-1-5-32-545' | Out-Null
if ($LASTEXITCODE) { throw 'Cannot set test owner' }
Assert-TrustRejected $untrusted 'Untrusted owner'

$redirect = Join-Path $root 'redirect'
Initialize-FilebrowserTrust -Path $redirect -Create
New-Item -ItemType Junction -Path (Join-Path $redirect 'backups') -Target (Join-Path $root 'backups') | Out-Null
Assert-TrustRejected $redirect 'Unexpected file type'

foreach ($file in $settings, $signers, $root) {
    icacls $file /grant '*S-1-5-32-545:M' | Out-Null
    if ($LASTEXITCODE) { throw 'Cannot set test permissions' }
    Assert-TrustRejected $root 'Unexpected access grant'
    icacls $file /remove:g '*S-1-5-32-545' | Out-Null
    if ($LASTEXITCODE) { throw 'Cannot reset test permissions' }
}
Initialize-FilebrowserTrust -Path $root
