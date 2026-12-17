# The installer and updater run elevated. Never repair an untrusted directory
# in place: changing its ACL cannot revoke existing handles or validate its contents.
function Assert-FilebrowserTrust {
    param([Parameter(Mandatory)][string]$Path, [switch]$Directory)

    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.PSIsContainer -ne $Directory.IsPresent -or
        ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Unexpected file type or reparse point at $Path"
    }
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $sid = [Security.Principal.SecurityIdentifier]
    $trusted = 'S-1-5-18', 'S-1-5-32-544' # SYSTEM and BUILTIN\Administrators
    if ($acl.GetOwner($sid).Value -notin $trusted -or -not $acl.AreAccessRulesCanonical) {
        throw "Untrusted owner or ACL at $Path"
    }
    $rules = $acl.GetAccessRules($true, $true, $sid)
    if (-not $rules.Count) { throw "Missing access rules at $Path" }
    foreach ($rule in $rules) {
        if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted) {
            throw "Unexpected access grant at $Path"
        }
    }
}

function Initialize-FilebrowserTrust {
    param([Parameter(Mandatory)][string]$Path, [switch]$Create)

    if ($Create) {
        # Apply the protected DACL at creation, without a writable interval.
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
        [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($Path), $acl)
    }
    # Create also succeeds when another process created the directory first.
    Assert-FilebrowserTrust -Path $Path -Directory
    foreach ($name in 'update.psd1', 'release_signers', 'backups') {
        $child = Join-Path $Path $name
        if (Test-Path -LiteralPath $child) {
            Assert-FilebrowserTrust -Path $child -Directory:($name -eq 'backups')
        }
    }
}
