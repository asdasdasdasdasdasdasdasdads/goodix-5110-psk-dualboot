# unseal_with_entropy.ps1
# Offline DPAPI unseal using a captured entropy blob.
# Use this if grab_dpapi.py captured entropy.bin (from the KDF hook) but did
# NOT catch the UNSEAL output directly. DPAPI is machine-scoped, so this MUST
# run on THIS Windows machine. Run from any terminal (admin not required for
# LocalMachine unprotect, but run as admin if it says access denied).
#
#   .\unseal_with_entropy.ps1
#
# Produces psk_unsealed.bin. If it's 32 bytes, that's the PSK -> copy to Linux
# as /etc/goodix.psk. If longer, there's an extra AES layer (see notes).

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Security

$dir     = Split-Path -Parent $MyInvocation.MyCommand.Path
$blobPath = Join-Path $dir "Goodix_Cache.bin"
$entPath  = Join-Path $dir "entropy.bin"

if (!(Test-Path $blobPath)) { throw "Goodix_Cache.bin not found next to this script. Copy it here." }
if (!(Test-Path $entPath))  { throw "entropy.bin not found. Run grab_dpapi.py first to capture it." }

$blob    = [System.IO.File]::ReadAllBytes($blobPath)
$entropy = [System.IO.File]::ReadAllBytes($entPath)
Write-Host ("blob    = {0} bytes" -f $blob.Length)
Write-Host ("entropy = {0} bytes" -f $entropy.Length)

foreach ($scope in @([System.Security.Cryptography.DataProtectionScope]::LocalMachine,
                     [System.Security.Cryptography.DataProtectionScope]::CurrentUser)) {
    try {
        $out = [System.Security.Cryptography.ProtectedData]::Unprotect($blob, $entropy, $scope)
        $hex = ($out | ForEach-Object { $_.ToString("x2") }) -join ""
        Write-Host ("`n*** SUCCESS ({0}) : {1} bytes ***" -f $scope, $out.Length) -ForegroundColor Green
        Write-Host $hex
        $outPath = Join-Path $dir "psk_unsealed.bin"
        [System.IO.File]::WriteAllBytes($outPath, $out)
        Write-Host ("saved -> {0}" -f $outPath)
        if ($out.Length -eq 32) {
            [System.IO.File]::WriteAllBytes((Join-Path $dir "psk.bin"), $out)
            Write-Host ">>> 32-byte PSK saved to psk.bin <<<" -ForegroundColor Green
        }
        exit 0
    } catch {
        Write-Host ("  {0}: {1}" -f $scope, $_.Exception.Message) -ForegroundColor DarkYellow
    }
}
Write-Host "`nBoth scopes failed. The entropy may be wrong, or the blob needs a different entropy length." -ForegroundColor Red
