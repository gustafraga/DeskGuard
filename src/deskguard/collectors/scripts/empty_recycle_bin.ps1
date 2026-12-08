<#
.SYNOPSIS
    DeskGuard - Esvazia a Lixeira do usuario atual no Windows (Clear-RecycleBin).
#>

[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

try {
    Clear-RecycleBin -Force -ErrorAction SilentlyContinue | Out-Null
    $result = [ordered]@{ ok = $true; data = @{ "recycle_bin" = @{ cleared = $true } } }
    $result | ConvertTo-Json -Depth 4 -Compress
    exit 0
} catch {
    $result = [ordered]@{ ok = $false; message = $_.Exception.Message }
    $result | ConvertTo-Json -Depth 4 -Compress
    exit 1
}

