<#
.SYNOPSIS
    DeskGuard - Limpeza profunda da fila de impressao travada.
    Para o servico Spooler, remove arquivos .SPL/.SHD presos em System32\spool\PRINTERS e inicia o Spooler.
    Requer privilegios de Administrador.
#>

[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

try {
    $spoolDir = Join-Path $env:SystemRoot "System32\spool\PRINTERS"
    Stop-Service -Name "Spooler" -Force -ErrorAction Stop
    Start-Sleep -Seconds 1

    $removed = 0
    if (Test-Path -LiteralPath $spoolDir) {
        Get-ChildItem -LiteralPath $spoolDir -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
            try {
                Remove-Item -LiteralPath $_.FullName -Force -ErrorAction Stop
                $removed++
            } catch {}
        }
    }

    Start-Service -Name "Spooler" -ErrorAction Stop
    Start-Sleep -Seconds 1
    $after = Get-Service -Name "Spooler" -ErrorAction Stop

    $data = [ordered]@{
        removed_spool_files = $removed
        after_status = [string]$after.Status
    }
    $result = [ordered]@{ ok = $true; data = @{ "spool_queue" = $data } }
    $result | ConvertTo-Json -Depth 4 -Compress
    exit 0
} catch {
    try { Start-Service -Name "Spooler" -ErrorAction SilentlyContinue } catch {}
    $result = [ordered]@{
        ok = $false
        error_code = "CLEAR_QUEUE_FAILED"
        message = $_.Exception.Message
    }
    $result | ConvertTo-Json -Depth 4 -Compress
    exit 1
}

