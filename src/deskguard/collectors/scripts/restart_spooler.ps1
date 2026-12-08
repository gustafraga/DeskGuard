<#
.SYNOPSIS
    DeskGuard - Manutencao: Reiniciar o servico Print Spooler.

.DESCRIPTION
    Inicia ou reinicia o servico Spooler (fila de impressao) e devolve o estado
    anterior e o estado final em JSON.
#>

[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

try {
    $serviceName = "Spooler"
    $before = Get-Service -Name $serviceName -ErrorAction Stop
    $beforeStatus = [string]$before.Status

    if ($beforeStatus -eq "Running") {
        Restart-Service -Name $serviceName -Force -ErrorAction Stop
        $action = "restart"
    } else {
        Start-Service -Name $serviceName -ErrorAction Stop
        $action = "start"
    }
    Start-Sleep -Seconds 2

    $after = Get-Service -Name $serviceName -ErrorAction Stop
    $afterStatus = [string]$after.Status

    $data = [ordered]@{
        service = $serviceName
        before_status = $beforeStatus
        after_status = $afterStatus
        action = $action
        timestamp = (Get-Date).ToUniversalTime().ToString("o")
    }

    $result = [ordered]@{ ok = $true; data = @{ "spooler" = $data } }
    $result | ConvertTo-Json -Depth 5 -Compress
    exit 0
} catch {
    $result = [ordered]@{
        ok = $false
        error_code = "SPOOLER_RESTART_FAILED"
        message = $_.Exception.Message
    }
    $result | ConvertTo-Json -Depth 4 -Compress
    exit 1
}

