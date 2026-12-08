<#
.SYNOPSIS
    DeskGuard - Estabilidade do Windows: reinicializacao pendente (Pending Reboot),
    programas na inicializacao (Startup) e falhas/travamentos de aplicativos nos ultimos 3 dias.
    Estritamente somente leitura.
#>

[CmdletBinding()]
param()

$ErrorActionPreference = "SilentlyContinue"
$ProgressPreference = "SilentlyContinue"

$data = [ordered]@{}

# 1. Reinicializacao pendente (chaves classicas do Windows Update / CBS / Sessao)
try {
    $reasons = @()
    if (Test-Path -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending") {
        $reasons += "Component Based Servicing (atualizacao do Windows)"
    }
    if (Test-Path -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired") {
        $reasons += "Windows Update"
    }
    $sm = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" -Name "PendingFileRenameOperations" -ErrorAction SilentlyContinue
    if ($null -ne $sm -and $sm.PendingFileRenameOperations) {
        $reasons += "Arquivos aguardando substituicao no boot"
    }
    $data["pending_reboot"] = [ordered]@{
        reboot_pending = ($reasons.Count -gt 0)
        reasons = $reasons
    }
} catch {
    $data["pending_reboot"] = @{ error = $_.Exception.Message }
}

# 2. Programas na inicializacao (Startup)
try {
    $startup = @(
        Get-CimInstance -ClassName Win32_StartupCommand -ErrorAction SilentlyContinue |
        Select-Object -First 25 |
        ForEach-Object {
            $cmd = [string]$_.Command
            [ordered]@{
                name = [string]$_.Name
                location = [string]$_.Location
                command = $cmd.Substring(0, [Math]::Min(100, $cmd.Length))
            }
        }
    )
    $data["startup_apps"] = $startup
} catch {
    $data["startup_apps"] = @()
}

# 3. Falhas de aplicativos e desligamentos inesperados (ultimos 3 dias, limitado a 10)
try {
    $since = (Get-Date).AddDays(-3)
    $appEvents = @(
        Get-WinEvent -FilterHashtable @{ LogName = "Application"; Level = 2; ProviderName = @("Application Error", "Application Hang"); StartTime = $since } -MaxEvents 10 -ErrorAction SilentlyContinue |
        ForEach-Object {
            $firstLine = (([string]$_.Message) -split "`r?`n")[0]
            [ordered]@{
                time = $_.TimeCreated.ToString("yyyy-MM-dd HH:mm")
                source = [string]$_.ProviderName
                event_id = [int]$_.Id
                summary = $firstLine.Substring(0, [Math]::Min(120, $firstLine.Length))
            }
        }
    )
    $bsodEvents = @(
        Get-WinEvent -FilterHashtable @{ LogName = "System"; Id = @(41, 1001); StartTime = $since } -MaxEvents 5 -ErrorAction SilentlyContinue |
        Where-Object { $_.ProviderName -match "Kernel-Power|WER-SystemErrorReporting" } |
        ForEach-Object {
            [ordered]@{
                time = $_.TimeCreated.ToString("yyyy-MM-dd HH:mm")
                source = [string]$_.ProviderName
                event_id = [int]$_.Id
                summary = "Desligamento inesperado ou BugCheck registrado"
            }
        }
    )
    $data["recent_crashes"] = @($bsodEvents + $appEvents)
} catch {
    $data["recent_crashes"] = @()
}

$result = [ordered]@{ ok = $true; data = $data }
$result | ConvertTo-Json -Depth 5 -Compress

