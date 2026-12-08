<#
.SYNOPSIS
    DeskGuard - Coleta somente leitura de desempenho e recursos (CPU, RAM, processos e uptime).
#>

[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$data = [ordered]@{}

try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $totalKb = [double]$os.TotalVisibleMemorySize
    $freeKb = [double]$os.FreePhysicalMemory
    $usedKb = [Math]::Max(0.0, $totalKb - $freeKb)
    $usedPct = if ($totalKb -gt 0) { [Math]::Round(($usedKb / $totalKb) * 100, 1) } else { 0.0 }
    $uptimeHours = [Math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1)

    $cpuLoad = $null
    try {
        $cpus = @(Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop)
        $loads = @($cpus | Where-Object { $null -ne $_.LoadPercentage } | ForEach-Object { [double]$_.LoadPercentage })
        if ($loads.Count -gt 0) {
            $cpuLoad = [Math]::Round(($loads | Measure-Object -Average).Average, 1)
        }
    } catch {}

    $data["summary"] = [ordered]@{
        cpu_load_percent = $cpuLoad
        memory_total_gb = [Math]::Round($totalKb / 1MB, 2)
        memory_used_gb = [Math]::Round($usedKb / 1MB, 2)
        memory_free_gb = [Math]::Round($freeKb / 1MB, 2)
        memory_used_percent = $usedPct
        uptime_hours = $uptimeHours
        last_boot = $os.LastBootUpTime.ToUniversalTime().ToString("o")
    }
} catch {
    $data["summary"] = @{ error = $_.Exception.Message }
}

try {
    $procs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -ne "Idle" })
    $topMem = @(
        $procs |
        Sort-Object -Property WorkingSet64 -Descending |
        Select-Object -First 8 |
        ForEach-Object {
            [ordered]@{
                name = [string]$_.ProcessName
                pid = [int]$_.Id
                memory_mb = [Math]::Round($_.WorkingSet64 / 1MB, 1)
                cpu_seconds = if ($null -ne $_.CPU) { [Math]::Round([double]$_.CPU, 1) } else { 0.0 }
            }
        }
    )
    $data["top_processes"] = $topMem
} catch {
    $data["top_processes"] = @()
}

$result = [ordered]@{ ok = $true; data = $data }
$result | ConvertTo-Json -Depth 5 -Compress

