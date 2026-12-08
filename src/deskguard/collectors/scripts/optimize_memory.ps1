<#
.SYNOPSIS
    DeskGuard - Otimizacao segura de memoria RAM (Working Set Trim via API Win32 EmptyWorkingSet).
    Nao encerra processos nem apaga dados: apenas devolve paginas ociosas dos processos do usuario ao sistema.
#>

[CmdletBinding()]
param()

$ErrorActionPreference = "SilentlyContinue"
$ProgressPreference = "SilentlyContinue"

$osBefore = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
$freeBeforeMb = if ($osBefore) { [Math]::Round([double]$osBefore.FreePhysicalMemory / 1024, 1) } else { 0.0 }

try {
    Add-Type -Namespace DeskGuard -Name NativeMem -MemberDefinition @"
[System.Runtime.InteropServices.DllImport("psapi.dll")]
public static extern bool EmptyWorkingSet(System.IntPtr hProcess);
"@ -ErrorAction SilentlyContinue | Out-Null
} catch {}

$trimmedCount = 0
$mySession = (Get-Process -Id $PID -ErrorAction SilentlyContinue).SessionId

Get-Process -ErrorAction SilentlyContinue |
Where-Object { $_.SessionId -eq $mySession -and $_.Id -ne $PID -and $_.WorkingSet64 -gt 20MB } |
ForEach-Object {
    try {
        if ([DeskGuard.NativeMem]::EmptyWorkingSet($_.Handle)) {
            $trimmedCount++
        }
    } catch {}
}

[System.GC]::Collect()
Start-Sleep -Milliseconds 400

$osAfter = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
$freeAfterMb = if ($osAfter) { [Math]::Round([double]$osAfter.FreePhysicalMemory / 1024, 1) } else { $freeBeforeMb }
$reclaimedMb = [Math]::Round([Math]::Max(0.0, $freeAfterMb - $freeBeforeMb), 1)

$data = [ordered]@{
    trimmed_processes = $trimmedCount
    free_before_mb = $freeBeforeMb
    free_after_mb = $freeAfterMb
    reclaimed_mb = $reclaimedMb
}

$result = [ordered]@{ ok = $true; data = @{ "memory" = $data } }
$result | ConvertTo-Json -Depth 4 -Compress

