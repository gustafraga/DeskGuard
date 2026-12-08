<#
Limpeza de arquivos temporarios obsoletos do usuario e do sistema.
Remove apenas arquivos com mais de 7 dias sem alteracao em %TEMP% e C:\Windows\Temp.
#>

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

$cleanedFiles = 0
$cleanedBytes = 0
$cutoff = (Get-Date).AddDays(-7)

$tempDirs = @($env:TEMP, "$env:SystemRoot\Temp")
foreach ($dir in $tempDirs) {
    if (Test-Path -LiteralPath $dir) {
        Get-ChildItem -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object {
            try {
                if (-not $_.PSIsContainer -and $_.LastWriteTime -lt $cutoff) {
                    $size = $_.Length
                    Remove-Item -LiteralPath $_.FullName -Force -ErrorAction Stop
                    $cleanedFiles++
                    if ($size) { $cleanedBytes += $size }
                }
            } catch {}
        }
    }
}

$data = [ordered]@{
    cleaned_files = $cleanedFiles
    cleaned_mb = [Math]::Round($cleanedBytes / 1MB, 2)
    older_than_days = 7
    status = 'success'
}

$result = [ordered]@{ ok = $true; data = @{ "maintenance.temp" = $data } }
$result | ConvertTo-Json -Depth 6 -Compress
