<#
.SYNOPSIS
    DeskGuard - Saude corporativa: pastas de rede (SMB), Entra ID/SSO (dsregcmd),
    proxy, VPN, sincronia de relogio (W32Time) e certificados proximos do vencimento.
    Estritamente somente leitura; nenhuma chave privada e acessada.
#>

[CmdletBinding()]
param()

$ErrorActionPreference = "SilentlyContinue"
$ProgressPreference = "SilentlyContinue"

$data = [ordered]@{}

# 1. Unidades mapeadas / SMB
try {
    $drives = @()
    if (Get-Command Get-SmbMapping -ErrorAction SilentlyContinue) {
        $drives = @(
            Get-SmbMapping -ErrorAction SilentlyContinue | ForEach-Object {
                [ordered]@{
                    local_path = [string]$_.LocalPath
                    remote_path = [string]$_.RemotePath
                    status = [string]$_.Status
                }
            }
        )
    } else {
        $drives = @(
            Get-CimInstance -ClassName Win32_MappedLogicalDisk -ErrorAction SilentlyContinue | ForEach-Object {
                [ordered]@{
                    local_path = [string]$_.DeviceID
                    remote_path = [string]$_.ProviderName
                    status = "Mapped"
                }
            }
        )
    }
    $data["smb_mappings"] = $drives
} catch {
    $data["smb_mappings"] = @()
}

# 2. Proxy do usuario (WinINET) e VPN
try {
    $regPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    $inet = Get-ItemProperty -LiteralPath $regPath -ErrorAction SilentlyContinue
    $proxyEnabled = [bool]($inet.ProxyEnable -eq 1)
    $proxyServer = if ($inet.ProxyServer) { [string]$inet.ProxyServer } else { "" }
    $autoConfig = if ($inet.AutoConfigURL) { [string]$inet.AutoConfigURL } else { "" }

    $vpnAdapters = @()
    if (Get-Command Get-NetAdapter -ErrorAction SilentlyContinue) {
        $vpnAdapters = @(
            Get-NetAdapter -ErrorAction SilentlyContinue |
            Where-Object {
                $_.InterfaceDescription -match "VPN|WireGuard|Cisco|AnyConnect|Forti|GlobalProtect|SonicWall|TAP-Windows|WAN Miniport.*IKEv2|Juniper|OpenVPN" -and
                $_.Status -eq "Up"
            } |
            ForEach-Object { [string]$_.Name + " (" + [string]$_.InterfaceDescription + ")" }
        )
    }

    $data["proxy_vpn"] = [ordered]@{
        proxy_enabled = $proxyEnabled
        proxy_server = $proxyServer
        pac_url = $autoConfig
        active_vpn_adapters = $vpnAdapters
    }
} catch {
    $data["proxy_vpn"] = @{ error = $_.Exception.Message }
}

# 3. Entra ID / Hybrid Join (dsregcmd /status)
try {
    $dsOut = (& dsregcmd.exe /status 2>$null) -join "`n"
    $parsed = [ordered]@{}
    foreach ($key in @("AzureAdJoined", "DomainJoined", "WorkplaceJoined", "AzureAdPrt", "NgcSet")) {
        $m = [regex]::Match($dsOut, "(?im)^\s*$key\s*:\s*(\S+)")
        if ($m.Success) {
            $parsed[$key.ToLower()] = $m.Groups[1].Value.Trim()
        }
    }
    $data["sso_join"] = $parsed
} catch {
    $data["sso_join"] = @{}
}

# 4. Servico de horario (W32Time)
try {
    $w32 = Get-Service -Name "W32Time" -ErrorAction SilentlyContinue
    $tz = (Get-TimeZone -ErrorAction SilentlyContinue).Id
    $data["time_sync"] = [ordered]@{
        w32time_status = if ($w32) { [string]$w32.Status } else { "NotFound" }
        w32time_start_type = if ($w32) { [string]$w32.StartType } else { "Unknown" }
        timezone = if ($tz) { [string]$tz } else { "" }
        local_time_iso = (Get-Date).ToString("o")
    }
} catch {
    $data["time_sync"] = @{ error = $_.Exception.Message }
}

# 5. Certificados digitais pessoais (metadados publicos de validade, sem chave privada)
try {
    $now = Get-Date
    $certs = @(
        Get-ChildItem -LiteralPath "Cert:\CurrentUser\My" -ErrorAction SilentlyContinue |
        Select-Object -First 25 |
        ForEach-Object {
            $daysLeft = [int][Math]::Floor(($_.NotAfter - $now).TotalDays)
            $cn = $_.Subject
            if ($cn -match "CN=([^,]+)") { $cn = $Matches[1] }
            [ordered]@{
                subject = ([string]$cn).Substring(0, [Math]::Min(80, ([string]$cn).Length))
                issuer = ([string]$_.Issuer).Substring(0, [Math]::Min(60, ([string]$_.Issuer).Length))
                expires_at = $_.NotAfter.ToString("yyyy-MM-dd")
                days_left = $daysLeft
            }
        }
    )
    $data["certificates"] = $certs
} catch {
    $data["certificates"] = @()
}

$result = [ordered]@{ ok = $true; data = $data }
$result | ConvertTo-Json -Depth 5 -Compress

