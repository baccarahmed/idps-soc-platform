<#
.SYNOPSIS
    Blocage / déblocage manuel d'adresse IP sur Windows (netsh advfirewall).
    Aucune opération automatique : validation humaine requise.
.NOTES
    Exécuter en tant qu'Administrateur.
    Compatible PowerShell 5.1.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet("Block", "Unblock", "List", "Cleanup")]
    [string]$Action,

    [Parameter(Position = 1)]
    [string]$IpAddress,

    [Parameter(Position = 2)]
    [string]$Reason = "Bloqué par analyste SOC",

    [Parameter(Position = 3)]
    [int]$Hours = 24
)

$ErrorActionPreference = "Continue"

# Vérification admin
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "Ce script doit être exécuté en tant qu'Administrateur."
    exit 1
}

# Validation du format IP (IPv4 ou IPv6)
function Test-IpAddressValid {
    param([string]$Ip)
    if ([string]::IsNullOrWhiteSpace($Ip)) { return $false }
    try {
        $addr = [System.Net.IPAddress]::Parse($Ip)
        return $true
    } catch {
        return $false
    }
}

$BlockListDir = "C:\ProgramData\SOC"
$BlockListFile = Join-Path $BlockListDir "blocklist.json"
$RulePrefix = "SOC_BLOCK_"

if (-not (Test-Path $BlockListDir)) {
    New-Item -ItemType Directory -Path $BlockListDir -Force | Out-Null
}

function Load-BlockList {
    if (-not (Test-Path $BlockListFile)) { return @{} }
    $raw = Get-Content $BlockListFile -Raw -ErrorAction SilentlyContinue
    if (-not $raw) { return @{} }
    $parsed = $raw | ConvertFrom-Json -ErrorAction SilentlyContinue
    if (-not $parsed) { return @{} }
    return $parsed
}

function Save-BlockList {
    param([hashtable]$List)
    $json = $List | ConvertTo-Json -Depth 3
    Set-Content -Path $BlockListFile -Value $json -Encoding UTF8
}

function Get-RuleName {
    param([string]$Ip)
    # netsh n'accepte pas les points dans les noms de règle
    $safe = $Ip.Replace('.', '_').Replace(':', '_')
    return "${RulePrefix}${safe}"
}

function Test-NetshRuleExists {
    param([string]$RuleName)
    try {
        $output = netsh advfirewall firewall show rule name="$RuleName" 2>&1
        # netsh retourne "No rules match the specified criteria" si absente
        return ($output -notlike "*No rules match*")
    } catch {
        return $false
    }
}

function Invoke-NetshBlock {
    param([string]$Ip, [string]$RuleName, [string]$Description)
    try {
        $output = netsh advfirewall firewall add rule `
            "name=$RuleName" `
            "dir=in" `
            "action=block" `
            "remoteip=$Ip" `
            "enable=yes" `
            "description=$Description" 2>&1
        $exit = $LASTEXITCODE
        if ($exit -ne 0) {
            Write-Warning "netsh add rule pour $Ip a retourné le code $exit : $output"
            return $false
        }
        return $true
    } catch {
        Write-Error "Exception lors du netsh add rule pour $Ip : $_"
        return $false
    }
}

function Invoke-NetshUnblock {
    param([string]$RuleName)
    try {
        $output = netsh advfirewall firewall delete rule "name=$RuleName" 2>&1
        $exit = $LASTEXITCODE
        if ($exit -ne 0) {
            # Code 1 ou message "not found" = règle déjà absente, considéré comme succès
            if ($output -like "*not found*" -or $output -like "*No rules match*") {
                return $true
            }
            Write-Warning "netsh delete rule pour $RuleName a retourné le code $exit : $output"
            return $false
        }
        return $true
    } catch {
        Write-Error "Exception lors du netsh delete rule pour $RuleName : $_"
        return $false
    }
}

function Add-Block {
    param([string]$Ip, [string]$Reason, [int]$Hours)

    if (-not (Test-IpAddressValid $Ip)) {
        Write-Error "Adresse IP invalide : $Ip"
        return
    }
    if ($Ip -eq "127.0.0.1" -or $Ip -eq "::1") {
        Write-Error "Impossible de bloquer l'adresse loopback."
        return
    }

    $list = Load-BlockList
    if ($list -and $list.Contains($Ip)) {
        Write-Warning "$Ip est déjà bloqué : $($list[$Ip].Reason)"
        return
    }

    $ruleName = Get-RuleName $Ip
    $expire = (Get-Date).AddHours($Hours)
    $desc = "$Reason | Expire le $($expire.ToString('yyyy-MM-dd HH:mm'))"

    if (-not (Invoke-NetshBlock -Ip $Ip -RuleName $ruleName -Description $desc)) {
        Write-Error "Échec de l'ajout de la règle netsh pour $Ip (vérifiez les droits Administrateur)."
        return
    }

    if (-not $list) { $list = @{} }
    $list[$Ip] = @{
        Reason     = $Reason
        BlockedAt  = (Get-Date).ToString("o")
        UnblockAt  = $expire.ToString("o")
        Hours      = $Hours
        RuleName   = $ruleName
    }
    Save-BlockList $list

    Write-Host "[+] $Ip bloqué pour $Hours heure(s). Raison: $Reason" -ForegroundColor Green
}

function Remove-Block {
    param([string]$Ip)

    if (-not (Test-IpAddressValid $Ip)) {
        Write-Error "Adresse IP invalide : $Ip"
        return
    }

    $list = Load-BlockList
    if (-not $list -or -not $list.Contains($Ip)) {
        Write-Warning "$Ip n'est pas bloqué actuellement."
        return
    }

    $ruleName = $list[$Ip].RuleName
    if (-not (Invoke-NetshUnblock -RuleName $ruleName)) {
        Write-Error "Échec de la suppression de la règle netsh pour $Ip."
        return
    }

    $list.Remove($Ip)
    Save-BlockList $list

    Write-Host "[-] $Ip débloqué." -ForegroundColor Yellow
}

function Show-BlockList {
    $list = Load-BlockList
    if (-not $list -or $list.Count -eq 0) {
        Write-Host "Aucune IP bloquée actuellement."
        return
    }
    Write-Host "=== IP bloquées sur ce PC Windows ===" -ForegroundColor Cyan
    Write-Host ("{0,-18} | {1,-45} | {2,-24} | {3,-24}" -f "IP", "Raison", "Bloqué le", "Expire le")
    Write-Host ("-" * 120)
    foreach ($ip in $list.Keys) {
        $i = $list[$ip]
        Write-Host ("{0,-18} | {1,-45} | {2,-24} | {3,-24}" -f $ip, $i.Reason, $i.BlockedAt, $i.UnblockAt)
    }
}

function Cleanup-Expired {
    $list = Load-BlockList
    if (-not $list -or $list.Count -eq 0) { return }

    $now = Get-Date
    $toRemove = @()
    foreach ($ip in $list.Keys) {
        $expireStr = $list[$ip].UnblockAt
        if (-not [string]::IsNullOrWhiteSpace($expireStr)) {
            try {
                $expire = [datetime]::Parse($expireStr)
                if ($now -ge $expire) {
                    $ruleName = $list[$ip].RuleName
                    Invoke-NetshUnblock -RuleName $ruleName | Out-Null
                    $toRemove += $ip
                }
            } catch {
                Write-Warning "Impossible de parser la date d'expiration pour $Ip : $expireStr"
            }
        }
    }
    foreach ($ip in $toRemove) {
        $list.Remove($ip)
    }
    if ($toRemove.Count -gt 0) {
        Save-BlockList $list
        Write-Host "Nettoyage : $($toRemove.Count) règle(s) expirée(s) supprimée(s)." -ForegroundColor Green
    } else {
        Write-Host "Aucune règle expirée à nettoyer."
    }
}

# Nettoyage automatique des règles expirées au démarrage
Cleanup-Expired

switch ($Action) {
    "Block" {
        if (-not $IpAddress) {
            Write-Error "L'adresse IP est requise pour Block."
            exit 1
        }
        Add-Block $IpAddress $Reason $Hours
    }
    "Unblock" {
        if (-not $IpAddress) {
            Write-Error "L'adresse IP est requise pour Unblock."
            exit 1
        }
        Remove-Block $IpAddress
    }
    "List" {
        Show-BlockList
    }
    "Cleanup" {
        Write-Host "Nettoyage des règles expirées terminé."
    }
}