<#
.SYNOPSIS
    Lancement automatique complet du système IDPS/SOC sur Windows.
    Démarre : API SOC + Agent de capture temps réel sur l'interface Wi-Fi.
.NOTES
    Exécuter en tant qu'Administrateur (obligatoire pour Scapy + netsh).
#>

[CmdletBinding()]
param(
    [string]$SocApiKey = $env:SOC_API_KEY,
    [string]$AgentId = "agent-windows-1",
    [string]$TargetIp = "192.168.1.58",
    [string]$CaptureInterface = "\Device\NPF_{8B2DAC3E-46EA-4133-BF3E-F67B12DE63F5}"
)

# =============================================================================
# 1. Vérification des droits Administrateur
# =============================================================================
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "Ce script doit être exécuté en tant qu'Administrateur."
    Write-Host "Faites un clic-droit sur PowerShell > 'Exécuter en tant qu'administrateur'."
    exit 1
}

# =============================================================================
# 2. Chemins et environnement
# =============================================================================
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvActivate = Join-Path $ProjectRoot ".venv\Scripts\Activate.ps1"
$VenvPython = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
$ApiScript = Join-Path $ProjectRoot "soc_platform\scripts\run_api.py"
$AgentScript = Join-Path $ProjectRoot "scripts\agent_live.py"
$EnvFile = Join-Path $ProjectRoot ".env"

if (-not (Test-Path $VenvActivate)) {
    Write-Error "Environnement virtuel introuvable : $VenvActivate"
    Write-Host "Créez-le avec : python -m venv .venv"
    exit 1
}
if (-not (Test-Path $ApiScript)) {
    Write-Error "Script API introuvable : $ApiScript"
    exit 1
}
if (-not (Test-Path $AgentScript)) {
    Write-Error "Script agent introuvable : $AgentScript"
    exit 1
}

# Charger .env s'il existe
if (Test-Path $EnvFile) {
    Get-Content $EnvFile | ForEach-Object {
        if ($_ -match "^([^=]+)=(.*)$") {
            $name = $Matches[1].Trim()
            $value = $Matches[2].Trim()
            [Environment]::SetEnvironmentVariable($name, $value, [EnvironmentVariableTarget]::Process)
        }
    }
    Write-Host "[OK] Fichier .env chargé." -ForegroundColor Green
} else {
    Write-Warning "Fichier .env introuvable. Copiez .env.example vers .env et adaptez."
}

# Re-lire SOC_API_KEY depuis l'environnement après chargement du .env
if ([string]::IsNullOrWhiteSpace($SocApiKey)) {
    $SocApiKey = $env:SOC_API_KEY
}

# =============================================================================
# 3. Sélection de l'interface Npcap pour la capture
# =============================================================================
Write-Host "[1/5] Vérification de l'interface réseau..." -ForegroundColor Cyan

$InterfaceList = & $VenvPython -c "
from scapy.all import get_if_list, get_if_addr
for iface in get_if_list():
    try:
        addr = get_if_addr(iface)
        if addr and addr not in ('0.0.0.0', '127.0.0.1', ''):
            print(iface + '|' + addr)
    except:
        pass
" 2>$null

$InterfaceFound = $false
foreach ($line in $InterfaceList) {
    if ($line -match '\\Device\\NPF_.*\|' + [regex]::Escape($TargetIp)) {
        $InterfaceFound = $true
        Write-Host "   Interface cible trouvée : $CaptureInterface ($TargetIp)" -ForegroundColor Green
        break
    }
}

if (-not $InterfaceFound) {
    Write-Warning "L'IP $TargetIp n'a pas été trouvée dans les interfaces actives."
    Write-Host "Interfaces disponibles :"
    $InterfaceList
    Write-Host "Utilisation de l'interface par défaut : $CaptureInterface" -ForegroundColor Yellow
}

Write-Host "   Interface de capture : $CaptureInterface" -ForegroundColor Green

# =============================================================================
# 4. Vérification de la clé API SOC
# =============================================================================
if ([string]::IsNullOrWhiteSpace($SocApiKey)) {
    Write-Error "SOC_API_KEY manquante. Définissez-la dans .env ou passez-la en paramètre."
    exit 1
}

# =============================================================================
# 5. Lancement de l'API SOC (fenêtre séparée)
# =============================================================================
Write-Host "[2/5] Lancement de l'API SOC sur http://localhost:8001..." -ForegroundColor Cyan

# NOTE PowerShell 5.1 : on évite les f-strings Python avec accolades dans
# la chaîne de commande ; on passe un script inline sans interpolation PowerShell.
$ApiCommand = "cd '" + $ProjectRoot + "'; .venv\Scripts\Activate.ps1; python -m soc_platform.scripts.run_api"
$ApiArgs = @(
    "-NoExit",
    "-Command",
    $ApiCommand
)
Start-Process powershell.exe -ArgumentList $ApiArgs -WindowStyle Normal

# Attendre que l'API soit disponible
Write-Host "   Attente du démarrage de l'API..." -ForegroundColor Yellow
$apiReady = $false
for ($i = 0; $i -lt 30; $i++) {
    try {
        $resp = Invoke-RestMethod -Uri "http://localhost:8001/health" -TimeoutSec 2 -ErrorAction Stop
        if ($resp.status -eq "ok") {
            $apiReady = $true
            break
        }
    } catch {}
    Start-Sleep -Seconds 1
}

if (-not $apiReady) {
    Write-Warning "L'API SOC n'a pas répondu à /health. Vérifiez les logs dans l'autre fenêtre."
} else {
    Write-Host "   API SOC prête." -ForegroundColor Green
}

# =============================================================================
# 6. Lancement de l'agent de capture temps réel (fenêtre séparée)
# =============================================================================
Write-Host "[3/6] Lancement de l'agent de capture sur $CaptureInterface..." -ForegroundColor Cyan

# NOTE PowerShell 5.1 : on définit AGENT_INTERFACE dans l'environnement
# du processus courant avant de lancer l'agent, pour éviter l'altération
# des antislashs NDIS en ligne de commande.
$env:AGENT_INTERFACE = $CaptureInterface
$AgentCommand = "cd '" + $ProjectRoot + "'; .venv\Scripts\Activate.ps1; python scripts/agent_live.py --agent-id '" + $AgentId + "' --soc-url http://localhost:8001 --soc-key '" + $SocApiKey + "'"
$AgentArgs = @(
    "-NoExit",
    "-Command",
    $AgentCommand
)
Start-Process powershell.exe -ArgumentList $AgentArgs -WindowStyle Normal

# =============================================================================
# 7. Lancement du dashboard React (fenêtre séparée)
# =============================================================================
Write-Host "[4/6] Lancement du dashboard React (http://localhost:5173)..." -ForegroundColor Cyan
$FrontendDir = Join-Path $ProjectRoot "frontend"
$PkgLock = Join-Path $FrontendDir "package-lock.json"
if (-not (Test-Path $PkgLock)) {
    Write-Warning "   package-lock.json introuvable. Exécutez 'npm install' dans $FrontendDir d'abord."
} else {
    $DashboardCommand = "cd '" + $FrontendDir + "'; npm.cmd run dev"
    $DashboardArgs = @("-NoExit", "-Command", $DashboardCommand)
    Start-Process powershell.exe -ArgumentList $DashboardArgs -WindowStyle Normal
    Write-Host "   Dashboard React lancé (fenêtre séparée)." -ForegroundColor Green
}

# =============================================================================
# 8. Résumé final
# =============================================================================
Write-Host ""
Write-Host "================================================================================" -ForegroundColor Green
Write-Host "  SYSTÈME IDPS/SOC LANCÉ EN TEMPS RÉEL" -ForegroundColor Green
Write-Host "================================================================================" -ForegroundColor Green
Write-Host "  Interface capturée : $CaptureInterface ($TargetIp)"
Write-Host "  API SOC            : http://localhost:8001"
Write-Host "  Dashboard React    : http://localhost:5173"
Write-Host "  Dashboard Streamlit: http://localhost:8501 (Docker)"
Write-Host ""
Write-Host "  ⚠️  SANS SWITCH SPAN : seul le trafic de VOTRE PC est capturé."
Write-Host "     Le trafic entre autres appareils du LAN n'est pas visible."
Write-Host ""
Write-Host "  Pour bloquer une IP après validation humaine :"
Write-Host "    .\soc_manage.ps1 -Action Block -IpAddress 1.2.3.4 -Reason 'Alerte validée'"
Write-Host "================================================================================" -ForegroundColor Green