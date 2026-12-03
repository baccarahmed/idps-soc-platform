
[CmdletBinding()]
param(
    [string]$SocApiKey = $env:SOC_API_KEY,
    [string]$AgentId   = "agent-windows-1",
    [string]$TargetIp  = "192.168.1.58"
)

$ErrorActionPreference = "Stop"

$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvPython = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
$EnvFile    = Join-Path $ProjectRoot ".env"

Write-Host "================================================================" -ForegroundColor Cyan
Write-Host "  DÉPLOIEMENT COMPLET IDPS/SOC - Windows" -ForegroundColor Cyan
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host "Répertoire : $ProjectRoot" -ForegroundColor Gray
Write-Host ""

# --- Vérifier droits Admin ---
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "❌ Ce script DOIT être exécuté en tant qu'Administrateur."
    Write-Host "   Faites clic-droit sur PowerShell → 'Exécuter en tant qu'administrateur'."
    exit 1
}

# --- Charger .env ---
if (Test-Path $EnvFile) {
    Get-Content $EnvFile | ForEach-Object {
        if ($_ -match "^([^=]+)=(.*)$") {
            $name = $Matches[1].Trim()
            $value = $Matches[2].Trim()
            [Environment]::SetEnvironmentVariable($name, $value, [EnvironmentVariableTarget]::Process)
        }
    }
    Write-Host "[OK] .env chargé." -ForegroundColor Green
} else {
    Write-Warning ".env introuvable."
}

# Fail-fast : aucun secret en dur, tout vient de .env ou de l'environnement.
foreach ($required in @('SOC_API_KEY', 'POSTGRES_DB', 'POSTGRES_USER', 'POSTGRES_PASSWORD', 'REDIS_PASSWORD')) {
    $value = if (Test-Path "Env:$required") { (Get-Item "Env:$required").Value } else { $null }
    if ([string]::IsNullOrWhiteSpace($value)) {
        Write-Error "$required manquante dans .env ou dans l'environnement."
        exit 1
    }
}
if ([string]::IsNullOrWhiteSpace($SocApiKey)) {
    $SocApiKey = $env:SOC_API_KEY
}

# --- Déterminer l'interface de capture (auto-détection par IP) ---
Write-Host "[1/7] Détection de l'interface réseau..." -ForegroundColor Cyan
$DetectedIface = & $VenvPython -c "
from scapy.all import get_if_list, get_if_addr
for iface in get_if_list():
    try:
        addr = get_if_addr(iface)
        if addr == '$TargetIp':
            print(iface)
            break
    except:
        pass
" 2>$null

if (-not [string]::IsNullOrWhiteSpace($DetectedIface)) {
    $CaptureInterface = $DetectedIface
    Write-Host "   Interface trouvée : $CaptureInterface ($TargetIp)" -ForegroundColor Green
} else {
    $CaptureInterface = "\Device\NPF_{8B2DAC3E-46EA-4133-BF3E-F67B12DE63F5}"
    Write-Warning "   Interface pour $TargetIp non trouvée, utilisation de : $CaptureInterface"
}

# --- Docker ---
Write-Host "[2/7] Vérification de Docker Compose..." -ForegroundColor Cyan
try {
    docker compose -f "$ProjectRoot\docker-compose.yml" up -d postgres redis soc-api 2>&1 | Out-Null
    Write-Host "   ✅ Docker Compose démarré" -ForegroundColor Green
} catch {
    Write-Warning "   Docker Compose n'a pas pu démarrer les conteneurs."
}

Start-Sleep -Seconds 8

# --- Attendre PostgreSQL ---
Write-Host "[3/7] Attente de PostgreSQL..." -ForegroundColor Cyan
$pgReady = $false
for ($i = 0; $i -lt 30; $i++) {
    # PostgreSQL n'est plus publie sur l'hote : sonde dans le conteneur.
    $pgTest = docker compose -f "$ProjectRoot\docker-compose.yml" exec -T postgres pg_isready -U $env:POSTGRES_USER -d $env:POSTGRES_DB 2>&1
    if ($LASTEXITCODE -eq 0) { $pgReady = $true; break }
    Start-Sleep -Seconds 2
}
if ($pgReady) { Write-Host "   ✅ PostgreSQL prêt" -ForegroundColor Green }
else { Write-Warning "   ⚠️  PostgreSQL pas joignable dans le conteneur (l'API tournera peut-être en mode dégradé)" }

# --- Attendre Redis ---
Write-Host "[4/7] Attente de Redis..." -ForegroundColor Cyan
$redisReady = $false
for ($i = 0; $i -lt 30; $i++) {
    # Redis exige requirepass : le mot de passe est injecte via REDISCLI_AUTH.
    $redisTest = docker compose -f "$ProjectRoot\docker-compose.yml" exec -T -e REDISCLI_AUTH=$env:REDIS_PASSWORD redis redis-cli ping 2>&1
    if ($redisTest -match "PONG") { $redisReady = $true; break }
    Start-Sleep -Seconds 2
}
if ($redisReady) { Write-Host "   ✅ Redis prêt" -ForegroundColor Green }
else { Write-Warning "   ⚠️  Redis pas joignable dans le conteneur" }

# --- Alembic migration ---
# NOTE : sous Windows, l'hôte ne peut pas toujours joindre PostgreSQL dans
# Docker (problème de routage localhost). La migration est déjà appliquée
# à l'intérieur du conteneur soc-api au démarrage ; ici on tente côté hôte
# mais on ne rend pas l'échec fatal.
Write-Host "[5/7] Migration Alembic (côté hôte)..." -ForegroundColor Cyan
$alembicResult = & $VenvPython -m alembic upgrade head 2>$null
if ($LASTEXITCODE -eq 0) {
    Write-Host "   ✅ Migration Alembic appliquée" -ForegroundColor Green
} else {
    Write-Warning "   ⚠️  Migration Alembic côté hôte échouée (PostgreSQL peut ne pas être joignable depuis Windows). Déjà appliquée dans le conteneur soc-api."
}

# --- Lancer l'API SOC ---
Write-Host "[6/7] Lancement de l'API SOC..." -ForegroundColor Cyan
# Vérifier si l'API tourne déjà (dans Docker)
$apiAlreadyReady = $false
try {
    $r = Invoke-RestMethod -Uri "http://localhost:8001/health" -TimeoutSec 2 -ErrorAction Stop
    $apiAlreadyReady = ($r.status -eq "ok")
} catch {}

if (-not $apiAlreadyReady) {
    $ApiArgs = @(
        "-NoExit",
        "-Command",
        "cd '" + $ProjectRoot + "'; .venv\Scripts\Activate.ps1; python -m soc_platform.scripts.run_api"
    )
    Start-Process powershell.exe -ArgumentList $ApiArgs -WindowStyle Normal
    Write-Host "   Attente du démarrage de l'API..." -ForegroundColor Yellow
    $apiReady = $false
    for ($i = 0; $i -lt 30; $i++) {
        try {
            $r = Invoke-RestMethod -Uri "http://localhost:8001/health" -TimeoutSec 2 -ErrorAction Stop
            if ($r.status -eq "ok") { $apiReady = $true; break }
        } catch {}
        Start-Sleep -Seconds 1
    }
    if ($apiReady) { Write-Host "   ✅ API SOC prête sur http://localhost:8001" -ForegroundColor Green }
    else { Write-Warning "   ⚠️  API SOC non joignable, vérifiez la fenêtre" }
} else {
    Write-Host "   ✅ API SOC déjà accessible sur http://localhost:8001" -ForegroundColor Green
}

# --- Lancer l'agent de capture ---
Write-Host "[7/8] Lancement de l'agent de capture..." -ForegroundColor Cyan
# NOTE PowerShell 5.1 : on définit AGENT_INTERFACE dans l'environnement
# du processus courant avant de lancer l'agent, pour éviter l'altération
# des antislashs NDIS en ligne de commande.
$env:AGENT_INTERFACE = $CaptureInterface
$AgentArgs = @(
    "-NoExit",
    "-Command",
    "cd '" + $ProjectRoot + "'; .venv\Scripts\Activate.ps1; python scripts/agent_live.py --agent-id '" + $AgentId + "' --soc-url http://localhost:8001 --soc-key '" + $SocApiKey + "'"
)
Start-Process powershell.exe -ArgumentList $AgentArgs -WindowStyle Normal
Write-Host "   ✅ Agent lancé (fenêtre séparée) sur $CaptureInterface" -ForegroundColor Green

# --- Lancer le dashboard React ---
Write-Host "[8/8] Lancement du dashboard React (http://localhost:5173)..." -ForegroundColor Cyan
$FrontendDir = Join-Path $ProjectRoot "frontend"
$PkgLock = Join-Path $FrontendDir "package-lock.json"
if (-not (Test-Path $PkgLock)) {
    Write-Warning "   package-lock.json introuvable. Exécutez 'npm install' dans $FrontendDir d'abord."
} else {
    $NpmCmd = "npm.cmd"
    $DashboardCommand = "cd '" + $FrontendDir + "'; " + $NpmCmd + " run dev"
    $DashboardArgs = @("-NoExit", "-Command", $DashboardCommand)
    Start-Process powershell.exe -ArgumentList $DashboardArgs -WindowStyle Normal
    Write-Host "   ✅ Dashboard React lancé (fenêtre séparée)." -ForegroundColor Green
}

Write-Host ""
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host "  DÉPLOIEMENT TERMINÉ" -ForegroundColor Cyan
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "  Prochaines étapes :"
Write-Host "    1. Tester la détection : python tools/dev/test_traffic_generator.py --quick"
Write-Host "    2. Vérifier les alertes : Invoke-RestMethod -Uri http://localhost:8001/alerts -Headers @{`"X-API-Key`"='" + $SocApiKey + "'}"
Write-Host "    3. Bloquer une IP : .\tools\ops\soc_manage.ps1 -Action Block -IpAddress 203.0.113.45 -Reason 'Test' -Hours 1"
Write-Host ""
Write-Host "  Dashboards :"
Write-Host "    - Streamlit : http://localhost:8501 (Docker)"
Write-Host "    - React     : http://localhost:5173"
Write-Host ""
Write-Host "  ⚠️  SANS SWITCH SPAN : seul le trafic de VOTRE PC est capturé."
Write-Host "================================================================" -ForegroundColor Cyan