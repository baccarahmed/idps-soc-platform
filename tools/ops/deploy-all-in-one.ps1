<#
.SYNOPSIS
    Déploiement tout-en-un du système IDPS/SOC sur Windows.
    Installe les dépendances Python, démarre Docker (PostgreSQL + Redis + API SOC),
    applique la migration Alembic, lance l'agent de capture et vérifie le fonctionnement.

.NOTES
    Exécuter en tant qu'Administrateur.
    Compatible PowerShell 5.1.
    Aucun secret en dur : tout provient du fichier .env ou des variables d'environnement.
#>

[CmdletBinding()]
param(
    [switch]$SkipDocker,
    [switch]$SkipAgent,
    [string]$SocApiKey = $env:SOC_API_KEY,
    [string]$AgentId = "agent-windows-1",
    [string]$CaptureInterface = $env:CAPTURE_INTERFACE,
    [string]$TargetIp = "192.168.1.58"
)

$ErrorActionPreference = "Continue"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvActivate = Join-Path $ProjectRoot ".venv\Scripts\Activate.ps1"
$VenvPython = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
$Pip = Join-Path $ProjectRoot ".venv\Scripts\pip.exe"
$EnvFile = Join-Path $ProjectRoot ".env"
$EnvExample = Join-Path $ProjectRoot ".env.example"

Write-Host "================================================================" -ForegroundColor Cyan
Write-Host "  DEPLOIEMENT TOUT-EN-UN IDPS/SOC - Windows" -ForegroundColor Cyan
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host "Répertoire : $ProjectRoot" -ForegroundColor Gray
Write-Host ""

# =============================================================================
# 0. Vérification des droits Administrateur
# =============================================================================
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "Ce script doit être exécuté en tant qu'Administrateur."
    Write-Host "Faites un clic-droit sur PowerShell > 'Exécuter en tant qu'administrateur'."
    exit 1
}

# =============================================================================
# 1. Environnement virtuel Python
# =============================================================================
Write-Host "[1/8] Vérification de l'environnement virtuel Python..." -ForegroundColor Cyan

if (-not (Test-Path $VenvActivate)) {
    Write-Host "   Création de l'environnement virtuel .venv ..." -ForegroundColor Yellow
    python -m venv .venv | Out-Null
    if (-not (Test-Path $VenvActivate)) {
        Write-Error "Échec de la création de l'environnement virtuel."
        exit 1
    }
}

# Activer le venv
& $VenvActivate | Out-Null

$pythonVersion = & $VenvPython --version 2>&1
Write-Host "   Python : $pythonVersion" -ForegroundColor Green

# =============================================================================
# 2. Fichier .env
# =============================================================================
Write-Host "[2/8] Vérification du fichier .env..." -ForegroundColor Cyan

if (-not (Test-Path $EnvFile)) {
    if (Test-Path $EnvExample) {
        Write-Host "   Copie de .env.example vers .env ..." -ForegroundColor Yellow
        Copy-Item $EnvExample $EnvFile
        Write-Warning "   Le fichier .env a été créé depuis .env.example. MODIFIEZ-LE avec vos propres secrets avant de continuer !"
        Write-Host "   Appuyez sur une touche pour continuer après avoir édité .env..."
        $null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")
    } else {
        Write-Error "Fichier .env et .env.example introuvables."
        exit 1
    }
}

# Charger .env dans l'environnement du processus
if (Test-Path $EnvFile) {
    Get-Content $EnvFile | ForEach-Object {
        if ($_ -match "^([^=]+)=(.*)$") {
            $name = $Matches[1].Trim()
            $value = $Matches[2].Trim()
            [Environment]::SetEnvironmentVariable($name, $value, [EnvironmentVariableTarget]::Process)
        }
    }
}

# Fail-fast : aucun secret ne doit etre devine ou ecrit en dur dans ce script.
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

# =============================================================================
# 3. Dépendances Python (agent)
# =============================================================================
Write-Host "[3/8] Installation des dépendances Python (agent)..." -ForegroundColor Cyan
$ReqAgent = Join-Path $ProjectRoot "requirements-agent.txt"
if (Test-Path $ReqAgent) {
    & $Pip install -r $ReqAgent 2>&1 | Out-Null
    Write-Host "   Dépendances agent installées." -ForegroundColor Green
} else {
    Write-Warning "requirements-agent.txt introuvable, installation minimale."
    & $Pip install scapy python-dotenv numpy pandas scikit-learn joblib 2>&1 | Out-Null
}

# =============================================================================
# 4. Docker (PostgreSQL + Redis + API SOC)
# =============================================================================
Write-Host "[4/8] Vérification de Docker Compose..." -ForegroundColor Cyan

$dockerAvailable = $false
try {
    $dockerVersion = docker --version 2>&1 | Out-Null
    $dockerAvailable = $true
} catch {
    Write-Warning "Docker n'est pas disponible. PostgreSQL et Redis ne pourront pas être démarrés via Docker."
}

if ($dockerAvailable -and -not $SkipDocker) {
    Write-Host "   Démarrage de Docker Compose (postgres, redis, soc-api)..." -ForegroundColor Cyan
    docker compose -f "$ProjectRoot\docker-compose.yml" up -d postgres redis soc-api 2>&1 | Out-Null

    # Attendre que PostgreSQL et Redis soient prêts
    Write-Host "   Attente de PostgreSQL et Redis..." -ForegroundColor Yellow
    $dbReady = $false
    $redisReady = $false
    for ($i = 0; $i -lt 30; $i++) {
        # Depuis le durcissement Compose, PostgreSQL/Redis ne sont plus publies
        # sur l'hote : les sondes passent par le reseau interne du conteneur.
        if (-not $dbReady) {
            $pgResult = docker compose -f "$ProjectRoot\docker-compose.yml" exec -T postgres pg_isready -U $env:POSTGRES_USER -d $env:POSTGRES_DB 2>&1
            if ($LASTEXITCODE -eq 0) { $dbReady = $true; Write-Host "   ✅ PostgreSQL prêt" -ForegroundColor Green }
        }
        if (-not $redisReady) {
            $redisResult = docker compose -f "$ProjectRoot\docker-compose.yml" exec -T -e REDISCLI_AUTH=$env:REDIS_PASSWORD redis redis-cli ping 2>&1
            if ($redisResult -match "PONG") { $redisReady = $true; Write-Host "   ✅ Redis prêt" -ForegroundColor Green }
        }
        if ($dbReady -and $redisReady) { break }
        Start-Sleep -Seconds 2
    }

    if (-not $dbReady) { Write-Warning "PostgreSQL pas joignable dans le conteneur (docker compose exec)." }
    if (-not $redisReady) { Write-Warning "Redis pas joignable dans le conteneur (docker compose exec)." }

    # Appliquer la migration Alembic (depuis l'API ou directement)
    # NOTE : sous Windows, l'hôte ne peut pas toujours joindre PostgreSQL dans
    # Docker (problème de routage localhost). La migration est déjà appliquée
    # à l'intérieur du conteneur soc-api au démarrage ; ici on tente côté hôte
    # mais on ne rend pas l'échec fatal.
    Write-Host "   Application de la migration Alembic (côté hôte)..." -ForegroundColor Cyan
    $alembicResult = & $VenvPython -m alembic upgrade head 2>&1
    if ($LASTEXITCODE -eq 0) {
        Write-Host "   ✅ Migration Alembic appliquée." -ForegroundColor Green
    } else {
        Write-Warning "   Migration Alembic côté hôte échouée (PostgreSQL peut ne pas être joignable depuis Windows). La migration a déjà été appliquée dans le conteneur soc-api."
    }

    # Attendre que l'API soit prête
    Write-Host "   Attente de l'API SOC..." -ForegroundColor Yellow
    $apiReady = $false
    for ($i = 0; $i -lt 30; $i++) {
        try {
            $resp = Invoke-RestMethod -Uri "http://localhost:8001/health" -TimeoutSec 2 -ErrorAction Stop
            if ($resp.status -eq "ok") { $apiReady = $true; break }
        } catch {}
        Start-Sleep -Seconds 1
    }
    if ($apiReady) {
        Write-Host "   ✅ API SOC prête sur http://localhost:8001" -ForegroundColor Green
    } else {
        Write-Warning "   API SOC non joignable."
    }
} else {
    Write-Host "   Docker ignoré (--SkipDocker)." -ForegroundColor Yellow
}

# =============================================================================
# 5. Détermination de l'interface de capture
# =============================================================================
Write-Host "[5/8] Détermination de l'interface de capture..." -ForegroundColor Cyan

if ([string]::IsNullOrWhiteSpace($CaptureInterface)) {
    $CaptureInterface = $CaptureInterface  # valeur par défaut du paramètre
}
if ([string]::IsNullOrWhiteSpace($CaptureInterface)) {
    $CaptureInterface = "\Device\NPF_{8B2DAC3E-46EA-4133-BF3E-F67B12DE63F5}"
}

# Vérifier que l'interface existe
$IfaceCheck = & $VenvPython -c "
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

if (-not [string]::IsNullOrWhiteSpace($IfaceCheck)) {
    $CaptureInterface = $IfaceCheck
    Write-Host "   Interface trouvée pour l'IP $TargetIp : $CaptureInterface" -ForegroundColor Green
} else {
    Write-Warning "   Interface pour l'IP $TargetIp non trouvée. Utilisation de : $CaptureInterface"
}

# =============================================================================
# 6. Lancement de l'API SOC (si pas déjà en Docker)
# =============================================================================
Write-Host "[6/8] Lancement de l'API SOC..." -ForegroundColor Cyan

$apiAlreadyReady = $false
try {
    $r = Invoke-RestMethod -Uri "http://localhost:8001/health" -TimeoutSec 2 -ErrorAction Stop
    $apiAlreadyReady = ($r.status -eq "ok")
} catch {}

if (-not $apiAlreadyReady -and -not $SkipDocker) {
    Write-Host "   L'API SOC devrait déjà tourner dans Docker. Vérification..."
    Start-Sleep -Seconds 3
} elseif (-not $apiAlreadyReady) {
    Write-Host "   Lancement de l'API SOC en local (fenêtre séparée)..." -ForegroundColor Cyan
    $ApiCommand = "cd '" + $ProjectRoot + "'; .venv\Scripts\Activate.ps1; python -m soc_platform.scripts.run_api"
    $ApiArgs = @("-NoExit", "-Command", $ApiCommand)
    Start-Process powershell.exe -ArgumentList $ApiArgs -WindowStyle Normal
    Start-Sleep -Seconds 5
}

# =============================================================================
# 7. Lancement de l'agent de capture
# =============================================================================
Write-Host "[7/9] Lancement de l'agent de capture..." -ForegroundColor Cyan

if ($SkipAgent) {
    Write-Host "   Agent ignoré (--SkipAgent)." -ForegroundColor Yellow
} else {
    # NOTE PowerShell 5.1 : on définit AGENT_INTERFACE dans l'environnement
    # du processus courant avant de lancer l'agent, pour éviter l'altération
    # des antislashs NDIS en ligne de commande.
    $env:AGENT_INTERFACE = $CaptureInterface
    $AgentCommand = "cd '" + $ProjectRoot + "'; .venv\Scripts\Activate.ps1; python scripts/agent_live.py --agent-id '" + $AgentId + "' --soc-url http://localhost:8001 --soc-key '" + $SocApiKey + "'"
    $AgentArgs = @("-NoExit", "-Command", $AgentCommand)
    Start-Process powershell.exe -ArgumentList $AgentArgs -WindowStyle Normal
    Write-Host "   Agent lancé (fenêtre séparée) sur l'interface : $CaptureInterface" -ForegroundColor Green
}

# =============================================================================
# 8. Lancement du dashboard React
# =============================================================================
Write-Host "[8/9] Lancement du dashboard React (http://localhost:5173)..." -ForegroundColor Cyan
$FrontendDir = Join-Path $ProjectRoot "frontend"
$PkgLock = Join-Path $FrontendDir "package-lock.json"
if (-not (Test-Path $PkgLock)) {
    Write-Warning "   package-lock.json introuvable. Exécutez 'npm install' dans $FrontendDir d'abord."
} else {
    $NpmCmd = Join-Path $env:ProgramFiles "nodejs\npm.cmd"
    if (-not (Test-Path $NpmCmd)) {
        $NpmCmd = "npm.cmd"
    }
    $DashboardCommand = "cd '" + $FrontendDir + "'; " + $NpmCmd + " run dev"
    $DashboardArgs = @("-NoExit", "-Command", $DashboardCommand)
    Start-Process powershell.exe -ArgumentList $DashboardArgs -WindowStyle Normal
    Write-Host "   Dashboard React lancé (fenêtre séparée)." -ForegroundColor Green
}

# =============================================================================
# 9. Résumé
# =============================================================================
Write-Host ""
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host "  DÉPLOIEMENT TERMINÉ" -ForegroundColor Cyan
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "  API SOC          : http://localhost:8001"
Write-Host "  Alertes API      : http://localhost:8001/alerts"
Write-Host "  Interface capture: $CaptureInterface"
Write-Host ""
Write-Host "  Pour tester la détection :"
Write-Host "    python ../dev/test_traffic_generator.py --quick"
Write-Host ""
Write-Host "  Pour tester l'API indépendamment :"
Write-Host "    python ../dev/test_direct_alerts.py --check"
Write-Host ""
Write-Host "  Pour diagnostiquer la capture :"
Write-Host "    python ../dev/test_capture.py"
Write-Host ""
Write-Host "  Pour bloquer une IP :"
Write-Host "    .\tools\ops\soc_manage.ps1 -Action Block -IpAddress 203.0.113.45 -Reason 'Test' -Hours 1"
Write-Host ""
Write-Host "  ⚠️  SANS SWITCH SPAN : seul le trafic de VOTRE PC est capturé."
Write-Host "================================================================" -ForegroundColor Cyan