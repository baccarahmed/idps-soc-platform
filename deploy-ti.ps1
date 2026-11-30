<#
.SYNOPSIS
    Deploie les services Threat Intelligence (MISP + ClamAV) via Docker.
.NOTES
    Executer en tant qu'Administrateur. Prerequis : Docker Desktop, .env present.
#>
[CmdletBinding()]
param(
    [switch]$SkipMisp,
    [switch]$SkipClamav,
    [switch]$Down
)

$ErrorActionPreference = "Continue"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$TiCompose = Join-Path $ProjectRoot "docker-compose.ti.yml"
$MainCompose = Join-Path $ProjectRoot "docker-compose.yml"
$EnvFile = Join-Path $ProjectRoot ".env"

if (-not (Test-Path $TiCompose)) { Write-Error "docker-compose.ti.yml introuvable."; exit 1 }
if (-not (Test-Path $EnvFile)) { Write-Error ".env introuvable. Copiez .env.example."; exit 1 }

# Charger .env
Get-Content $EnvFile | ForEach-Object {
    if ($_ -match "^([^=]+)=(.*)$") {
        $name = $Matches[1].Trim(); $value = $Matches[2].Trim()
        [Environment]::SetEnvironmentVariable($name, $value, [EnvironmentVariableTarget]::Process)
    }
}

if ($Down) {
    Write-Host "Arret des services TI..." -ForegroundColor Cyan
    docker compose -f $TiCompose down
    exit 0
}

# Reseau partage
$netExists = docker network ls --format "{{.Name}}" | Select-String -SimpleMatch "soc"
if (-not $netExists) {
    Write-Host "Creation du reseau Docker 'soc'..." -ForegroundColor Yellow
    docker network create soc | Out-Null
}

# ClamAV
if (-not $SkipClamav) {
    Write-Host "[1/2] Demarrage de ClamAV..." -ForegroundColor Cyan
    docker compose -f $TiCompose up -d clamav
    Write-Host "   Attente du healthcheck ClamAV (jusqu'a 3 min)..." -ForegroundColor Yellow
    for ($i = 0; $i -lt 36; $i++) {
        $status = docker inspect --format='{{.State.Health.Status}}' clamav 2>$null
        if ($status -eq "healthy") { Write-Host "   OK ClamAV healthy." -ForegroundColor Green; break }
        Start-Sleep -Seconds 5
    }
}

# MISP
if (-not $SkipMisp) {
    Write-Host "[2/2] Demarrage de MISP (db + redis + app)..." -ForegroundColor Cyan
    docker compose -f $TiCompose up -d misp-db misp-redis
    Start-Sleep -Seconds 10
    docker compose -f $TiCompose up -d misp
    Write-Host "   Attente du healthcheck MISP (jusqu'a 5 min)..." -ForegroundColor Yellow
    for ($i = 0; $i -lt 60; $i++) {
        $status = docker inspect --format='{{.State.Health.Status}}' misp 2>$null
        if ($status -eq "healthy") { Write-Host "   OK MISP healthy." -ForegroundColor Green; break }
        Start-Sleep -Seconds 5
    }
}

Write-Host ""
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host "  SERVICES TI DEMARRES" -ForegroundColor Cyan
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host "  ClamAV   : clamav:3310 (reseau soc)"
Write-Host "  MISP     : https://localhost:8443  (certificat auto-signe en dev)"
Write-Host ""
Write-Host "  ETAPE SUIVANTE : generer la cle API MISP dans l'UI" -ForegroundColor Yellow
Write-Host "    Administration -> Auth Keys -> Add authentication key"
Write-Host "  Puis reporter la cle dans .env (MISP_API_KEY=...) et redemarrer :"
Write-Host "    docker compose restart soc-api"
Write-Host ""
Write-Host "  Pour tester ClamAV :"
Write-Host "    docker exec clamav clamdscan --ping 1"
Write-Host "  Pour tester MISP :"
Write-Host "    curl -sk -H 'Authorization: <CLE>' https://localhost:8443/servers/getVersion"
Write-Host "================================================================" -ForegroundColor Cyan