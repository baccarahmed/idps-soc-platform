#start_block_windows.ps1
# Script de démarrage des block servers sur Windows
# Auteur : Architecture IDPS v2
# Description : Lance les 3 block servers dans les containers Docker

param(
    [Parameter(Mandatory=$true)]
    [string]$BlockKey
)

Write-Host "============================================" -ForegroundColor Cyan
Write-Host "  IDPS v2 - Démarrage Block Servers Windows" -ForegroundColor Cyan
Write-Host "============================================" -ForegroundColor Cyan
Write-Host ""

# Vérification de la clé
if (-not [string]::IsNullOrEmpty($BlockKey)) {
    Write-Host "✅ Clé de blocage fournie : $BlockKey" -ForegroundColor Cyan
} else {
    Write-Host "❌ Erreur : La clé de blocage est obligatoire" -ForegroundColor Red
    Write-Host "   Usage : .\start_block_windows.ps1 -BlockKey <clé>"
    return 1
}

Write-Host "✅ Clé de blocage fournie : $BlockKey" -ForegroundColor Cyan
Write-Host ""

# Tableau des agents
$agents = @(
    @{ Name = "Agent-1"; Container = "idps-agent-1-1" },
    @{ Name = "Agent-2"; Container = "idps-agent-2-1" },
    @{ Name = "Agent-3"; Container = "idps-agent-3-1" }
)

# Démarrage de chaque block server
foreach ($agent in $agents) {
    Write-Host "▶ Démarrage $($agent.Name) ($($agent.Container))..." -ForegroundColor DarkYellow

    try {
        $cmd = "docker exec " + $agent.Container + " python agent/block_server.py --host 0.0.0.0 --port 9100 --key " + $BlockKey
        $result = Invoke-Expression $cmd 2>$null

        # Vérifier si le processus a démarré
        Start-Sleep -Seconds 2

        # Santé check
        $healthCmd = "docker exec " + $agent.Container + " curl -sk https://127.0.0.1:9100/health 2>$null"
        $health = Invoke-Expression $healthCmd

        if ($health -match '"status"') {
            Write-Host "   ✅ $($agent.Name) : Block server ACTIF" -ForegroundColor Green
        } else {
            Write-Host "   ⚠️ $($agent.Name) : En cours de démarrage" -ForegroundColor Yellow
        }
    } catch {
        Write-Host "   ❌ $($agent.Name) : Erreur - Vérifiez que le container tourne" -ForegroundColor Red
    }
}

Write-Host ""
Write-Host "============================================" -ForegroundColor Cyan
Write-Host "  ✅ Tous les block servers ont été démarrés" -ForegroundColor Green
Write-Host "============================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Accès au dashboard : http://localhost:5173" -ForegroundColor Cyan
Write-Host "Tester le blocage IP depuis Traffic/Analyse" -ForegroundColor Cyan

# Attendre que l'utilisateur continue
Write-Host ""
Write-Host "Appuyez sur Entrée pour terminer..."
Read-Host