@echo off
title IDPS v2 - Installation Automatique Windows
color 0A

echo ============================================
echo  IDPS v2 - Installation Système Complet
echo  Windows Edition
echo ============================================
echo.

:: Vérification Admin
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo ❌ ERREUR : Ce script nécessite les droits d'Administrateur !
    echo   Cliquez droit sur le fichier -> "Exécuter en tant qu'administrateur"
    echo.
    pause
    exit /b 1
)

echo ✅ Droits administrateur vérifiés
echo.

:: Vérification de Docker Desktop
echo 🐳 Vérification de Docker Desktop...
docker version >nul 2>&1
if %errorLevel% neq 0 (
    echo ⚠️ Docker Desktop non détecté.
    echo   Téléchargement depuis https://desktop.docker.com/win/stable/amd64/DockerDesktop.exe
    echo.
    set /p DockerDL="Souhaitez-vous ouvrir le site de téléchargement ? (o/n) : "
    if /i "%DockerDL%" equ "o" (
        start "" https://desktop.docker.com/win/stable/amd64/DockerDesktop.exe
    )
    echo.
    echo ⏳ Veuillez installer Docker Desktop, puis relancez ce script.
    pause
    exit /b 1
)

echo ✅ Docker Desktop détecté

:: Vérification de Git
echo 📦 Vérification de Git...
git --version >nul 2>&1
if %errorLevel% neq 0 (
    echo ⚠️ Git non détecté.
    echo   Installation de Git...
    choco install git -y 2>/dev/null || winget install --id Git.Git -e 2>/dev/null
    if %errorLevel% neq 0 (
        echo ❌ Impossible d'installer Git. Arrêt de l'installation.
        pause
        exit /b 1
    )
)

echo ✅ Git opérationnel

:: Clonage du projet
echo 📁 Clonage du projet IDPS v2...
cd %UserProfile%
if exist idps_v2 (
    echo   Dossier idps_v2 existe déjà. Mise à jour...
    cd idps_v2
    git pull origin main
) else (
    echo   Clonage du dépôt...
    git clone https://github.com/yourorg/idps_project_v2.git idps_v2
    cd idps_v2
)

echo   Clonage terminé

:: Lancement Docker Compose
echo ▶ Lancement des containers Docker...
echo.
echo   Démarrage de PostgreSQL, Redis, API SOC et Agents...
docker compose up -d

echo.
echo ⏳ Attente que les services soient prêts (60s max)...
for /L %i in (1,1,60) do (
    timeout /t 1 >nul
    docker ps --format "{{.Names}}" | findstr /i "soc-soc-api" >nul 2>&1
    if %errorLevel% equ 0 (
        echo   API SOC détectée à l'instant %i secondes...
        goto api_ready
    )
)
echo.
echo ❌ Délai dépassé - L'API SOC ne répond pas.
goto eof

:api_ready
echo.
echo   ✅ API SOC opérationnelle !

:: Attendre que les agents soient prêts
echo.
echo ⏳ Démarrage des agents (45s max)...
timeout /t 45 >nul

:: Démarrage des block servers
echo.
echo ▶ Démarrage des serveurs de blocage (3/3 agents)...
echo.

:: Lire la clé depuis .env
for /f "useback tokens=1 delims==" %%a in ('findstr /i "AGENT_BLOCK_KEY=" .env') do set BlockKey=%%a
set BlockKey=%BlockKey:AGENT_BLOCK_KEY=%

echo   Agent-1 (Segment-A)...
docker exec idps-agent-1-1 python agent/block_server.py --host 0.0.0.0 --port 9100 --key %BlockKey% >nul 2>&1 &
echo   Agent-2 (Segment-B)...
docker exec idps-agent-2-1 python agent/block_server.py --host 0.0.0.0 --port 9100 --key %BlockKey% >nul 2>&1 &
echo   Agent-3 (Segment-C)...
docker exec idps-agent-3-1 python agent/block_server.py --host 0.0.0.0 --port 9100 --key %BlockKey% >nul 2>&1 &

echo.
echo ⏳ Attente du démarrage des block servers (10s)...
timeout /t 10 >nul

echo.
echo ✅ Tous les block servers démarrés !

:: Test final
echo.
echo ============================================
echo  INSTALLATION TERMINÉE AVEC SUCCÈS !
echo ============================================
echo.
echo  Accès au Dashboard :
echo   http://localhost:5173
echo.
echo  Accès à l'API SOC :
echo   http://localhost:8001
echo.
echo  Fonctionnalités actives :
echo   • 3 Agents IDPS (Segment-A, Segment-B, Segment-C)
echo   • Blocage IP via API TLS
echo   • Dashboard Temps Réel
echo   • KPI "IP bloquées"
echo.
echo  Pour arrêter le système : docker compose down
echo.
echo ============================================
pause
goto eof
:eof