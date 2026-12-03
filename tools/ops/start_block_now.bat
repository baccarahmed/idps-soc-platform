@echo off
setlocal EnableExtensions
rem Securite : la cle ne doit jamais etre ecrite en dur dans ce script.
rem Priorite a la variable d'environnement, sinon lecture du .env du projet.
set "BLOCK_KEY=%AGENT_BLOCK_KEY%"
if not defined BLOCK_KEY (
    for /f "usebackq tokens=1,* delims==" %%A in ("%~dp0.env") do (
        if "%%A"=="AGENT_BLOCK_KEY" set "BLOCK_KEY=%%B"
    )
)
if not defined BLOCK_KEY (
    echo ERREUR : AGENT_BLOCK_KEY absente (environnement ou .env).
    exit /b 1
)

docker exec soc-agent-1-1 python agent/block_server.py --host 0.0.0.0 --port 9100 --key "%BLOCK_KEY%" >NUL 2>&1 &
docker exec soc-agent-2-1 python agent/block_server.py --host 0.0.0.0 --port 9100 --key "%BLOCK_KEY%" >NUL 2>&1 &
docker exec soc-agent-3-1 python agent/block_server.py --host 0.0.0.0 --port 9100 --key "%BLOCK_KEY%" >NUL 2>&1 &
echo Block servers started in all 3 containers
timeout /t 3 >NUL
endlocal
