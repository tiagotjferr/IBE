@echo off
echo ========================================================
echo   Instalador e Executor - Extrator de Backup iOS
echo ========================================================
echo.

:: Verifica se Python esta instalado
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERRO] Python nao encontrado! Por favor, instale o Python 3.
    pause
    exit /b
)

echo [1/2] Verificando e instalando dependencias...
pip install -r requirements.txt
if %errorlevel% neq 0 (
    echo.
    echo [ERRO] Falha ao instalar dependencias. Verifique sua conexao.
    pause
    exit /b
)

echo.
echo [2/2] Iniciando aplicacao...
python ios_backup_extractor.py

if %errorlevel% neq 0 (
    echo.
    echo [ERRO] O programa encerrou com erro.
    pause
)
