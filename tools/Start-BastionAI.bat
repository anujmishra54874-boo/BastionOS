@echo off
title BastionOS Free AI Assistant Bridge
color 0B
echo.
echo ================================================================
echo   BastionOS Free AI Assistant Bridge (100%% Free-Only Mode)
echo ================================================================
echo.
echo  No paid credits are used. Default mode strictly blocks paid keys.
echo  Runs locally on 127.0.0.1:11435 (safe, never exposed online).
echo.

REM Strictly block paid/credit API fallback by default
set BASTION_ALLOW_PAID_FALLBACK=0

where python >nul 2>nul
if %errorlevel%==0 (
    set PYCMD=python
) else (
    where python3 >nul 2>nul
    if %errorlevel%==0 (
        set PYCMD=python3
    ) else (
        echo  [!] Python 3 not found.
        echo      Install from https://www.python.org/downloads/ (free^)
        echo      or run Microsoft Store -^> "Python 3.12".
        echo.
        pause
        exit /b 1
    )
)

echo  Free API status:
if defined FREELLMAPI_API_KEY (echo    [ON] FreeLLMAPI Gateway ^(FREELLMAPI_API_KEY^)) else (echo    [--] FreeLLMAPI key not set ^(optional multi-provider router^))
if defined GEMINI_API_KEY (echo    [ON] Google Gemini Free API ^(GEMINI_API_KEY^)) else (echo    [--] Gemini Free key not set ^(free at aistudio.google.com^))
if defined GROQ_API_KEY (echo    [ON] Groq Free Tier ^(GROQ_API_KEY^)) else (echo    [--] Groq Free key not set ^(free at console.groq.com^))
if defined OPENROUTER_API_KEY (echo    [ON] OpenRouter :free ^(OPENROUTER_API_KEY^)) else (echo    [--] OpenRouter Free key not set ^(free at openrouter.ai^))
echo    [AUTO] Local Ollama offline check ^(http://127.0.0.1:11434^)
echo    [AUTO] Built-in Offline Security Helper ^(always ready^)
echo.
echo  Tip: Leave this window open while using BastionOS AI Chat!
echo  Close this window anytime to stop the bridge.
echo ================================================================
echo.

%PYCMD% "%~dp0bastion_ai_bridge.py"
echo.
pause
