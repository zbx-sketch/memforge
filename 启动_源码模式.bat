@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo MemForge 源码模式启动（打包版 exe 待重建）
echo.
"D:\tools\dfir-venv\Scripts\python.exe" "%~dp0app.py" %*
pause