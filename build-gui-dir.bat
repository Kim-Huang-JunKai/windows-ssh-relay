@echo off
setlocal

python -m pip show pyinstaller >nul 2>nul
if errorlevel 1 (
  echo PyInstaller is not installed.
  echo Run: python -m pip install pyinstaller
  exit /b 1
)

python -m PyInstaller -y --clean --onedir --windowed --name windows-ssh-gui --icon app.ico --add-data "app.ico;." --version-file version_info.txt windows_ssh.py
if errorlevel 1 (
  echo Build failed.
  exit /b 1
)

echo Build complete: dist\windows-ssh-gui\windows-ssh-gui.exe
