# Post-Hackathon Cleanup Script
# Run this script in PowerShell (as Administrator if you also want to uninstall the WSL engine itself)
# to completely remove ChipWhisperer and WSL Ubuntu from the D: drive and restore your PC.

Write-Host "1. Stopping and unregistering WSL Ubuntu distribution..." -ForegroundColor Cyan
wsl --shutdown
wsl --unregister Ubuntu

if (Test-Path "D:\WSL") {
    Write-Host "2. Removing D:\WSL directory..." -ForegroundColor Cyan
    Remove-Item -Path "D:\WSL" -Recurse -Force
}

if (Test-Path "D:\ChipWhisperer\unins000.exe") {
    Write-Host "3. Running ChipWhisperer uninstaller..." -ForegroundColor Cyan
    Start-Process -FilePath "D:\ChipWhisperer\unins000.exe" -ArgumentList "/VERYSILENT","/SUPPRESSMSGBOXES","/NORESTART" -Wait
}

if (Test-Path "D:\ChipWhisperer") {
    Write-Host "4. Removing remaining D:\ChipWhisperer files..." -ForegroundColor Cyan
    Remove-Item -Path "D:\ChipWhisperer" -Recurse -Force
}

Write-Host "5. Optional: To also uninstall the Windows Subsystem for Linux app itself, run in Admin PowerShell:" -ForegroundColor Yellow
Write-Host "   wsl --uninstall" -ForegroundColor Yellow
Write-Host "Cleanup complete!" -ForegroundColor Green
