@echo off
REM ============================================================
REM Ahsam Network Manager - Auto-Start Helper (v4.0)
REM Ye file khud se auto-start ON nahi karti. Sirf tab chalaye
REM jab aap chahte hain ke PC on hote hi dashboard khud chal jaye.
REM Ye sirf Windows Startup folder me ek shortcut banata hai.
REM Band karna ho to: Startup folder se "AhsamNetworkManager"
REM shortcut delete kar dein - bas, wapas band ho jaye ga.
REM Startup folder: Win+R dabayein, likhein: shell:startup
REM ============================================================
cd /d "%~dp0"
echo Ahsam Network Manager - Auto-Start Helper
echo.
echo Ye start.bat ka shortcut Windows Startup folder me banaye ga.
echo PC on hote hi dashboard khud chal jaye ga (http://127.0.0.1:8000).
echo.
pause
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$s = New-Object -ComObject WScript.Shell; ^
   $lnk = $s.CreateShortcut($env:APPDATA + '\Microsoft\Windows\Start Menu\Programs\Startup\AhsamNetworkManager.lnk'); ^
   $lnk.TargetPath = '%~dp0start.bat'; ^
   $lnk.WorkingDirectory = '%~dp0'; ^
   $lnk.Description = 'Ahsam Network Manager v4 - dashboard auto-start'; ^
   $lnk.Save(); ^
   Write-Host 'Shortcut ban gaya: Startup\AhsamNetworkManager.lnk'"
echo.
echo Ho gaya. Ab PC restart karein to dashboard khud chal jaye ga.
echo Band karna ho to Startup folder se shortcut delete kar dein.
pause
