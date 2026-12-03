@echo off
cd /d "%~dp0"
if not exist venv (
  echo Virtual environment bana raha hoon...
  py -m venv venv
)
call venv\Scripts\activate.bat
pip install -r requirements.txt
echo.
echo Dashboard: http://127.0.0.1:8000
echo Mobile / dusre computer se: http://192.168.1.106:8000
echo Login: admin / AhsamNet2026  (password dashboard se ya config.json me badlein)
echo Band karne ke liye is window ko band kar dein ya Ctrl+C dabayein.
echo Pehle purani kaali window band kar dein, phir ye chalaye - warna port busy hoga.
echo.
echo Ahsam Network Manager v5.0
py -m uvicorn app:app --host 0.0.0.0 --port 8000
pause
