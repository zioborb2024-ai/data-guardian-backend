@echo off
echo ========================================
echo DataGuardian - Dependency Installation
echo ========================================
echo.

echo Checking Python installation...
python --version
if %errorlevel% neq 0 (
    echo ERROR: Python is not installed or not in PATH!
    echo Please install Python 3.8 or higher from python.org
    pause
    exit /b 1
)
echo.

echo Installing dependencies from requirements.txt...
echo.
python -m pip install --upgrade pip
echo.

echo Installing core dependencies...
pip install -r requirements.txt

echo.
echo ========================================
echo Installation Summary
echo ========================================
echo.

echo Verifying critical packages...
python -c "import cryptography; print('✓ cryptography')" 2>nul || echo "✗ cryptography FAILED"
python -c "import psutil; print('✓ psutil')" 2>nul || echo "✗ psutil FAILED"
python -c "import watchdog; print('✓ watchdog')" 2>nul || echo "✗ watchdog FAILED"
python -c "import PIL; print('✓ pillow')" 2>nul || echo "✗ pillow FAILED"
python -c "import sklearn; print('✓ scikit-learn')" 2>nul || echo "✗ scikit-learn FAILED"
python -c "import pyotp; print('✓ pyotp')" 2>nul || echo "✗ pyotp FAILED"
python -c "import qrcode; print('✓ qrcode')" 2>nul || echo "✗ qrcode FAILED"
python -c "import requests; print('✓ requests')" 2>nul || echo "✗ requests FAILED"

echo.
echo ========================================
echo Installation Complete!
echo ========================================
echo.
echo You can now run DataGuardian-Working.py
echo.
pause
