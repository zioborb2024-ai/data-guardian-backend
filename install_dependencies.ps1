# DataGuardian - Dependency Installation Script (PowerShell)
# Run this script to install all required dependencies

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "DataGuardian - Dependency Installation" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# Check Python installation
Write-Host "Checking Python installation..." -ForegroundColor Yellow
try {
    $pythonVersion = python --version 2>&1
    Write-Host "✓ $pythonVersion" -ForegroundColor Green
} catch {
    Write-Host "✗ ERROR: Python is not installed or not in PATH!" -ForegroundColor Red
    Write-Host "Please install Python 3.8 or higher from python.org" -ForegroundColor Red
    Read-Host "Press Enter to exit"
    exit 1
}
Write-Host ""

# Upgrade pip
Write-Host "Upgrading pip..." -ForegroundColor Yellow
python -m pip install --upgrade pip
Write-Host ""

# Install dependencies
Write-Host "Installing dependencies from requirements.txt..." -ForegroundColor Yellow
Write-Host ""
pip install -r requirements.txt

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "Installation Summary" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# Verify critical packages
Write-Host "Verifying critical packages..." -ForegroundColor Yellow
Write-Host ""

$packages = @(
    @{Name="cryptography"; Import="cryptography"},
    @{Name="psutil"; Import="psutil"},
    @{Name="watchdog"; Import="watchdog"},
    @{Name="pillow"; Import="PIL"},
    @{Name="scikit-learn"; Import="sklearn"},
    @{Name="pyotp"; Import="pyotp"},
    @{Name="qrcode"; Import="qrcode"},
    @{Name="requests"; Import="requests"},
    @{Name="numpy"; Import="numpy"},
    @{Name="flask"; Import="flask"}
)

foreach ($pkg in $packages) {
    try {
        python -c "import $($pkg.Import)" 2>$null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "✓ $($pkg.Name)" -ForegroundColor Green
        } else {
            Write-Host "✗ $($pkg.Name) FAILED" -ForegroundColor Red
        }
    } catch {
        Write-Host "✗ $($pkg.Name) FAILED" -ForegroundColor Red
    }
}

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "Installation Complete!" -ForegroundColor Green
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "You can now run DataGuardian-Working.py" -ForegroundColor Yellow
Write-Host ""
Read-Host "Press Enter to exit"
