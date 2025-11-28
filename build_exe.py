#!/usr/bin/env python3
"""
DataGuardian Executable Builder
Automatically builds standalone .exe with all dependencies
"""

import subprocess
import sys
import os
from pathlib import Path

def check_pyinstaller():
    """Check if PyInstaller is installed"""
    try:
        import PyInstaller
        print("✅ PyInstaller is installed")
        return True
    except ImportError:
        print("❌ PyInstaller not found")
        return False

def install_pyinstaller():
    """Install PyInstaller"""
    print("📦 Installing PyInstaller...")
    try:
        subprocess.check_call([sys.executable, "-m", "pip", "install", "pyinstaller"])
        print("✅ PyInstaller installed successfully")
        return True
    except subprocess.CalledProcessError as e:
        print(f"❌ Failed to install PyInstaller: {e}")
        return False

def create_spec_file():
    """Create PyInstaller spec file for DataGuardian"""
    spec_content = """# -*- mode: python ; coding: utf-8 -*-

block_cipher = None

a = Analysis(
    ['DataGuardian.py'],
    pathex=[],
    binaries=[],
    datas=[],
    hiddenimports=[
        'tkinter',
        'tkinter.ttk',
        'PIL',
        'PIL.Image',
        'PIL.ImageTk',
        'cryptography',
        'cryptography.fernet',
        'cryptography.hazmat.primitives',
        'cryptography.hazmat.primitives.hashes',
        'cryptography.hazmat.primitives.kdf.pbkdf2',
        'cryptography.hazmat.primitives.ciphers.aead',
        'cryptography.hazmat.backends',
        'pyotp',
        'qrcode',
        'pystray',
        'win32api',
        'win32con',
        'win32clipboard',
        'win32gui',
        'win32process',
        'pynput',
        'pynput.keyboard',
        'psutil',
        'requests',
        'flask',
        'flask_cors',
        'sklearn',
        'sklearn.ensemble',
        'sklearn.preprocessing',
        'sklearn.cluster',
        'numpy',
        'joblib',
        'geopy',
        'keyring',
        'schedule',
        'watchdog',
        'plyer',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='DataGuardian',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,  # No console window
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=None,  # Add icon path here if you have one
)
"""
    
    spec_file = Path("DataGuardian.spec")
    with open(spec_file, 'w') as f:
        f.write(spec_content)
    
    print(f"✅ Created spec file: {spec_file}")
    return spec_file

def build_exe():
    """Build the executable using PyInstaller"""
    print("\n" + "="*60)
    print("🚀 BUILDING DATAGUARDIAN EXECUTABLE")
    print("="*60 + "\n")
    
    # Check if DataGuardian.py exists
    if not Path("DataGuardian.py").exists():
        print("❌ DataGuardian.py not found in current directory")
        return False
    
    # Create spec file
    spec_file = create_spec_file()
    
    # Build using PyInstaller
    print("\n📦 Building executable... This may take several minutes...")
    print("⏳ Please wait...\n")
    
    try:
        # Run PyInstaller with the spec file
        subprocess.check_call([
            sys.executable, "-m", "PyInstaller",
            "--clean",  # Clean PyInstaller cache
            str(spec_file)
        ])
        
        print("\n" + "="*60)
        print("✅ BUILD SUCCESSFUL!")
        print("="*60)
        print(f"\n📁 Executable location: dist\\DataGuardian.exe")
        print(f"📊 File size: ~{os.path.getsize('dist/DataGuardian.exe') / (1024*1024):.1f} MB")
        print("\n💡 You can now distribute DataGuardian.exe as a standalone application!")
        print("   No Python installation required on target machines.\n")
        
        return True
        
    except subprocess.CalledProcessError as e:
        print(f"\n❌ Build failed: {e}")
        print("\nTroubleshooting:")
        print("1. Make sure all dependencies are installed")
        print("2. Check console output for specific errors")
        print("3. Try running: pip install --upgrade pyinstaller")
        return False
    except FileNotFoundError:
        print("\n❌ PyInstaller not found in PATH")
        print("Try reinstalling: pip install --force-reinstall pyinstaller")
        return False

def main():
    """Main build process"""
    print("🛡️  DataGuardian Executable Builder")
    print("="*60 + "\n")
    
    # Check/Install PyInstaller
    if not check_pyinstaller():
        print("\n📦 PyInstaller is required to build executables")
        response = input("Install PyInstaller now? (y/n): ").strip().lower()
        if response == 'y':
            if not install_pyinstaller():
                print("\n❌ Cannot proceed without PyInstaller")
                return
        else:
            print("\n❌ Build cancelled")
            return
    
    # Build executable
    success = build_exe()
    
    if success:
        print("\n🎉 Build process complete!")
        input("\nPress Enter to exit...")
    else:
        print("\n❌ Build process failed")
        input("\nPress Enter to exit...")

if __name__ == "__main__":
    main()
