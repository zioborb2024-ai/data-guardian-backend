#!/usr/bin/env python3
"""
DataGuardian - Dependency Verification Script
Checks if all required packages are installed correctly
"""

import sys

def check_package(package_name, import_name=None):
    """Check if a package is installed"""
    if import_name is None:
        import_name = package_name
    
    try:
        __import__(import_name)
        print(f"✅ {package_name:20} - OK")
        return True
    except ImportError as e:
        print(f"❌ {package_name:20} - MISSING ({e})")
        return False

def main():
    print("=" * 60)
    print("DataGuardian - Dependency Verification")
    print("=" * 60)
    print()
    
    packages = [
        ("cryptography", "cryptography"),
        ("psutil", "psutil"),
        ("watchdog", "watchdog"),
        ("requests", "requests"),
        ("pillow", "PIL"),
        ("opencv-python", "cv2"),
        ("numpy", "numpy"),
        ("scikit-learn", "sklearn"),
        ("joblib", "joblib"),
        ("pywin32", "win32api"),
        ("pycryptodome", "Crypto"),
        ("keyring", "keyring"),
        ("plyer", "plyer"),
        ("geopy", "geopy"),
        ("schedule", "schedule"),
        ("flask", "flask"),
        ("flask-socketio", "flask_socketio"),
        ("pystray", "pystray"),
        ("pyotp", "pyotp"),
        ("qrcode", "qrcode"),
        ("twilio", "twilio"),
        ("flask-cors", "flask_cors"),
        ("requests-oauthlib", "requests_oauthlib"),
        ("websockets", "websockets"),
    ]
    
    print("Checking installed packages...")
    print()
    
    results = []
    for pkg_name, import_name in packages:
        results.append(check_package(pkg_name, import_name))
    
    print()
    print("=" * 60)
    print("Summary")
    print("=" * 60)
    
    installed = sum(results)
    total = len(results)
    
    print(f"Installed: {installed}/{total}")
    print(f"Missing: {total - installed}/{total}")
    print()
    
    if installed == total:
        print("✅ All dependencies are installed!")
        print("You can now run DataGuardian-Working.py")
    else:
        print("❌ Some dependencies are missing!")
        print("Run: pip install -r requirements.txt")
    
    print()
    return 0 if installed == total else 1

if __name__ == "__main__":
    sys.exit(main())
