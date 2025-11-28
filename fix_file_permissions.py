#!/usr/bin/env python3
"""
Fix permission denied issues on protected files
"""

import os
import stat
from pathlib import Path
import subprocess

def fix_file_permissions(file_path):
    """Fix permissions on a file that has become unreadable"""
    
    file_path = Path(file_path)
    
    print("=" * 70)
    print(f"🔧 Fixing Permissions for: {file_path.name}")
    print("=" * 70)
    
    # Check if file exists
    if not file_path.exists():
        print(f"❌ File not found: {file_path}")
        return False
    
    print(f"\n📁 File: {file_path}")
    
    # Try to read current permissions
    print("\n1️⃣ Checking current permissions...")
    try:
        file_stat = file_path.stat()
        current_mode = oct(file_stat.st_mode)[-3:]
        print(f"   Current mode: {current_mode}")
    except PermissionError as e:
        print(f"   ⚠️ Cannot read permissions: {e}")
    except Exception as e:
        print(f"   ⚠️ Error: {e}")
    
    # Try reading the file
    print("\n2️⃣ Testing file readability...")
    try:
        with open(file_path, 'rb') as f:
            f.read(10)
        print("   ✅ File is readable")
        return True
    except PermissionError:
        print("   ❌ File is NOT readable (Permission Denied)")
    except Exception as e:
        print(f"   ❌ Error: {e}")
    
    # Fix using icacls (Windows)
    if os.name == 'nt':
        print("\n3️⃣ Attempting Windows NTFS permission fix...")
        
        # Method 1: Reset to default permissions
        try:
            username = os.getlogin()
            
            # Grant full control to owner
            result = subprocess.run(
                ['icacls', str(file_path), '/grant', f'{username}:F'],
                capture_output=True,
                text=True,
                check=False
            )
            
            if result.returncode == 0:
                print(f"   ✅ Granted full control to {username}")
            else:
                print(f"   ⚠️ icacls warning: {result.stderr}")
        except Exception as e:
            print(f"   ⚠️ icacls error: {e}")
        
        # Method 2: Reset inheritance
        try:
            result = subprocess.run(
                ['icacls', str(file_path), '/reset'],
                capture_output=True,
                text=True,
                check=False
            )
            
            if result.returncode == 0:
                print(f"   ✅ Reset to default permissions")
            else:
                print(f"   ⚠️ Reset warning: {result.stderr}")
        except Exception as e:
            print(f"   ⚠️ Reset error: {e}")
    
    # Try chmod as fallback
    print("\n4️⃣ Attempting chmod fix...")
    try:
        # Set to readable/writable by owner and group
        os.chmod(file_path, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IWGRP)
        print("   ✅ chmod applied (0660)")
    except Exception as e:
        print(f"   ⚠️ chmod error: {e}")
    
    # Try Python's pathlib chmod
    try:
        file_path.chmod(0o666)
        print("   ✅ pathlib chmod applied (0666)")
    except Exception as e:
        print(f"   ⚠️ pathlib chmod error: {e}")
    
    # Test again
    print("\n5️⃣ Testing file readability after fixes...")
    try:
        with open(file_path, 'rb') as f:
            content = f.read(10)
        print("   ✅ SUCCESS! File is now readable")
        print(f"   Preview: {content}")
        return True
    except PermissionError:
        print("   ❌ STILL NOT READABLE")
        print("\n💡 Try these manual fixes:")
        print(f"   1. Right-click file → Properties → Security")
        print(f"   2. Grant your user account 'Full Control'")
        print(f"   3. Or run: icacls \"{file_path}\" /reset")
        return False
    except Exception as e:
        print(f"   ❌ Error: {e}")
        return False


def main():
    # Fix the specific file
    file_path = r"C:\Users\HP\OneDrive\Desktop\New Text Document (2).txt"
    
    success = fix_file_permissions(file_path)
    
    print("\n" + "=" * 70)
    if success:
        print("✅ File permissions fixed successfully!")
    else:
        print("❌ Could not fix file permissions automatically")
        print("\n🔐 The file may be locked by:")
        print("   • OneDrive sync")
        print("   • System process")
        print("   • Antivirus software")
        print("\n💡 Try closing all programs and running as Administrator")
    print("=" * 70)


if __name__ == "__main__":
    main()
