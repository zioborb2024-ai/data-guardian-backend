#!/usr/bin/env python3
"""
Quick test for Disable Edit/Delete protection
Creates a test file, applies protection, and verifies it
"""

import os
import subprocess
from pathlib import Path

def apply_full_protection(file_path):
    """Apply the same protection as disable_edit_delete()"""
    file_path = Path(file_path)
    username = os.getlogin()
    
    print(f"🔒 Applying protection to: {file_path.name}")
    
    # Step 1: Remove inheritance
    print("   Step 1: Removing inheritance...")
    subprocess.run(['icacls', str(file_path), '/inheritance:r'],
                   capture_output=True, text=True, check=False)
    
    # Step 2: Grant read permissions
    print("   Step 2: Granting read (R,RX)...")
    subprocess.run(['icacls', str(file_path), '/grant', f'{username}:(R,RX)'],
                   capture_output=True, text=True, check=False)
    
    # Step 3: Deny write, delete, move
    print("   Step 3: Denying D,DC,WD,AD,WA,WEA...")
    result = subprocess.run(
        ['icacls', str(file_path), '/deny', f'{username}:(D,DC,WD,AD,WA,WEA)'],
        capture_output=True, text=True, check=False
    )
    
    if result.returncode == 0:
        print("   ✅ DENY permissions applied")
    else:
        print(f"   ❌ Error: {result.stderr}")
    
    # Step 5: Verify
    print("\n📋 Verification:")
    result = subprocess.run(['icacls', str(file_path)],
                           capture_output=True, text=True, check=False)
    
    for line in result.stdout.split('\n'):
        if 'DENY' in line or username in line:
            print(f"   {line.strip()}")
    
    if 'DENY' in result.stdout:
        print("\n✅ Protection successfully applied!")
        return True
    else:
        print("\n❌ Protection verification failed")
        return False


def test_protection(file_path):
    """Test if protection is working"""
    file_path = Path(file_path)
    
    print("\n" + "=" * 70)
    print("🧪 Testing Protection")
    print("=" * 70)
    
    # Test 1: Read
    print("\n1️⃣ Can read file?")
    try:
        content = file_path.read_text()
        print(f"   ✅ YES - Read {len(content)} characters")
    except Exception as e:
        print(f"   ❌ NO - {e}")
    
    # Test 2: Write
    print("\n2️⃣ Can write to file?")
    try:
        with open(file_path, 'a') as f:
            f.write("\nTest")
        print("   ❌ YES - Protection FAILED!")
    except PermissionError:
        print("   ✅ NO - Protection working!")
    
    # Test 3: Move
    print("\n3️⃣ Can move/rename file?")
    try:
        new_path = file_path.parent / f"moved_{file_path.name}"
        file_path.rename(new_path)
        new_path.rename(file_path)  # Move back
        print("   ❌ YES - Protection FAILED!")
    except PermissionError:
        print("   ✅ NO - Protection working!")
    except Exception as e:
        print(f"   ✅ NO - {e}")
    
    # Test 4: Delete
    print("\n4️⃣ Can delete file?")
    try:
        file_path.unlink()
        print("   ❌ YES - Protection FAILED!")
    except PermissionError:
        print("   ✅ NO - Protection working!")
    except Exception as e:
        print(f"   ✅ NO - {e}")


def remove_protection(file_path):
    """Remove protection from file"""
    file_path = Path(file_path)
    username = os.getlogin()
    
    print(f"\n🔓 Removing protection from: {file_path.name}")
    
    # Remove DENY rules
    subprocess.run(['icacls', str(file_path), '/remove:d', username],
                   capture_output=True, text=True, check=False)
    
    # Restore inheritance
    result = subprocess.run(['icacls', str(file_path), '/inheritance:e'],
                           capture_output=True, text=True, check=False)
    
    if result.returncode == 0:
        print("✅ Protection removed")
    else:
        print(f"⚠️ Error: {result.stderr}")


def main():
    # Create test file
    test_file = Path.cwd() / "test_protection_file.txt"
    
    print("=" * 70)
    print("🧪 Quick Protection Test")
    print("=" * 70)
    
    # Create file
    print(f"\n📝 Creating test file: {test_file.name}")
    test_file.write_text("This is a test file.\nCreated for protection testing.")
    print("✅ File created")
    
    # Apply protection
    print("\n" + "-" * 70)
    if apply_full_protection(test_file):
        # Test protection
        test_protection(test_file)
        
        # Remove protection and cleanup
        print("\n" + "-" * 70)
        remove_protection(test_file)
        
        # Delete test file
        try:
            test_file.unlink()
            print("✅ Test file deleted")
        except Exception as e:
            print(f"⚠️ Could not delete test file: {e}")
    
    print("\n" + "=" * 70)
    print("✅ Test complete!")
    print("=" * 70)


if __name__ == "__main__":
    main()
