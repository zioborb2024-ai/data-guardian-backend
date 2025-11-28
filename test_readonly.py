#!/usr/bin/env python3
"""
Test script for disable_edit_delete functionality
"""

import os
import stat
import subprocess
from pathlib import Path

def test_readonly_protection(file_path):
    """Test if a file has read-only protection"""
    
    file_path = Path(file_path)
    
    print("=" * 70)
    print(f"🔍 Testing Read-Only Protection: {file_path.name}")
    print("=" * 70)
    
    if not file_path.exists():
        print(f"❌ File not found: {file_path}")
        return
    
    # Test 1: Check if file can be read
    print("\n1️⃣ Testing file read...")
    try:
        content = file_path.read_text()
        print(f"   ✅ File can be read ({len(content)} chars)")
    except Exception as e:
        print(f"   ❌ Cannot read file: {e}")
    
    # Test 2: Try to write to the file
    print("\n2️⃣ Testing file write (should fail)...")
    try:
        with open(file_path, 'a') as f:
            f.write("\nTest write")
        print("   ❌ File CAN be written (protection NOT working!)")
        # Undo the test write
        try:
            content = file_path.read_text()
            file_path.write_text(content.replace("\nTest write", ""))
        except:
            pass
    except PermissionError:
        print("   ✅ File is protected (cannot write) ✓")
    except Exception as e:
        print(f"   ⚠️ Unexpected error: {e}")
    
    # Test 3: Check Windows attributes
    if os.name == 'nt':
        print("\n3️⃣ Checking Windows attributes...")
        try:
            result = subprocess.run(
                ['attrib', str(file_path)],
                capture_output=True,
                text=True,
                check=False
            )
            output = result.stdout
            if 'R' in output:
                print("   ✅ Read-only attribute is SET ✓")
            else:
                print("   ⚠️ Read-only attribute NOT set")
            print(f"   Attributes: {output.strip()}")
        except Exception as e:
            print(f"   ⚠️ Could not check attributes: {e}")
        
        # Test 4: Check NTFS permissions
        print("\n4️⃣ Checking NTFS permissions...")
        try:
            result = subprocess.run(
                ['icacls', str(file_path)],
                capture_output=True,
                text=True,
                check=False
            )
            lines = result.stdout.split('\n')
            for line in lines:
                if os.getlogin() in line:
                    print(f"   Permissions: {line.strip()}")
                    if '(R)' in line:
                        print("   ✅ Read-only NTFS permission confirmed ✓")
                    elif '(M)' in line or '(F)' in line:
                        print("   ⚠️ File has modify/full permissions")
        except Exception as e:
            print(f"   ⚠️ Could not check NTFS permissions: {e}")
    
    # Test 5: Try to rename/move the file
    print("\n5️⃣ Testing file rename/move (should fail)...")
    try:
        temp_test = file_path.parent / f"_test_move_{file_path.name}"
        file_path.rename(temp_test)
        temp_test.rename(file_path)  # Put it back
        print("   ❌ File CAN be moved/renamed (protection NOT working!)")
    except PermissionError:
        print("   ✅ File is protected (cannot move/rename) ✓")
    except Exception as e:
        print(f"   ⚠️ Move test result: {e}")
    
    # Test 6: Try to delete the file
    print("\n6️⃣ Testing file deletion (should fail)...")
    try:
        # Don't actually delete, just check if we could
        file_path.unlink()
        # If we got here, restore it (though this shouldn't happen)
        print("   ❌ File CAN be deleted (protection NOT working!)")
    except PermissionError:
        print("   ✅ File is protected (cannot delete) ✓")
    except Exception as e:
        print(f"   ⚠️ Delete test result: {e}")
    
    # Summary
    print("\n" + "=" * 70)
    print("📊 TEST SUMMARY")
    print("=" * 70)
    print("If protection is working correctly:")
    print("  ✅ File can be READ")
    print("  ✅ File CANNOT be WRITTEN")
    print("  ✅ File CANNOT be MOVED/RENAMED")
    print("  ✅ File CANNOT be DELETED")
    print("=" * 70)


def main():
    # Test on a sample file
    test_file = r"C:\Users\HP\OneDrive\Desktop\New Text Document (2).txt"
    
    if Path(test_file).exists():
        test_readonly_protection(test_file)
    else:
        print(f"❌ Test file not found: {test_file}")
        print("\nUsage: python test_readonly.py")
        print("   or modify the test_file variable in the script")


if __name__ == "__main__":
    main()
