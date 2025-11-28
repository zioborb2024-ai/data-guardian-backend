#!/usr/bin/env python3
"""
Diagnose errno 13 (Permission Denied) issues
Tests various operations that might cause permission errors
"""

import os
import sys
from pathlib import Path
import hashlib
import shutil

def test_permissions():
    """Test various file operations that might trigger errno 13"""
    
    print("=" * 70)
    print("🔍 Errno 13 (Permission Denied) Diagnostic Tool")
    print("=" * 70)
    
    # Test file path
    test_file = Path.cwd() / "permission_test.txt"
    
    tests = []
    
    # Test 1: Create file
    print("\n1️⃣ Testing file creation...")
    try:
        test_file.write_text("Test content for permission checking")
        print("   ✅ File created successfully")
        tests.append(("Create", True, None))
    except PermissionError as e:
        print(f"   ❌ ERRNO 13: {e}")
        tests.append(("Create", False, e))
        return  # Can't continue if we can't create file
    except Exception as e:
        print(f"   ❌ Error: {e}")
        tests.append(("Create", False, e))
        return
    
    # Test 2: Read file
    print("\n2️⃣ Testing file reading...")
    try:
        content = test_file.read_text()
        print("   ✅ File read successfully")
        tests.append(("Read", True, None))
    except PermissionError as e:
        print(f"   ❌ ERRNO 13: {e}")
        tests.append(("Read", False, e))
    except Exception as e:
        print(f"   ❌ Error: {e}")
        tests.append(("Read", False, e))
    
    # Test 3: Compute hash
    print("\n3️⃣ Testing hash computation...")
    try:
        with open(test_file, "rb") as f:
            file_hash = hashlib.sha256(f.read()).hexdigest()
        print(f"   ✅ Hash computed: {file_hash[:16]}...")
        tests.append(("Hash", True, None))
    except PermissionError as e:
        print(f"   ❌ ERRNO 13: {e}")
        tests.append(("Hash", False, e))
    except Exception as e:
        print(f"   ❌ Error: {e}")
        tests.append(("Hash", False, e))
    
    # Test 4: chmod
    print("\n4️⃣ Testing permission modification (chmod)...")
    try:
        os.chmod(test_file, 0o666)
        print("   ✅ Permissions modified successfully")
        tests.append(("Chmod", True, None))
    except PermissionError as e:
        print(f"   ⚠️ ERRNO 13: {e}")
        print("   ℹ️ This is common on Windows and can be ignored")
        tests.append(("Chmod", False, e))
    except Exception as e:
        print(f"   ⚠️ Error: {e}")
        tests.append(("Chmod", False, e))
    
    # Test 5: Move/rename
    print("\n5️⃣ Testing file move/rename...")
    temp_path = test_file.parent / "permission_test_moved.txt"
    try:
        shutil.move(str(test_file), str(temp_path))
        shutil.move(str(temp_path), str(test_file))
        print("   ✅ File moved successfully")
        tests.append(("Move", True, None))
    except PermissionError as e:
        print(f"   ❌ ERRNO 13: {e}")
        tests.append(("Move", False, e))
    except Exception as e:
        print(f"   ❌ Error: {e}")
        tests.append(("Move", False, e))
    
    # Test 6: Check watchdog import
    print("\n6️⃣ Testing watchdog import...")
    try:
        from watchdog.observers import Observer
        from watchdog.events import FileSystemEventHandler
        print("   ✅ Watchdog imported successfully")
        tests.append(("Watchdog Import", True, None))
    except ImportError as e:
        print(f"   ❌ Import Error: {e}")
        tests.append(("Watchdog Import", False, e))
    except Exception as e:
        print(f"   ❌ Error: {e}")
        tests.append(("Watchdog Import", False, e))
    
    # Test 7: Start Observer
    print("\n7️⃣ Testing watchdog Observer...")
    try:
        from watchdog.observers import Observer
        from watchdog.events import FileSystemEventHandler
        
        observer = Observer()
        handler = FileSystemEventHandler()
        observer.schedule(handler, str(test_file.parent), recursive=False)
        observer.start()
        import time
        time.sleep(0.5)
        observer.stop()
        observer.join(timeout=2)
        print("   ✅ Observer started and stopped successfully")
        tests.append(("Observer", True, None))
    except PermissionError as e:
        print(f"   ❌ ERRNO 13: {e}")
        tests.append(("Observer", False, e))
    except Exception as e:
        print(f"   ❌ Error: {e}")
        tests.append(("Observer", False, e))
    
    # Cleanup
    print("\n8️⃣ Cleaning up test file...")
    try:
        if test_file.exists():
            test_file.unlink()
        if temp_path.exists():
            temp_path.unlink()
        print("   ✅ Cleanup successful")
    except Exception as e:
        print(f"   ⚠️ Cleanup error: {e}")
    
    # Summary
    print("\n" + "=" * 70)
    print("📊 SUMMARY")
    print("=" * 70)
    
    passed = sum(1 for _, success, _ in tests if success)
    failed = len(tests) - passed
    
    for test_name, success, error in tests:
        status = "✅ PASS" if success else "❌ FAIL"
        print(f"   {status} - {test_name}")
        if error and "13" in str(error):
            print(f"          └─> ERRNO 13: Permission Denied")
    
    print("\n" + "-" * 70)
    print(f"   Total: {len(tests)} tests | ✅ {passed} passed | ❌ {failed} failed")
    print("=" * 70)
    
    if failed > 0:
        print("\n💡 TROUBLESHOOTING:")
        print("   • Run as Administrator if on Windows")
        print("   • Check if antivirus is blocking file operations")
        print("   • Ensure OneDrive sync is not locking files")
        print("   • Try running outside OneDrive folder")


if __name__ == "__main__":
    test_permissions()
