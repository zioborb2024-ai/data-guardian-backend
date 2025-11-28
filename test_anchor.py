#!/usr/bin/env python3
"""
Test script for file_anchor.py
Creates a test file and monitors it
"""

import time
from pathlib import Path
from file_anchor import anchor_file

def main():
    # Create a test file in current directory (Desktop)
    test_file = Path.cwd() / "test_anchor_file.txt"
    
    print("=" * 70)
    print("🧪 File Anchor Test Script")
    print("=" * 70)
    
    # Create test file
    try:
        test_file.write_text("This is a test file for anchoring.\nTimestamp: " + str(time.time()))
        print(f"✅ Created test file: {test_file}")
    except Exception as e:
        print(f"❌ Could not create test file: {e}")
        return
    
    # Anchor it
    print("\n" + "-" * 70)
    print("🔒 Anchoring file...")
    print("-" * 70)
    
    anchor_info = anchor_file(str(test_file))
    
    if anchor_info:
        print("\n" + "=" * 70)
        print("✅ SUCCESS! File is now anchored.")
        print("=" * 70)
        print("\n📋 Try these tests:")
        print(f"   1. Rename '{test_file.name}' in File Explorer")
        print(f"   2. Move it to another folder")
        print(f"   3. Cut and paste it somewhere else")
        print("\n⏱️  Monitoring for 60 seconds... (Press Ctrl+C to stop early)")
        print("-" * 70)
        
        try:
            # Monitor for 60 seconds
            for i in range(60):
                time.sleep(1)
                if i % 10 == 0 and i > 0:
                    print(f"⏳ Still monitoring... ({60-i}s remaining)")
        except KeyboardInterrupt:
            print("\n\n🛑 Stopped by user")
        
        # Cleanup
        print("\n" + "-" * 70)
        print("🧹 Cleaning up...")
        anchor_info['observer'].stop()
        anchor_info['observer'].join()
        
        try:
            if test_file.exists():
                test_file.unlink()
                print(f"✅ Deleted test file: {test_file.name}")
        except Exception as e:
            print(f"⚠️ Could not delete test file: {e}")
        
        print("✅ Test complete!")
    else:
        print("\n❌ Failed to anchor file. Check errors above.")


if __name__ == "__main__":
    main()
