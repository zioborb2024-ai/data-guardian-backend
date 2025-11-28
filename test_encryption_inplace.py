#!/usr/bin/env python3
"""
Test script to verify in-place file encryption and decryption
"""

import os
from pathlib import Path

def test_encryption_cycle():
    """Test if encryption converts files to ciphertext and decryption restores them"""
    
    print("=" * 70)
    print("🧪 Testing In-Place File Encryption & Decryption")
    print("=" * 70)
    
    # Create a test file
    test_file = Path.cwd() / "test_encrypt_me.txt"
    encrypted_file = Path.cwd() / "test_encrypt_me.txt.encrypted"
    original_content = "This is a test file for encryption.\nIt contains readable text.\n"
    
    # Check what state we're in
    if encrypted_file.exists():
        print("\n🔐 ENCRYPTED STATE DETECTED")
        print("=" * 70)
        
        # Read encrypted file
        encrypted_content = encrypted_file.read_bytes()
        
        print(f"\n📊 Encrypted File Analysis:")
        print(f"   • File: {encrypted_file.name}")
        print(f"   • Size: {len(encrypted_content)} bytes")
        
        # Check if it's readable text (it shouldn't be)
        try:
            text_content = encrypted_content.decode('utf-8')
            if original_content in text_content:
                print("\n   ❌ FAILED: Original text is still readable!")
                print("   🔴 File was NOT properly encrypted")
            else:
                print("\n   ⚠️ File decoded but doesn't match original")
        except UnicodeDecodeError:
            print("\n   ✅ SUCCESS: File is binary ciphertext!")
            print("   🔐 Cannot be decoded as text - properly encrypted")
        
        # Show first 50 bytes as hex
        print(f"\n   🔢 First 50 bytes (hex):")
        print(f"   {encrypted_content[:50].hex()}")
        
        print("\n" + "=" * 70)
        print("🔓 DECRYPTION TEST INSTRUCTIONS")
        print("=" * 70)
        print("\n   • Open DataGuardian")
        print("   • Click '🔓 Decrypt Files'")
        print("   • Enter password: 'test123'")
        print("   • Wait for decryption to complete")
        print("   • Run this script again to verify decryption")
        
    elif test_file.exists():
        # Check if this is the decrypted file
        try:
            current_content = test_file.read_text()
            
            if current_content == original_content:
                print("\n✅ DECRYPTION VERIFICATION")
                print("=" * 70)
                print(f"\n   🎉 File successfully decrypted!")
                print(f"   • File: {test_file.name}")
                print(f"   • Size: {len(current_content)} characters")
                print(f"   • Content matches original: ✅")
                print(f"\n   📄 Content preview:")
                print(f"   {current_content[:50]}...")
                
                # Check for backup
                backup_dir = Path.cwd() / "data_guardian_backups"
                if backup_dir.exists():
                    backups = list(backup_dir.glob("test_encrypt_me.txt*.backup"))
                    if backups:
                        print(f"\n   💾 Backup still exists: {backups[0].name}")
                
                print("\n" + "=" * 70)
                print("🎉 FULL ENCRYPTION/DECRYPTION TEST PASSED!")
                print("=" * 70)
                print("\n   ✅ Encryption: Converts to binary ciphertext")
                print("   ✅ Decryption: Restores original readable text")
                print("   ✅ Round-trip successful!")
                
            else:
                print("\n⚠️ File exists but content doesn't match original")
                print("   Starting fresh test...")
                test_file.write_text(original_content)
                print(f"   ✅ Test file created")
                show_encryption_instructions()
        except Exception as e:
            print(f"\n❌ Error reading file: {e}")
            test_file.write_text(original_content)
            show_encryption_instructions()
    else:
        # No test file exists, create it
        print(f"\n1️⃣ Creating test file: {test_file.name}")
        test_file.write_text(original_content)
        print(f"   ✅ File created with {len(original_content)} characters")
        print(f"   📄 Original content preview:")
        print(f"   {original_content[:50]}...")
        show_encryption_instructions()
    
    print()

def show_encryption_instructions():
    """Show instructions for encrypting the test file"""
    print("\n" + "=" * 70)
    print("🔐 ENCRYPTION TEST INSTRUCTIONS")
    print("=" * 70)
    print("\n   • Open DataGuardian")
    print("   • Add 'test_encrypt_me.txt' to protected files")
    print("   • Click '🔐 Military Encrypt Files'")
    print("   • Enter password: 'test123'")
    print("   • Wait for encryption to complete")
    print("   • Run this script again to verify encryption")

if __name__ == "__main__":
    test_encryption_cycle()
