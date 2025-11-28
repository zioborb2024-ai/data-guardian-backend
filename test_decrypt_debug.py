#!/usr/bin/env python3
"""
Debug script to check if decrypted files actually contain readable data
"""

from pathlib import Path

def check_decrypted_files():
    """Check if any recently modified files are readable or still encrypted"""
    
    print("=" * 70)
    print("🔍 Checking Decrypted Files")
    print("=" * 70)
    
    # Look for recently modified files in current directory
    current_dir = Path.cwd()
    
    # Check for .encrypted files
    encrypted_files = list(current_dir.glob("*.encrypted"))
    
    if encrypted_files:
        print(f"\n⚠️ Found {len(encrypted_files)} .encrypted files:")
        for ef in encrypted_files:
            print(f"   • {ef.name}")
        print("\n   These files are still encrypted. Run decryption first!")
    else:
        print("\n✅ No .encrypted files found")
    
    # Check for text files that might have been decrypted
    print("\n📄 Checking text files for readability:")
    
    txt_files = list(current_dir.glob("*.txt"))
    
    for txt_file in txt_files:
        if txt_file.name.startswith('.') or 'test_' in txt_file.name.lower():
            continue
            
        print(f"\n📁 {txt_file.name}")
        try:
            # Try to read as text
            content = txt_file.read_text(encoding='utf-8', errors='ignore')
            
            # Check if it looks like readable text or binary data
            readable_chars = sum(1 for c in content if c.isprintable() or c.isspace())
            total_chars = len(content)
            
            if total_chars == 0:
                print(f"   ⚠️ File is empty")
            else:
                readability = (readable_chars / total_chars) * 100
                
                if readability > 80:
                    print(f"   ✅ READABLE TEXT ({readability:.1f}% printable)")
                    print(f"   📄 Preview: {content[:50]}...")
                else:
                    print(f"   ❌ STILL ENCRYPTED ({readability:.1f}% printable)")
                    
                    # Show as hex
                    raw_bytes = txt_file.read_bytes()
                    print(f"   🔢 First 50 bytes (hex): {raw_bytes[:50].hex()}")
                    
                    # Check if it starts with binary markers
                    if raw_bytes[:4] == b'\x00\x00\x00':
                        print(f"   ⚠️ Looks like encrypted data (null bytes)")
                    
        except Exception as e:
            print(f"   ❌ Error reading file: {e}")
    
    print("\n" + "=" * 70)


if __name__ == "__main__":
    check_decrypted_files()
