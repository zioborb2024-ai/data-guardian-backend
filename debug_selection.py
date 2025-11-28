"""
Debug script to test the actual listbox content parsing
"""

def debug_parsing():
    # Test with actual Unicode emojis as they appear in the app
    test_strings = [
        "📁 PROTECTED FILES",
        "─" * 50,
        "  🔒 document1.txt - LOCKED (No Access)",
        "  ✅ document2.pdf - ACCESSIBLE (Full Access)",
        "  🔒 spreadsheet.xlsx - LOCKED (No Access)",
    ]
    
    print("Debug: Testing actual listbox content parsing")
    print("=" * 60)
    
    for i, text in enumerate(test_strings):
        print(f"Index {i}: '{text}'")
        print(f"  Length: {len(text)}")
        print(f"  Starts with 📁: {text.startswith('📁')}")
        print(f"  Starts with 🔐: {text.startswith('🔐')}")
        print(f"  Starts with ─: {text.startswith('─')}")
        
        # Test the strip and startswith logic
        stripped = text.strip()
        print(f"  Stripped: '{stripped}'")
        print(f"  Stripped starts with 🔒: {stripped.startswith('🔒')}")
        print(f"  Stripped starts with ✅: {stripped.startswith('✅')}")
        
        # Test the parsing logic
        if stripped.startswith(("🔒", "✅")):
            parts = stripped.split(" - ")
            print(f"  Split parts: {parts}")
            if len(parts) >= 2:
                filename_part = parts[0].strip()
                print(f"  Filename part: '{filename_part}'")
                
                if filename_part.startswith("🔒 "):
                    filename = filename_part[2:].strip()
                    print(f"  Extracted filename (🔒): '{filename}'")
                elif filename_part.startswith("✅ "):
                    filename = filename_part[2:].strip()
                    print(f"  Extracted filename (✅): '{filename}'")
        
        print("-" * 40)

if __name__ == "__main__":
    debug_parsing()
