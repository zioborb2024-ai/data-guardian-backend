"""
Test the improved file selection parsing logic
"""
import re

def test_improved_parsing():
    """Test the improved parsing logic with various formats"""
    
    # Test cases that might cause issues
    test_cases = [
        "📁 PROTECTED FILES",  # Header - should skip
        "─" * 50,  # Separator - should skip  
        "",  # Empty - should skip
        "  🔒 document1.txt - LOCKED (No Access)",  # Normal locked file
        "  ✅ document2.pdf - ACCESSIBLE (Full Access)",  # Normal accessible file
        "🔒 file_without_spaces.txt - LOCKED",  # No leading spaces
        "✅ another_file.doc - ACCESSIBLE",  # No leading spaces
        "  document3.xlsx - LOCKED (No Access)",  # Missing emoji
        "some_file.txt - ACCESSIBLE",  # No emoji at all
    ]
    
    # Simulate protected_files
    protected_files = [
        {'name': 'document1.txt', 'path': 'C:/test/document1.txt', 'status': 'Locked'},
        {'name': 'document2.pdf', 'path': 'C:/test/document2.pdf', 'status': 'Accessible'},
        {'name': 'file_without_spaces.txt', 'path': 'C:/test/file_without_spaces.txt', 'status': 'Locked'},
        {'name': 'another_file.doc', 'path': 'C:/test/another_file.doc', 'status': 'Accessible'},
        {'name': 'document3.xlsx', 'path': 'C:/test/document3.xlsx', 'status': 'Locked'},
        {'name': 'some_file.txt', 'path': 'C:/test/some_file.txt', 'status': 'Accessible'},
    ]
    
    print("Testing improved parsing logic...")
    print("=" * 60)
    
    selected_files = []
    
    for i, selected_text in enumerate(test_cases):
        print(f"\nTest {i+1}: '{selected_text}'")
        
        # Skip headers, separators, and empty lines
        if (selected_text.startswith("📁") or selected_text.startswith("🔐") or 
            selected_text.startswith("─") or selected_text == "" or 
            "No protected files" in selected_text or "Click 'Add Files'" in selected_text):
            print("  -> SKIPPED (Header/Separator/Empty)")
            continue
            
        # More robust parsing - look for file patterns
        stripped_text = selected_text.strip()
        
        # Check if this looks like a file entry (has " - " separator)
        if " - " in stripped_text:
            try:
                # Split on " - " to separate filename part from status
                parts = stripped_text.split(" - ")
                if len(parts) >= 2:
                    filename_part = parts[0].strip()
                    print(f"  -> Filename part: '{filename_part}'")
                    
                    # Remove leading emoji/status indicators more robustly
                    filename = None
                    if filename_part.startswith("🔒 "):
                        filename = filename_part[2:].strip()
                        print(f"  -> Extracted (locked emoji): '{filename}'")
                    elif filename_part.startswith("✅ "):
                        filename = filename_part[2:].strip()
                        print(f"  -> Extracted (accessible emoji): '{filename}'")
                    else:
                        # Try to extract filename by removing emoji characters
                        cleaned = re.sub(r'^[\s🔒✅]+', '', filename_part).strip()
                        if cleaned:
                            filename = cleaned
                            print(f"  -> Extracted (regex cleaned): '{filename}'")
                    
                    if filename:
                        # Find matching file in protected_files
                        found = False
                        for file_info in protected_files:
                            if isinstance(file_info, dict):
                                file_name = file_info.get('name', '')
                            else:
                                file_name = file_info
                                
                            if file_name == filename:
                                selected_files.append(file_info)
                                print(f"  -> MATCHED: {file_name}")
                                found = True
                                break
                        
                        if not found:
                            print(f"  -> NOT FOUND in protected_files")
                    else:
                        print("  -> Could not extract filename")
                        
            except Exception as e:
                print(f"  -> ERROR: {e}")
                continue
        else:
            print("  -> SKIPPED (No ' - ' separator)")
    
    print("\n" + "=" * 60)
    print(f"Successfully parsed {len(selected_files)} files:")
    for i, file_info in enumerate(selected_files, 1):
        print(f"  {i}. {file_info['name']} - {file_info.get('status', 'Unknown')}")
    
    expected_count = 6  # All 6 test files should be found
    success = len(selected_files) == expected_count
    print(f"\nTest result: {'PASSED' if success else 'FAILED'}")
    print(f"Expected: {expected_count} files, Got: {len(selected_files)} files")
    
    return success

if __name__ == "__main__":
    test_improved_parsing()
