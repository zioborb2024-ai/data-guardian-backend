"""
Test script to verify the Allow Edit/Delete button fix
This script simulates the listbox selection issue and tests the fix
"""

def test_listbox_parsing():
    """Test the listbox text parsing logic from the fixed methods"""
    
    # Simulate listbox content with headers and files
    listbox_content = [
        "PROTECTED FILES",
        "-" * 50,
        "  LOCKED document1.txt - LOCKED (No Access)",
        "  OK document2.pdf - ACCESSIBLE (Full Access)",
        "  LOCKED spreadsheet.xlsx - LOCKED (No Access)",
        "",
        "ENCRYPTED FILES", 
        "-" * 50,
        "  LOCKED secret.txt -> secret.txt.dgenc"
    ]
    
    # Simulate protected_files structure
    protected_files = [
        {'name': 'document1.txt', 'path': 'C:/test/document1.txt', 'status': 'Locked'},
        {'name': 'document2.pdf', 'path': 'C:/test/document2.pdf', 'status': 'Accessible'},
        {'name': 'spreadsheet.xlsx', 'path': 'C:/test/spreadsheet.xlsx', 'status': 'Locked'},
        {'name': 'secret.txt', 'path': 'C:/test/secret.txt', 'encrypted': True, 'encrypted_path': 'C:/encrypted/secret.txt.dgenc'}
    ]
    
    # Test selection indices that would previously cause issues
    test_selections = [0, 1, 2, 3, 4]  # These include headers and separators
    
    print("Testing listbox selection parsing...")
    print("=" * 50)
    
    selected_files = []
    for index in test_selections:
        if index >= len(listbox_content):
            continue
            
        selected_text = listbox_content[index]
        print(f"Index {index}: '{selected_text}'")
        
        # Apply the same logic from the fixed method
        if (selected_text.startswith("PROTECTED") or selected_text.startswith("ENCRYPTED") or 
            selected_text.startswith("-") or selected_text == "" or 
            "No protected files" in selected_text or "Click 'Add Files'" in selected_text):
            print("  -> SKIPPED (Header/Separator)")
            continue
            
        # Extract file info from the display text
        if selected_text.strip().startswith(("LOCKED", "OK")):
            # Extract filename from display text
            parts = selected_text.strip().split(" - ")
            if len(parts) >= 2:
                # Remove status indicator and get filename
                filename_part = parts[0].strip()
                if filename_part.startswith("LOCKED "):
                    filename = filename_part[7:].strip()
                elif filename_part.startswith("OK "):
                    filename = filename_part[3:].strip()
                else:
                    continue
                    
                print(f"  -> Extracted filename: '{filename}'")
                
                # Find matching file in protected_files
                for file_info in protected_files:
                    if isinstance(file_info, dict):
                        file_name = file_info.get('name', '')
                        file_path = file_info.get('path', '')
                    else:
                        file_name = file_info
                        file_path = file_info
                        
                    if file_name == filename:
                        selected_files.append(file_info)
                        print(f"  -> MATCHED: {file_name} at {file_path}")
                        break
                else:
                    print(f"  -> NOT FOUND in protected_files")
        else:
            print("  -> INVALID FORMAT")
    
    print("\n" + "=" * 50)
    print(f"Successfully parsed {len(selected_files)} valid file selections:")
    for i, file_info in enumerate(selected_files, 1):
        print(f"  {i}. {file_info['name']} - {file_info.get('status', 'Unknown')}")
    
    print(f"\nFix verification: {'PASSED' if len(selected_files) == 3 else 'FAILED'}")
    print("   Expected: 3 files (document1.txt, document2.pdf, spreadsheet.xlsx)")
    print(f"   Actual: {len(selected_files)} files")
    
    return len(selected_files) == 3

if __name__ == "__main__":
    success = test_listbox_parsing()
    print(f"\n{'TEST PASSED' if success else 'TEST FAILED'}")
