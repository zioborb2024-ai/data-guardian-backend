#!/usr/bin/env python3
"""
Test script for individual file encryption functionality
"""

import tkinter as tk
from tkinter import messagebox
import tempfile
import os
from pathlib import Path

def create_test_files():
    """Create some test files for encryption testing"""
    test_dir = Path("test_encryption_files")
    test_dir.mkdir(exist_ok=True)
    
    # Create test files
    test_files = [
        ("document1.txt", "This is the content of document 1.\nIt contains some important information."),
        ("document2.txt", "This is document 2 with different content.\nIt has multiple lines of text."),
        ("secret.txt", "This is a secret document.\nIt should be encrypted with its own password."),
        ("data.txt", "Some data file content.\nNumbers: 123, 456, 789")
    ]
    
    created_files = []
    for filename, content in test_files:
        file_path = test_dir / filename
        with open(file_path, 'w', encoding='utf-8') as f:
            f.write(content)
        created_files.append(str(file_path))
        print(f"Created test file: {file_path}")
    
    return created_files

def main():
    """Main test function"""
    print("🧪 Individual File Encryption Test")
    print("=" * 50)
    
    # Create test files
    print("\n1. Creating test files...")
    test_files = create_test_files()
    
    print(f"\nCreated {len(test_files)} test files:")
    for i, file_path in enumerate(test_files, 1):
        print(f"   {i}. {Path(file_path).name}")
    
    print("\n2. Instructions for testing:")
    print("   - Run the main DataGuardian application")
    print("   - Add the test files to protection using 'Add Files'")
    print("   - Click 'Encrypt Files' button")
    print("   - You should see a file selection dialog")
    print("   - Select specific files to encrypt")
    print("   - Each selected file will ask for its own password")
    print("   - Test different passwords for different files")
    
    print("\n3. Expected behavior:")
    print("   ✅ File selection dialog appears with checkboxes")
    print("   ✅ Can select/deselect individual files")
    print("   ✅ Each selected file asks for its own password")
    print("   ✅ Files are encrypted with individual passwords")
    print("   ✅ Each file can only be decrypted with its specific password")
    
    print("\n4. Test scenarios:")
    print("   - Select all files and use different passwords")
    print("   - Select only 2 files and encrypt them")
    print("   - Try to decrypt with wrong password (should fail)")
    print("   - Try to decrypt with correct password (should work)")
    
    # Show file locations
    print(f"\n📁 Test files location: {Path('test_encryption_files').absolute()}")
    
    # Create a simple GUI to show the test files
    root = tk.Tk()
    root.title("Individual Encryption Test Files")
    root.geometry("500x400")
    root.configure(bg='#2c3e50')
    
    # Main frame
    main_frame = tk.Frame(root, bg='#2c3e50', padx=20, pady=20)
    main_frame.pack(fill='both', expand=True)
    
    # Title
    title_label = tk.Label(main_frame, text="Individual File Encryption Test", 
                         font=('Segoe UI', 16, 'bold'),
                         fg='#ecf0f1', bg='#2c3e50')
    title_label.pack(pady=(0, 20))
    
    # Instructions
    instructions = tk.Label(main_frame, 
                          text="Test files have been created in the 'test_encryption_files' folder.\n\n"
                               "Steps to test:\n"
                               "1. Run DataGuardian application\n"
                               "2. Add these test files to protection\n"
                               "3. Click 'Encrypt Files' button\n"
                               "4. Select specific files in the dialog\n"
                               "5. Enter different passwords for each file\n\n"
                               "Each file will be encrypted with its own unique password!",
                          font=('Segoe UI', 10),
                          fg='#bdc3c7', bg='#2c3e50',
                          justify='left')
    instructions.pack(pady=(0, 20))
    
    # File list
    files_label = tk.Label(main_frame, text="Created Test Files:", 
                         font=('Segoe UI', 12, 'bold'),
                         fg='#ecf0f1', bg='#2c3e50')
    files_label.pack(anchor='w')
    
    for file_path in test_files:
        file_label = tk.Label(main_frame, text=f"• {Path(file_path).name}", 
                            font=('Segoe UI', 10),
                            fg='#95a5a6', bg='#2c3e50')
        file_label.pack(anchor='w', padx=(20, 0))
    
    # Close button
    def close_app():
        root.destroy()
    
    close_btn = tk.Button(main_frame, text="Close", 
                        command=close_app,
                        font=('Segoe UI', 10),
                        bg='#e74c3c', fg='white',
                        relief='flat', padx=20, pady=8)
    close_btn.pack(pady=(20, 0))
    
    print("\n✅ Test setup complete!")
    print("📋 A GUI window will show the test files created.")
    print("🚀 Now run the main DataGuardian application to test individual encryption!")
    
    root.mainloop()

if __name__ == "__main__":
    main()
