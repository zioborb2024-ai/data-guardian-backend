#!/usr/bin/env python3
"""
Test script for the LoadingDialog functionality
"""

import tkinter as tk
import time
import threading
from pathlib import Path
import sys

# Add the current directory to the path to import the LoadingDialog
sys.path.append(str(Path(__file__).parent))

# Import the LoadingDialog class from the main file
try:
    from DataGuardian_Windows import LoadingDialog
except ImportError:
    # If the import fails, define a minimal LoadingDialog for testing
    class LoadingDialog:
        """A modern loading dialog with animated spinner for long-running operations"""
        
        def __init__(self, parent, title="Processing", message="Please wait..."):
            self.parent = parent
            self.dialog = None
            self.title = title
            self.message = message
            self.is_showing = False
            self.spinner_chars = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏']
            self.spinner_index = 0
            self.animation_job = None
            
        def show(self):
            """Show the loading dialog"""
            if self.dialog:
                return
                
            self.dialog = tk.Toplevel(self.parent)
            self.dialog.title(self.title)
            self.dialog.geometry("300x150")
            self.dialog.resizable(False, False)
            
            # Center the dialog
            self.dialog.transient(self.parent)
            self.dialog.grab_set()
            
            # Configure dialog
            self.dialog.configure(bg='#2c3e50')
            
            # Create main frame
            main_frame = tk.Frame(self.dialog, bg='#2c3e50', padx=20, pady=20)
            main_frame.pack(fill='both', expand=True)
            
            # Title label
            title_label = tk.Label(main_frame, text=self.title, 
                                 font=('Segoe UI', 12, 'bold'),
                                 fg='#ecf0f1', bg='#2c3e50')
            title_label.pack(pady=(0, 10))
            
            # Spinner and message frame
            content_frame = tk.Frame(main_frame, bg='#2c3e50')
            content_frame.pack(fill='x')
            
            # Spinner label
            self.spinner_label = tk.Label(content_frame, text='⠋', 
                                        font=('Consolas', 16),
                                        fg='#3498db', bg='#2c3e50')
            self.spinner_label.pack(side='left', padx=(0, 10))
            
            # Message label
            self.message_label = tk.Label(content_frame, text=self.message,
                                        font=('Segoe UI', 10),
                                        fg='#bdc3c7', bg='#2c3e50',
                                        wraplength=200, justify='left')
            self.message_label.pack(side='left', fill='x', expand=True)
            
            self.is_showing = True
            self._animate_spinner()
            
        def hide(self):
            """Hide the loading dialog"""
            if self.dialog:
                self.is_showing = False
                if self.animation_job:
                    self.dialog.after_cancel(self.animation_job)
                self.dialog.destroy()
                self.dialog = None
                
        def update_message(self, message):
            """Update the message text"""
            self.message = message
            if self.dialog and hasattr(self, 'message_label'):
                self.message_label.config(text=message)
                
        def _animate_spinner(self):
            """Animate the spinner"""
            if self.is_showing and self.dialog:
                try:
                    self.spinner_label.config(text=self.spinner_chars[self.spinner_index])
                    self.spinner_index = (self.spinner_index + 1) % len(self.spinner_chars)
                    self.animation_job = self.dialog.after(100, self._animate_spinner)
                except tk.TclError:
                    # Dialog was destroyed
                    pass

class LoadingDialogTest:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("Loading Dialog Test")
        self.root.geometry("400x300")
        self.root.configure(bg='#34495e')
        
        # Initialize loading dialog
        self.loading_dialog = None
        
        self.create_ui()
        
    def create_ui(self):
        """Create the test UI"""
        main_frame = tk.Frame(self.root, bg='#34495e', padx=20, pady=20)
        main_frame.pack(fill='both', expand=True)
        
        title_label = tk.Label(main_frame, text="Loading Dialog Test", 
                             font=('Segoe UI', 16, 'bold'),
                             fg='#ecf0f1', bg='#34495e')
        title_label.pack(pady=(0, 20))
        
        # Test buttons
        btn_frame = tk.Frame(main_frame, bg='#34495e')
        btn_frame.pack(fill='x', pady=10)
        
        test1_btn = tk.Button(btn_frame, text="Test Basic Loading", 
                            command=self.test_basic_loading,
                            font=('Segoe UI', 10),
                            bg='#3498db', fg='white',
                            relief='flat', padx=20, pady=10)
        test1_btn.pack(fill='x', pady=5)
        
        test2_btn = tk.Button(btn_frame, text="Test Progress Updates", 
                            command=self.test_progress_updates,
                            font=('Segoe UI', 10),
                            bg='#e74c3c', fg='white',
                            relief='flat', padx=20, pady=10)
        test2_btn.pack(fill='x', pady=5)
        
        test3_btn = tk.Button(btn_frame, text="Test File Processing Simulation", 
                            command=self.test_file_processing,
                            font=('Segoe UI', 10),
                            bg='#27ae60', fg='white',
                            relief='flat', padx=20, pady=10)
        test3_btn.pack(fill='x', pady=5)
        
        # Status label
        self.status_label = tk.Label(main_frame, text="Ready to test", 
                                   font=('Segoe UI', 10),
                                   fg='#95a5a6', bg='#34495e')
        self.status_label.pack(pady=(20, 0))
        
    def show_loading(self, title="Processing", message="Please wait..."):
        """Show loading dialog"""
        if not self.loading_dialog:
            self.loading_dialog = LoadingDialog(self.root, title, message)
        else:
            self.loading_dialog.title = title
            self.loading_dialog.message = message
        
        self.loading_dialog.show()
        self.root.update()
        
    def hide_loading(self):
        """Hide loading dialog"""
        if self.loading_dialog:
            self.loading_dialog.hide()
            
    def update_loading_message(self, message):
        """Update loading message"""
        if self.loading_dialog and self.loading_dialog.is_showing:
            self.loading_dialog.update_message(message)
            self.root.update()
    
    def test_basic_loading(self):
        """Test basic loading dialog functionality"""
        self.status_label.config(text="Testing basic loading...")
        
        def run_test():
            self.show_loading("Basic Test", "Testing basic loading functionality...")
            time.sleep(3)
            self.hide_loading()
            self.status_label.config(text="Basic test completed!")
            
        threading.Thread(target=run_test, daemon=True).start()
        
    def test_progress_updates(self):
        """Test loading dialog with progress updates"""
        self.status_label.config(text="Testing progress updates...")
        
        def run_test():
            self.show_loading("Progress Test", "Starting progress test...")
            
            for i in range(1, 6):
                self.update_loading_message(f"Step {i}/5: Processing item {i}...")
                time.sleep(1)
                
            self.update_loading_message("Finalizing...")
            time.sleep(1)
            
            self.hide_loading()
            self.status_label.config(text="Progress test completed!")
            
        threading.Thread(target=run_test, daemon=True).start()
        
    def test_file_processing(self):
        """Test file processing simulation"""
        self.status_label.config(text="Testing file processing simulation...")
        
        def run_test():
            files = ["document1.pdf", "image.jpg", "data.xlsx", "backup.zip", "config.json"]
            
            self.show_loading("Processing Files", f"Processing {len(files)} files...")
            
            for i, filename in enumerate(files, 1):
                self.update_loading_message(f"Processing file {i}/{len(files)}: {filename}")
                time.sleep(1.5)  # Simulate processing time
                
            self.update_loading_message("Completing file processing...")
            time.sleep(1)
            
            self.hide_loading()
            self.status_label.config(text="File processing test completed!")
            
        threading.Thread(target=run_test, daemon=True).start()
        
    def run(self):
        """Run the test application"""
        self.root.mainloop()

if __name__ == "__main__":
    print("Starting Loading Dialog Test...")
    test_app = LoadingDialogTest()
    test_app.run()
