#!/usr/bin/env python3
"""
Test script for the auto_loading decorator functionality
"""

import tkinter as tk
import time
import threading
from pathlib import Path
import sys

# Add the current directory to the path
sys.path.append(str(Path(__file__).parent))

# Simple LoadingDialog for testing
class LoadingDialog:
    """A simple loading dialog for testing"""
    
    def __init__(self, parent, title="Processing", message="Please wait..."):
        self.parent = parent
        self.dialog = None
        self.title = title
        self.message = message
        self.is_showing = False
        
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
        
        # Message label
        message_label = tk.Label(main_frame, text=self.message,
                               font=('Segoe UI', 10),
                               fg='#bdc3c7', bg='#2c3e50',
                               wraplength=200, justify='center')
        message_label.pack()
        
        self.is_showing = True
        
    def hide(self):
        """Hide the loading dialog"""
        if self.dialog:
            self.is_showing = False
            self.dialog.destroy()
            self.dialog = None
            
    def update_message(self, message):
        """Update the message text"""
        self.message = message

# Auto-loading decorator
def auto_loading(delay_seconds=2, title="Processing", message="Please wait..."):
    """
    Decorator that automatically shows a loading dialog if the function takes longer than delay_seconds.
    """
    def decorator(func):
        def wrapper(self, *args, **kwargs):
            import threading
            import time
            
            # Flag to track if function completed
            function_completed = threading.Event()
            loading_shown = False
            
            def show_loading_after_delay():
                nonlocal loading_shown
                # Wait for the specified delay
                if not function_completed.wait(delay_seconds):
                    # Function hasn't completed after delay, show loading
                    loading_shown = True
                    try:
                        # Determine message based on function name
                        func_name = func.__name__.replace('_', ' ').title()
                        auto_message = message
                        if func_name and func_name != "Wrapper":
                            auto_message = f"{func_name}..."
                        
                        self.show_loading(title, auto_message)
                    except Exception as e:
                        print(f"Loading dialog error: {e}")
            
            # Start the loading timer thread
            loading_thread = threading.Thread(target=show_loading_after_delay, daemon=True)
            loading_thread.start()
            
            try:
                # Execute the original function
                result = func(self, *args, **kwargs)
                return result
            finally:
                # Mark function as completed
                function_completed.set()
                
                # Hide loading dialog if it was shown
                if loading_shown:
                    try:
                        self.hide_loading()
                    except Exception:
                        pass
        
        return wrapper
    return decorator

class AutoLoadingTest:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("Auto Loading Test")
        self.root.geometry("400x300")
        self.root.configure(bg='#34495e')
        
        # Initialize loading dialog
        self.loading_dialog = None
        
        self.create_ui()
        
    def create_ui(self):
        """Create the test UI"""
        main_frame = tk.Frame(self.root, bg='#34495e', padx=20, pady=20)
        main_frame.pack(fill='both', expand=True)
        
        title_label = tk.Label(main_frame, text="Auto Loading Decorator Test", 
                             font=('Segoe UI', 16, 'bold'),
                             fg='#ecf0f1', bg='#34495e')
        title_label.pack(pady=(0, 20))
        
        # Test buttons
        btn_frame = tk.Frame(main_frame, bg='#34495e')
        btn_frame.pack(fill='x', pady=10)
        
        test1_btn = tk.Button(btn_frame, text="Test Fast Operation (1s)", 
                            command=self.test_fast_operation,
                            font=('Segoe UI', 10),
                            bg='#27ae60', fg='white',
                            relief='flat', padx=20, pady=10)
        test1_btn.pack(fill='x', pady=5)
        
        test2_btn = tk.Button(btn_frame, text="Test Slow Operation (4s)", 
                            command=self.test_slow_operation,
                            font=('Segoe UI', 10),
                            bg='#e74c3c', fg='white',
                            relief='flat', padx=20, pady=10)
        test2_btn.pack(fill='x', pady=5)
        
        test3_btn = tk.Button(btn_frame, text="Test Very Slow Operation (6s)", 
                            command=self.test_very_slow_operation,
                            font=('Segoe UI', 10),
                            bg='#8e44ad', fg='white',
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
        print(f"Loading dialog shown: {title} - {message}")
        
    def hide_loading(self):
        """Hide loading dialog"""
        if self.loading_dialog:
            self.loading_dialog.hide()
            print("Loading dialog hidden")
    
    @auto_loading(delay_seconds=2, title="Fast Operation", message="This should not show loading...")
    def test_fast_operation(self):
        """Test operation that completes in 1 second (should not show loading)"""
        self.status_label.config(text="Running fast operation...")
        self.root.update()
        
        time.sleep(1)  # Simulate work
        
        self.status_label.config(text="Fast operation completed (no loading should have appeared)")
        
    @auto_loading(delay_seconds=2, title="Slow Operation", message="Processing slow operation...")
    def test_slow_operation(self):
        """Test operation that takes 4 seconds (should show loading after 2 seconds)"""
        self.status_label.config(text="Running slow operation...")
        self.root.update()
        
        time.sleep(4)  # Simulate work
        
        self.status_label.config(text="Slow operation completed (loading should have appeared)")
        
    @auto_loading(delay_seconds=2, title="Very Slow Operation", message="Processing very slow operation...")
    def test_very_slow_operation(self):
        """Test operation that takes 6 seconds (should show loading after 2 seconds)"""
        self.status_label.config(text="Running very slow operation...")
        self.root.update()
        
        time.sleep(6)  # Simulate work
        
        self.status_label.config(text="Very slow operation completed (loading should have appeared)")
        
    def run(self):
        """Run the test application"""
        self.root.mainloop()

if __name__ == "__main__":
    print("Starting Auto Loading Decorator Test...")
    print("- Fast operation (1s): Should NOT show loading dialog")
    print("- Slow operation (4s): Should show loading dialog after 2 seconds")
    print("- Very slow operation (6s): Should show loading dialog after 2 seconds")
    print()
    
    test_app = AutoLoadingTest()
    test_app.run()
