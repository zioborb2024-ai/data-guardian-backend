import ttkbootstrap as ttk
from ttkbootstrap.constants import *
from ttkbootstrap.dialogs import Messagebox
from ttkbootstrap.tooltip import ToolTip
import tkinter as tk
from tkinter import messagebox, filedialog
import os
import time
import threading
from datetime import datetime

class DataGuardianFinal:
    def __init__(self):
        # Initialize modern window
        self.root = ttk.Window(
            title="DataGuardian - Secure File Protection",
            themename="superhero"  # themes: superhero, cyborg, darkly, flatly, journal
        )
        self.root.geometry("1050x650")
        self.root.minsize(900, 550)
        
        # Initialize data
        self.protected_files = []
        self.threats_detected = 0
        self.start_time = time.time()
        self.monitoring_active = False
        
        self.setup_ui()
        self.start_uptime_counter()
        
        # Demo initialization
        self.log("🟢 DataGuardian initialized successfully.")
        self.log("💾 Ready to secure your files.")
        
        self.root.after(2000, lambda: self.set_status("🟡 Monitoring - No Threats", "warning"))
        
        self.root.mainloop()

    def setup_ui(self):
        """Setup the main UI components"""
        # --- Layout Frames ---
        self.sidebar = ttk.Frame(self.root, width=200, bootstyle="dark")
        self.sidebar.pack(side=LEFT, fill=Y)
        self.sidebar.pack_propagate(False)  # Maintain fixed width

        self.main_frame = ttk.Frame(self.root, padding=10)
        self.main_frame.pack(side=RIGHT, fill=BOTH, expand=YES)

        self.setup_sidebar()
        self.setup_main_content()
        self.setup_bottom_bar()

    def setup_sidebar(self):
        """Setup sidebar navigation"""
        # Logo/Title
        title_frame = ttk.Frame(self.sidebar, bootstyle="dark")
        title_frame.pack(fill=X, pady=(20,10))
        
        ttk.Label(
            title_frame, text="🛡️  DataGuardian", 
            font=("Segoe UI", 14, "bold"), bootstyle="inverse-dark"
        ).pack()
        
        ttk.Label(
            title_frame, text="Secure File Protection", 
            font=("Segoe UI", 8), bootstyle="secondary"
        ).pack()

        # Navigation Buttons
        nav_frame = ttk.Frame(self.sidebar, bootstyle="dark")
        nav_frame.pack(fill=X, padx=10, pady=10)
        
        self.nav_buttons = {}
        nav_items = [
            ("Dashboard", "📊", self.show_dashboard, "primary"),
            ("Protected Files", "📁", self.show_files, "secondary"),
            ("Threat Monitor", "🚨", self.show_threats, "warning"),
            ("Settings", "⚙️", self.show_settings, "info")
        ]
        
        for text, icon, command, style in nav_items:
            btn = ttk.Button(
                nav_frame, 
                text=f"{icon} {text}", 
                bootstyle=f"{style}-outline",
                command=command
            )
            btn.pack(fill=X, pady=2)
            self.nav_buttons[text] = btn
            
            # Add tooltips
            ToolTip(btn, text=f"Navigate to {text}")

        # Spacer
        ttk.Frame(nav_frame, height=30).pack()
        
        # Action Buttons
        action_frame = ttk.Frame(self.sidebar, bootstyle="dark")
        action_frame.pack(fill=X, padx=10, pady=10)
        
        ttk.Button(
            action_frame, text="🔒 Quick Protect", 
            bootstyle="success", command=self.quick_protect
        ).pack(fill=X, pady=2)
        
        ttk.Button(
            action_frame, text="🔍 Scan System", 
            bootstyle="info", command=self.scan_system
        ).pack(fill=X, pady=2)
        
        # Exit button at bottom
        ttk.Frame(self.sidebar, height=50).pack(expand=YES)
        ttk.Button(
            self.sidebar, text="❌ Exit", 
            bootstyle="danger-outline", command=self.safe_exit
        ).pack(fill=X, padx=10, pady=10)

    def setup_main_content(self):
        """Setup main content area"""
        # Status Header
        status_frame = ttk.Frame(self.main_frame)
        status_frame.pack(fill=X, pady=(0,15))
        
        self.status_label = ttk.Label(
            status_frame, text="🟢 SECURE - System Active", 
            font=("Segoe UI", 12, "bold"), bootstyle="success"
        )
        self.status_label.pack(side=LEFT)
        
        # Quick actions on the right
        quick_frame = ttk.Frame(status_frame)
        quick_frame.pack(side=RIGHT)
        
        ttk.Button(
            quick_frame, text="🔄", bootstyle="secondary-outline",
            command=self.refresh_status
        ).pack(side=RIGHT, padx=2)
        
        ttk.Button(
            quick_frame, text="⚡", bootstyle="warning-outline",
            command=self.toggle_monitoring
        ).pack(side=RIGHT, padx=2)

        # Dashboard Cards
        self.setup_dashboard_cards()
        
        # Activity Log
        self.setup_activity_log()

    def setup_dashboard_cards(self):
        """Setup dashboard information cards"""
        cards_frame = ttk.Frame(self.main_frame)
        cards_frame.pack(fill=X, pady=5)

        # File Protection Card
        self.card1 = ttk.Labelframe(cards_frame, text="🔒 File Protection", bootstyle="primary")
        self.card1.pack(side=LEFT, fill=BOTH, expand=YES, padx=5)
        
        card1_content = ttk.Frame(self.card1)
        card1_content.pack(fill=BOTH, expand=YES, padx=10, pady=10)
        
        self.protected_count_label = ttk.Label(
            card1_content, text="Protected Files: 0", 
            font=("Segoe UI", 11, "bold")
        )
        self.protected_count_label.pack()
        
        ttk.Button(
            card1_content, text="+ Add Files", 
            bootstyle="primary-outline", command=self.add_files
        ).pack(pady=5)

        # Threat Detection Card
        self.card2 = ttk.Labelframe(cards_frame, text="🚨 Threat Detection", bootstyle="warning")
        self.card2.pack(side=LEFT, fill=BOTH, expand=YES, padx=5)
        
        card2_content = ttk.Frame(self.card2)
        card2_content.pack(fill=BOTH, expand=YES, padx=10, pady=10)
        
        self.threat_count_label = ttk.Label(
            card2_content, text="Threats Detected: 0", 
            font=("Segoe UI", 11, "bold")
        )
        self.threat_count_label.pack()
        
        ttk.Button(
            card2_content, text="🔍 Scan Now", 
            bootstyle="warning-outline", command=self.scan_threats
        ).pack(pady=5)

        # System Activity Card
        self.card3 = ttk.Labelframe(cards_frame, text="⏱️ System Activity", bootstyle="info")
        self.card3.pack(side=LEFT, fill=BOTH, expand=YES, padx=5)
        
        card3_content = ttk.Frame(self.card3)
        card3_content.pack(fill=BOTH, expand=YES, padx=10, pady=10)
        
        self.uptime_label = ttk.Label(
            card3_content, text="System Uptime: 00:00:00", 
            font=("Segoe UI", 11, "bold")
        )
        self.uptime_label.pack()
        
        self.monitoring_label = ttk.Label(
            card3_content, text="Status: Standby", 
            font=("Segoe UI", 9), bootstyle="secondary"
        )
        self.monitoring_label.pack(pady=5)

    def setup_activity_log(self):
        """Setup activity log section"""
        # Activity Log with tabs
        log_notebook = ttk.Notebook(self.main_frame, bootstyle="dark")
        log_notebook.pack(fill=BOTH, expand=YES, pady=(10,0))
        
        # Activity Log Tab
        log_frame = ttk.Frame(log_notebook)
        log_notebook.add(log_frame, text="📋 Activity Log")
        
        # Create scrollable text widget
        log_container = ttk.Frame(log_frame)
        log_container.pack(fill=BOTH, expand=YES, padx=5, pady=5)
        
        self.log_text = tk.Text(
            log_container, height=12, wrap="word", 
            bg="#0f1419", fg="#ffffff", font=("Consolas", 9),
            insertbackground="white"
        )
        
        log_scrollbar = ttk.Scrollbar(log_container, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=log_scrollbar.set)
        
        self.log_text.pack(side=LEFT, fill=BOTH, expand=YES)
        log_scrollbar.pack(side=RIGHT, fill=Y)
        
        # System Monitor Tab
        monitor_frame = ttk.Frame(log_notebook)
        log_notebook.add(monitor_frame, text="🖥️ System Monitor")
        
        self.monitor_text = tk.Text(
            monitor_frame, height=12, wrap="word",
            bg="#0f1419", fg="#00ff00", font=("Consolas", 9),
            insertbackground="green"
        )
        self.monitor_text.pack(fill=BOTH, expand=YES, padx=5, pady=5)

    def setup_bottom_bar(self):
        """Setup bottom status bar"""
        bottom_bar = ttk.Frame(self.root, bootstyle="dark")
        bottom_bar.pack(side=BOTTOM, fill=X)
        
        # Progress bar
        self.progress = ttk.Progressbar(bottom_bar, bootstyle="info-striped")
        self.progress.pack(fill=X, padx=10, pady=8)
        
        # Status info
        status_info = ttk.Frame(bottom_bar, bootstyle="dark")
        status_info.pack(fill=X, padx=10, pady=2)
        
        ttk.Label(status_info, text="DataGuardian v2.0", bootstyle="inverse-dark").pack(side=RIGHT)
        
        self.connection_status = ttk.Label(
            status_info, text="🟢 Connected", 
            bootstyle="success", font=("Segoe UI", 8)
        )
        self.connection_status.pack(side=LEFT)

    # --- Utility Methods ---
    def log(self, message):
        """Add message to activity log"""
        timestamp = datetime.now().strftime("%H:%M:%S")
        formatted_message = f"[{timestamp}] {message}\n"
        self.log_text.insert(END, formatted_message)
        self.log_text.see(END)
        
        # Also add to monitor if it's a system message
        if any(keyword in message.lower() for keyword in ['system', 'monitor', 'scan', 'threat']):
            self.monitor_text.insert(END, formatted_message)
            self.monitor_text.see(END)

    def set_status(self, text, style="info"):
        """Update main status label"""
        self.status_label.config(text=text, bootstyle=style)

    def start_uptime_counter(self):
        """Start the uptime counter"""
        def update_uptime():
            while True:
                uptime = int(time.time() - self.start_time)
                hours = uptime // 3600
                minutes = (uptime % 3600) // 60
                seconds = uptime % 60
                
                uptime_str = f"System Uptime: {hours:02d}:{minutes:02d}:{seconds:02d}"
                self.root.after(0, lambda: self.uptime_label.config(text=uptime_str))
                
                time.sleep(1)
        
        threading.Thread(target=update_uptime, daemon=True).start()

    # --- Navigation Methods ---
    def show_dashboard(self):
        """Show dashboard view"""
        self.log("📊 Switched to Dashboard view.")
        self.highlight_nav_button("Dashboard")

    def show_files(self):
        """Show protected files view"""
        self.log("📁 Opened Protected Files view.")
        self.highlight_nav_button("Protected Files")
        
        # Show file list in a popup for demo
        if self.protected_files:
            files_list = "\n".join([f"• {os.path.basename(f)}" for f in self.protected_files])
            Messagebox.show_info(f"Protected Files ({len(self.protected_files)}):\n\n{files_list}", "Protected Files")
        else:
            Messagebox.show_info("No files are currently protected.\n\nUse 'Quick Protect' or 'Add Files' to start protecting your important files.", "Protected Files")

    def show_threats(self):
        """Show threat monitor view"""
        self.log("🚨 Viewing Threat Monitor.")
        self.highlight_nav_button("Threat Monitor")
        
        # Demo threat information
        threat_info = f"""Threat Detection Status:
        
🔍 Last Scan: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
🚨 Threats Detected: {self.threats_detected}
🛡️ Protection Level: Maximum
📊 System Health: Excellent

Recent Activity:
• File integrity checks: ✅ Passed
• Permission monitoring: ✅ Active  
• Network security: ✅ Secure
• Real-time scanning: {'✅ Active' if self.monitoring_active else '⏸️ Standby'}"""
        
        Messagebox.show_info(threat_info, "Threat Monitor")

    def show_settings(self):
        """Show settings view"""
        self.log("⚙️ Opened Settings panel.")
        self.highlight_nav_button("Settings")
        
        # Demo settings dialog
        settings_info = """DataGuardian Settings:

🔒 Security Level: Maximum
🔄 Auto-scan Interval: 30 minutes  
📊 Log Retention: 30 days
🚨 Alert Notifications: Enabled
🌐 Cloud Backup: Disabled
🔐 Encryption: AES-256

Click 'Advanced Settings' for more options."""
        
        result = Messagebox.show_question(settings_info + "\n\nOpen Advanced Settings?", "Settings")
        if result == "Yes":
            self.log("🔧 Advanced settings would open here...")

    def highlight_nav_button(self, button_name):
        """Highlight the active navigation button"""
        # Reset all buttons
        for name, btn in self.nav_buttons.items():
            if name == button_name:
                btn.configure(bootstyle="primary")
            else:
                original_style = {
                    "Dashboard": "primary-outline",
                    "Protected Files": "secondary-outline", 
                    "Threat Monitor": "warning-outline",
                    "Settings": "info-outline"
                }
                btn.configure(bootstyle=original_style.get(name, "secondary-outline"))

    # --- Action Methods ---
    def quick_protect(self):
        """Quick protect files"""
        files = filedialog.askopenfilenames(
            title="Select Files to Protect",
            filetypes=[("All Files", "*.*"), ("Documents", "*.pdf;*.doc;*.docx"), ("Images", "*.jpg;*.png;*.gif")]
        )
        
        if files:
            for file_path in files:
                if file_path not in self.protected_files:
                    self.protected_files.append(file_path)
                    self.log(f"🔒 Protected: {os.path.basename(file_path)}")
            
            self.update_protection_count()
            self.set_status(f"🔒 PROTECTED - {len(self.protected_files)} files secured", "success")
            
            # Simulate protection process
            self.progress.configure(mode='indeterminate')
            self.progress.start()
            self.root.after(2000, self.progress.stop)

    def add_files(self):
        """Add files to protection"""
        self.quick_protect()

    def scan_system(self):
        """Perform system scan"""
        self.log("🔍 Starting comprehensive system scan...")
        self.set_status("🔍 SCANNING - System security check in progress", "warning")
        
        # Simulate scan process
        self.progress.configure(mode='determinate', maximum=100)
        
        def scan_progress():
            for i in range(0, 101, 5):
                self.root.after(i * 20, lambda p=i: self.progress.configure(value=p))
            
            self.root.after(2100, lambda: [
                self.log("✅ System scan completed - No threats detected"),
                self.set_status("🟢 SECURE - System scan completed successfully", "success"),
                self.progress.configure(value=0)
            ])
        
        scan_progress()

    def scan_threats(self):
        """Scan for threats"""
        self.log("🚨 Scanning for potential threats...")
        
        # Simulate threat scan
        self.root.after(1500, lambda: [
            self.log("✅ Threat scan completed - System is secure"),
            Messagebox.show_info("Threat scan completed successfully!\n\n✅ No threats detected\n🛡️ All protected files are secure", "Scan Results")
        ])

    def toggle_monitoring(self):
        """Toggle real-time monitoring"""
        self.monitoring_active = not self.monitoring_active
        
        if self.monitoring_active:
            self.log("🟢 Real-time monitoring activated")
            self.monitoring_label.config(text="Status: Active Monitoring", bootstyle="success")
            self.set_status("🟢 MONITORING - Real-time protection active", "success")
        else:
            self.log("🟡 Real-time monitoring deactivated")
            self.monitoring_label.config(text="Status: Standby", bootstyle="secondary")
            self.set_status("🟡 STANDBY - Click ⚡ to activate monitoring", "warning")

    def refresh_status(self):
        """Refresh system status"""
        self.log("🔄 Refreshing system status...")
        
        # Simulate refresh
        self.root.after(500, lambda: [
            self.log("✅ Status refresh completed"),
            self.update_protection_count()
        ])

    def update_protection_count(self):
        """Update protection count display"""
        count = len(self.protected_files)
        self.protected_count_label.config(text=f"Protected Files: {count}")

    def safe_exit(self):
        """Safely exit the application"""
        result = Messagebox.show_question(
            "Are you sure you want to exit DataGuardian?\n\n⚠️ Real-time protection will be disabled.",
            "Confirm Exit"
        )
        
        if result == "Yes":
            self.log("👋 DataGuardian shutting down safely...")
            self.root.after(1000, self.root.quit)

# Run app directly (for testing UI only)
if __name__ == "__main__":
    app = DataGuardianFinal()
