"""
DataGuardian - Clean Modern UI Implementation
Responsive layout with proper alignment and intuitive design
"""

import ttkbootstrap as ttk
from ttkbootstrap.constants import *
import tkinter as tk
from tkinter import messagebox, filedialog, simpledialog
from datetime import datetime
import secrets
import os


class DataGuardianUI:
    def __init__(self):
        # Window & Style
        self.theme_name = "darkly"
        self.style = ttk.Style(theme=self.theme_name)

        self.root = ttk.Window(
            title="DataGuardian - Advanced Protection Suite",
            themename=self.theme_name
        )
        self.root.geometry("1200x760")
        self.root.resizable(True, True)
        self.root.option_add("*Font", "Segoe UI 10")

        # Data State
        self.protected_files = []
        self.emergency_codes = []
        self.ai_model_trained = False
        self.monitoring_active = False
        self.startup_verification_enabled = False

        # Layout
        self.setup_layout()
        self.build_sidebar()
        self.show_dashboard()
        self.root.mainloop()

    def setup_layout(self):
        """Setup main layout structure"""
        # Sidebar
        self.sidebar = ttk.Frame(self.root, width=220)
        self.sidebar.pack(side=LEFT, fill=Y)
        self.sidebar.pack_propagate(False)
        
        # Main content area
        self.main = ttk.Frame(self.root, padding=20)
        self.main.pack(side=RIGHT, fill=BOTH, expand=YES)
        
        # Status bar
        self.status_bar = ttk.Frame(self.root)
        self.status_bar.pack(side=BOTTOM, fill=X)
        
        self.status_label = tk.Label(
            self.status_bar,
            text="SECURE - System Operational",
            bg="#2b2b2b",
            fg="#ffffff"
        )
        self.status_label.pack(side=LEFT, padx=15, pady=6)
        
        self.clock_label = tk.Label(self.status_bar, text="", bg="#2b2b2b", fg="#ffffff")
        self.clock_label.pack(side=RIGHT, padx=15)
        self.update_clock()

    def build_sidebar(self):
        """Build navigation sidebar"""
        # Header
        header_frame = ttk.Frame(self.sidebar)
        header_frame.pack(fill=X, pady=(25, 20))
        
        ttk.Label(
            header_frame, 
            text="DataGuardian", 
            font=("Segoe UI", 16, "bold")
        ).pack()
        
        ttk.Label(
            header_frame, 
            text="Secure • Detect • Control",
            font=("Segoe UI", 9), 
            foreground="#9aa0ac"
        ).pack(pady=(5, 0))

        # Navigation buttons
        nav_frame = ttk.Frame(self.sidebar)
        nav_frame.pack(fill=X, padx=12)
        
        nav_items = [
            ("Dashboard", self.show_dashboard, "primary"),
            ("Protected Files", self.show_protected_files, "secondary"),
            ("Encryption", self.show_encryption, "info"),
            ("Anchoring", self.show_anchoring, "warning"),
            ("AI Threat Detector", self.show_ai_detector, "success"),
            ("Startup Verification", self.show_startup_verification, "info"),
            ("Remote Management", self.show_remote_management, "secondary"),
            ("Monitoring", self.show_monitoring, "warning"),
            ("Settings", self.show_settings, "secondary"),
            ("Panic", self.show_panic_panel, "danger"),
            ("Exit", self.root.quit, "danger"),
        ]
        
        for label, cmd, style in nav_items:
            btn = ttk.Button(
                nav_frame, 
                text=label, 
                command=cmd,
                bootstyle=f"{style}-outline", 
                width=22
            )
            btn.pack(pady=3, fill=X)

    def show_dashboard(self):
        """Dashboard view with overview cards"""
        self.clear_main()
        
        # Header
        ttk.Label(
            self.main, 
            text="Security Overview", 
            font=("Segoe UI", 18, "bold")
        ).pack(anchor=W, pady=(0, 20))

        # Status cards
        cards_frame = ttk.Frame(self.main)
        cards_frame.pack(fill=X, pady=(0, 20))

        self.card_protected = self.make_card(cards_frame, "Protected Files", str(len(self.protected_files)))
        self.card_threats = self.make_card(cards_frame, "Active Threats", "0")
        self.card_network = self.make_card(cards_frame, "Network Status", "Secure")
        self.card_activity = self.make_card(cards_frame, "System Load", "Normal")

        # Quick actions
        actions_frame = ttk.LabelFrame(self.main, text="Quick Actions", padding=15)
        actions_frame.pack(fill=X, pady=(0, 20))
        
        btn_frame = ttk.Frame(actions_frame)
        btn_frame.pack(fill=X)
        
        ttk.Button(
            btn_frame, text="Add Protected File", bootstyle="primary",
            command=self.add_protected_file
        ).pack(side=LEFT, padx=(0, 10))
        
        ttk.Button(
            btn_frame, text="Quick System Scan", bootstyle="info",
            command=self.stub_quick_scan
        ).pack(side=LEFT, padx=(0, 10))
        
        ttk.Button(
            btn_frame, text="Train AI Model", bootstyle="warning",
            command=self.stub_train_model
        ).pack(side=LEFT, padx=(0, 10))
        
        ttk.Button(
            btn_frame, text="Generate Emergency Codes",
            bootstyle="danger", command=self.generate_emergency_codes
        ).pack(side=LEFT)

        self.build_log_panel()

    def make_card(self, parent, title, value):
        """Create status card"""
        frame = ttk.LabelFrame(parent, text=title, padding=15)
        frame.pack(side=LEFT, expand=YES, fill=BOTH, padx=(0, 10))
        
        lbl = ttk.Label(frame, text=value, font=("Segoe UI", 24, "bold"))
        lbl.pack()
        return lbl

    def show_protected_files(self):
        """Protected files management view"""
        self.clear_main()
        
        ttk.Label(
            self.main, 
            text="Protected Files Management", 
            font=("Segoe UI", 18, "bold")
        ).pack(anchor=W, pady=(0, 20))

        # Files table
        table_frame = ttk.LabelFrame(self.main, text="Protected Files List", padding=10)
        table_frame.pack(fill=BOTH, expand=YES, pady=(0, 15))

        cols = ("Name", "Path", "Anchored", "Status")
        self.files_tree = ttk.Treeview(table_frame, columns=cols, show="headings", height=12)
        
        for c in cols:
            self.files_tree.heading(c, text=c)
            self.files_tree.column(c, width=220 if c != "Path" else 440)
        
        self.files_tree.pack(side=LEFT, fill=BOTH, expand=YES)
        
        scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=self.files_tree.yview)
        scrollbar.pack(side=RIGHT, fill=Y)
        self.files_tree.configure(yscrollcommand=scrollbar.set)

        # Action buttons
        btn_frame = ttk.Frame(self.main)
        btn_frame.pack(fill=X)
        
        ttk.Button(btn_frame, text="Add File", bootstyle="primary", command=self.add_protected_file).pack(side=LEFT, padx=(0, 10))
        ttk.Button(btn_frame, text="Remove Selected", bootstyle="danger", command=self.remove_selected_file).pack(side=LEFT, padx=(0, 10))
        ttk.Button(btn_frame, text="Encrypt Selected", bootstyle="warning", command=self.stub_encrypt_selected).pack(side=LEFT, padx=(0, 10))
        ttk.Button(btn_frame, text="Anchor Selected", bootstyle="info", command=self.stub_anchor_selected).pack(side=LEFT)

        self.refresh_files_tree()

    def show_encryption(self):
        """Encryption management view"""
        self.clear_main()
        
        ttk.Label(self.main, text="File Encryption", font=("Segoe UI", 18, "bold")).pack(anchor=W, pady=(0, 20))
        
        # Encryption settings
        settings_frame = ttk.LabelFrame(self.main, text="Encryption Settings", padding=15)
        settings_frame.pack(fill=X, pady=(0, 20))
        
        ttk.Label(settings_frame, text="Algorithm: AES-256", font=("Segoe UI", 11)).pack(anchor=W)
        ttk.Label(settings_frame, text="Key Derivation: Argon2 (recommended)", font=("Segoe UI", 11)).pack(anchor=W, pady=(5, 0))
        
        # Action buttons
        actions_frame = ttk.LabelFrame(self.main, text="Encryption Actions", padding=15)
        actions_frame.pack(fill=X)
        
        btn_frame = ttk.Frame(actions_frame)
        btn_frame.pack(fill=X)
        
        ttk.Button(btn_frame, text="Encrypt All Protected Files", bootstyle="warning", command=self.stub_encrypt_all).pack(side=LEFT, padx=(0, 10))
        ttk.Button(btn_frame, text="Decrypt Selected Files", bootstyle="primary", command=self.stub_decrypt_selected).pack(side=LEFT)

    def show_anchoring(self):
        """File anchoring view"""
        self.clear_main()
        
        ttk.Label(self.main, text="File Anchoring & Tamper Protection", font=("Segoe UI", 18, "bold")).pack(anchor=W, pady=(0, 20))
        
        # Info
        info_frame = ttk.LabelFrame(self.main, text="About Anchoring", padding=15)
        info_frame.pack(fill=X, pady=(0, 20))
        
        ttk.Label(
            info_frame, 
            text="Anchoring prevents files from being moved or copied by monitoring file locations and automatically restoring them.",
            font=("Segoe UI", 11),
            wraplength=800
        ).pack(anchor=W)
        
        # Actions
        actions_frame = ttk.LabelFrame(self.main, text="Anchoring Actions", padding=15)
        actions_frame.pack(fill=X)
        
        btn_frame = ttk.Frame(actions_frame)
        btn_frame.pack(fill=X)
        
        ttk.Button(btn_frame, text="Apply Anchoring to Selected", bootstyle="info", command=self.stub_anchor_selected).pack(side=LEFT, padx=(0, 10))
        ttk.Button(btn_frame, text="Remove Anchoring", bootstyle="danger", command=self.stub_remove_anchor).pack(side=LEFT)

    def show_ai_detector(self):
        """AI threat detector view"""
        self.clear_main()
        
        ttk.Label(self.main, text="AI Threat Detector", font=("Segoe UI", 18, "bold")).pack(anchor=W, pady=(0, 20))
        
        # Status
        status_frame = ttk.LabelFrame(self.main, text="AI Model Status", padding=15)
        status_frame.pack(fill=X, pady=(0, 20))
        
        self.ai_status_lbl = ttk.Label(
            status_frame, 
            text=f"Model Status: {'Trained' if self.ai_model_trained else 'Not Trained'}", 
            font=("Segoe UI", 12, "bold")
        )
        self.ai_status_lbl.pack(anchor=W)
        
        # Actions
        actions_frame = ttk.LabelFrame(self.main, text="AI Model Actions", padding=15)
        actions_frame.pack(fill=X)
        
        btn_frame = ttk.Frame(actions_frame)
        btn_frame.pack(fill=X)
        
        ttk.Button(btn_frame, text="Train Model", bootstyle="warning", command=self.stub_train_model).pack(side=LEFT, padx=(0, 10))
        ttk.Button(btn_frame, text="Save Model", bootstyle="info", command=self.stub_save_model).pack(side=LEFT, padx=(0, 10))
        ttk.Button(btn_frame, text="Load Model", bootstyle="primary", command=self.stub_load_model).pack(side=LEFT)

    def show_startup_verification(self):
        """Startup verification view"""
        self.clear_main()
        
        ttk.Label(self.main, text="Startup Verification (OTP)", font=("Segoe UI", 18, "bold")).pack(anchor=W, pady=(0, 20))
        
        # Settings
        settings_frame = ttk.LabelFrame(self.main, text="OTP Settings", padding=15)
        settings_frame.pack(fill=X, pady=(0, 20))
        
        self.sv_var = tk.BooleanVar(value=self.startup_verification_enabled)
        ttk.Checkbutton(
            settings_frame, 
            text="Enable Startup OTP Verification",
            bootstyle="success-round-toggle", 
            variable=self.sv_var,
            command=self._toggle_sv_var
        ).pack(anchor=W)
        
        # Actions
        actions_frame = ttk.LabelFrame(self.main, text="OTP Actions", padding=15)
        actions_frame.pack(fill=X)
        
        btn_frame = ttk.Frame(actions_frame)
        btn_frame.pack(fill=X)
        
        ttk.Button(btn_frame, text="Configure OTP Settings", bootstyle="info", command=self.stub_configure_otp).pack(side=LEFT, padx=(0, 10))
        ttk.Button(btn_frame, text="Send Test OTP", bootstyle="primary", command=self.stub_send_otp).pack(side=LEFT)

    def show_remote_management(self):
        """Remote management view"""
        self.clear_main()
        
        ttk.Label(self.main, text="Remote Management", font=("Segoe UI", 18, "bold")).pack(anchor=W, pady=(0, 20))
        
        # Actions
        actions_frame = ttk.LabelFrame(self.main, text="Remote Control Actions", padding=15)
        actions_frame.pack(fill=X)
        
        btn_frame = ttk.Frame(actions_frame)
        btn_frame.pack(fill=X)
        
        ttk.Button(btn_frame, text="Enable Remote Access", bootstyle="primary", command=self.stub_enable_remote).pack(side=LEFT, padx=(0, 10))
        ttk.Button(btn_frame, text="Connect to Server", bootstyle="info", command=self.stub_connect_remote).pack(side=LEFT, padx=(0, 10))
        ttk.Button(btn_frame, text="Send Heartbeat", bootstyle="secondary", command=self.stub_send_heartbeat).pack(side=LEFT)

    def show_monitoring(self):
        """System monitoring view"""
        self.clear_main()
        
        ttk.Label(self.main, text="System Monitoring & Sensors", font=("Segoe UI", 18, "bold")).pack(anchor=W, pady=(0, 20))
        
        # Monitoring options
        options_frame = ttk.LabelFrame(self.main, text="Monitoring Options", padding=15)
        options_frame.pack(fill=X, pady=(0, 20))
        
        self.mon_file_var = tk.BooleanVar(value=True)
        self.mon_net_var = tk.BooleanVar(value=True)
        self.mon_proc_var = tk.BooleanVar(value=True)
        
        ttk.Checkbutton(options_frame, text="File System Monitoring", variable=self.mon_file_var, bootstyle="success-round-toggle").pack(anchor=W, pady=2)
        ttk.Checkbutton(options_frame, text="Network Activity Monitoring", variable=self.mon_net_var, bootstyle="info-round-toggle").pack(anchor=W, pady=2)
        ttk.Checkbutton(options_frame, text="Process Monitoring", variable=self.mon_proc_var, bootstyle="warning-round-toggle").pack(anchor=W, pady=2)
        
        # Control
        control_frame = ttk.LabelFrame(self.main, text="Monitoring Control", padding=15)
        control_frame.pack(fill=X)
        
        status_text = "Active" if self.monitoring_active else "Inactive"
        status_style = "success" if self.monitoring_active else "secondary"
        
        ttk.Label(control_frame, text=f"Status: {status_text}", font=("Segoe UI", 11, "bold")).pack(anchor=W, pady=(0, 10))
        ttk.Button(control_frame, text="Start/Stop Monitoring", bootstyle="primary", command=self.toggle_monitoring).pack()

    def show_settings(self):
        """Settings view with theme switching"""
        self.clear_main()
        
        ttk.Label(self.main, text="Application Settings", font=("Segoe UI", 18, "bold")).pack(anchor=W, pady=(0, 20))
        
        # Theme settings
        theme_frame = ttk.LabelFrame(self.main, text="Appearance Theme", padding=15)
        theme_frame.pack(fill=X, pady=(0, 20))
        
        ttk.Label(theme_frame, text="Select Theme:", font=("Segoe UI", 11)).pack(anchor=W, pady=(0, 10))
        
        themes = ["darkly", "superhero", "solar", "flatly", "cyborg", "cosmo", "journal", "minty"]
        
        # Create theme buttons in rows
        for i in range(0, len(themes), 4):
            row_frame = ttk.Frame(theme_frame)
            row_frame.pack(fill=X, pady=2)
            
            for j in range(4):
                if i + j < len(themes):
                    theme = themes[i + j]
                    ttk.Button(
                        row_frame, 
                        text=theme.capitalize(), 
                        bootstyle="secondary",
                        command=lambda t=theme: self.change_theme(t)
                    ).pack(side=LEFT, padx=(0, 10))

    def show_panic_panel(self):
        """Emergency panic panel"""
        self.clear_main()
        
        ttk.Label(self.main, text="Emergency Panic Panel", font=("Segoe UI", 18, "bold")).pack(anchor=W, pady=(0, 20))
        
        # Warning
        warning_frame = ttk.LabelFrame(self.main, text="WARNING", bootstyle="danger", padding=15)
        warning_frame.pack(fill=X, pady=(0, 20))
        
        ttk.Label(
            warning_frame, 
            text="Emergency functions will immediately secure all protected files and activate maximum security protocols.",
            font=("Segoe UI", 11),
            wraplength=800
        ).pack(anchor=W)
        
        # Actions
        actions_frame = ttk.LabelFrame(self.main, text="Emergency Actions", padding=15)
        actions_frame.pack(fill=X)
        
        btn_frame = ttk.Frame(actions_frame)
        btn_frame.pack(fill=X)
        
        ttk.Button(btn_frame, text="Trigger Panic Mode", bootstyle="danger", command=self.stub_trigger_panic).pack(side=LEFT, padx=(0, 10))
        ttk.Button(btn_frame, text="Generate Emergency Codes", bootstyle="primary", command=self.generate_emergency_codes).pack(side=LEFT, padx=(0, 10))
        ttk.Button(btn_frame, text="Use Emergency Code", bootstyle="warning", command=self.use_emergency_code).pack(side=LEFT)

    def build_log_panel(self):
        """Build activity log panel"""
        if hasattr(self, 'log_box') and self.log_box is not None:
            return
            
        log_frame = ttk.LabelFrame(self.main, text="Activity Log", padding=10)
        log_frame.pack(fill=BOTH, expand=YES)
        
        self.log_box = tk.Text(
            log_frame, 
            wrap="word", 
            height=8, 
            bg="#2b2b2b",
            fg="#ffffff", 
            relief="flat", 
            font=("Consolas", 9)
        )
        self.log_box.pack(fill=BOTH, expand=YES)

    # Backend Logic Implementation
    def add_protected_file(self):
        """Add file to protection"""
        path = filedialog.askopenfilename(title="Select file to protect")
        if path:
            name = os.path.basename(path)
            self.protected_files.append({'name': name, 'path': path, 'anchored': False, 'status': 'Protected'})
            self.refresh_files_tree()
            if hasattr(self, 'card_protected'):
                self.card_protected.config(text=str(len(self.protected_files)))
            self.log(f"Added protected file: {name}")

    def remove_selected_file(self):
        """Remove selected file from protection"""
        if not hasattr(self, 'files_tree'):
            return
        sel = self.files_tree.selection()
        if not sel:
            self.log("Remove file: no selection")
            return
        item = self.files_tree.item(sel[0])['values'][0]
        self.protected_files = [f for f in self.protected_files if f['name'] != item]
        self.refresh_files_tree()
        if hasattr(self, 'card_protected'):
            self.card_protected.config(text=str(len(self.protected_files)))
        self.log(f"Removed file: {item}")

    def refresh_files_tree(self):
        """Refresh files tree display"""
        if not hasattr(self, 'files_tree'):
            return
        for i in self.files_tree.get_children():
            self.files_tree.delete(i)
        for f in self.protected_files:
            anchored = "Yes" if f.get('anchored', False) else "No"
            status = f.get('status', 'Protected')
            self.files_tree.insert('', tk.END, values=(f['name'], f['path'], anchored, status))

    def generate_emergency_codes(self):
        """Generate emergency access codes"""
        self.emergency_codes = [
            '-'.join([secrets.token_hex(2).upper() for _ in range(4)]) for _ in range(5)
        ]
        self.log("Emergency codes generated.")
        messagebox.showinfo("Emergency Codes", "\n".join(self.emergency_codes))

    def use_emergency_code(self):
        """Use emergency code for access"""
        code = simpledialog.askstring("Emergency Code", "Enter emergency code:")
        if code and code in self.emergency_codes:
            self.emergency_codes.remove(code)
            self.log("Emergency code used and consumed.")
            messagebox.showinfo("Emergency Access", "Code accepted. Emergency unlock performed.")
        else:
            messagebox.showerror("Invalid Code", "Invalid or missing emergency code.")

    def change_theme(self, new_theme):
        """Change application theme"""
        try:
            self.style.theme_use(new_theme)
            self.theme_name = new_theme
            self.log(f"Theme changed to {new_theme.capitalize()}")
        except Exception as e:
            self.log(f"Theme change failed: {e}")

    def toggle_monitoring(self):
        """Toggle system monitoring"""
        self.monitoring_active = not self.monitoring_active
        state = "started" if self.monitoring_active else "stopped"
        if hasattr(self, 'card_activity'):
            self.card_activity.config(text="Active" if self.monitoring_active else "Normal")
        self.log(f"System monitoring {state}.")

    def _toggle_sv_var(self):
        """Toggle startup verification"""
        self.startup_verification_enabled = bool(self.sv_var.get())
        self.log(f"Startup verification set to {self.startup_verification_enabled}")

    # Stub methods for backend simulation
    def stub_quick_scan(self):
        self.log("Quick system scan executed. No threats detected.")

    def stub_encrypt_all(self):
        self.log("All protected files encrypted successfully.")

    def stub_encrypt_selected(self):
        if hasattr(self, 'files_tree') and self.files_tree.selection():
            item = self.files_tree.item(self.files_tree.selection()[0])['values'][0]
            self.log(f"Encrypting file: {item}")
        else:
            self.log("Encrypt selected: no file selected")

    def stub_decrypt_selected(self):
        self.log("Selected files decrypted successfully.")

    def stub_anchor_selected(self):
        if hasattr(self, 'files_tree') and self.files_tree.selection():
            item = self.files_tree.item(self.files_tree.selection()[0])['values'][0]
            for f in self.protected_files:
                if f['name'] == item:
                    f['anchored'] = True
            self.refresh_files_tree()
            self.log(f"File anchored: {item}")
        else:
            self.log("Anchor selected: no file selected")

    def stub_remove_anchor(self):
        if hasattr(self, 'files_tree') and self.files_tree.selection():
            item = self.files_tree.item(self.files_tree.selection()[0])['values'][0]
            for f in self.protected_files:
                if f['name'] == item:
                    f['anchored'] = False
            self.refresh_files_tree()
            self.log(f"Anchor removed: {item}")
        else:
            self.log("Remove anchor: no file selected")

    def stub_train_model(self):
        self.ai_model_trained = True
        if hasattr(self, 'ai_status_lbl'):
            self.ai_status_lbl.config(text="Model Status: Trained")
        self.log("AI threat detection model trained successfully.")

    def stub_save_model(self):
        self.log("AI model saved to disk.")

    def stub_load_model(self):
        self.ai_model_trained = True
        self.log("AI model loaded from disk.")

    def stub_configure_otp(self):
        self.log("OTP configuration panel opened.")

    def stub_send_otp(self):
        self.log("Test OTP sent to configured email address.")

    def stub_enable_remote(self):
        self.log("Remote management access enabled.")

    def stub_connect_remote(self):
        self.log("Connected to remote management server.")

    def stub_send_heartbeat(self):
        self.log("Heartbeat signal sent to remote server.")

    def stub_trigger_panic(self):
        self.log("PANIC MODE ACTIVATED - All security protocols engaged!")
        messagebox.showwarning("PANIC MODE", "Emergency security protocols activated!")

    # Utility methods
    def log(self, text):
        """Add message to activity log"""
        ts = datetime.now().strftime("%H:%M:%S")
        if hasattr(self, 'log_box') and self.log_box is not None:
            self.log_box.insert(tk.END, f"[{ts}] {text}\n")
            self.log_box.see(tk.END)

    def update_clock(self):
        """Update status bar clock"""
        self.clock_label.config(text=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        self.root.after(1000, self.update_clock)

    def clear_main(self):
        """Clear main content area"""
        for widget in self.main.winfo_children():
            widget.destroy()


if __name__ == "__main__":
    DataGuardianUI()
