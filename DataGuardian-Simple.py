import ttkbootstrap as ttk
from ttkbootstrap.constants import *
import tkinter as tk
from tkinter import simpledialog, filedialog, messagebox
from datetime import datetime
import secrets
import os

class DataGuardianUI:
    def __init__(self):
        # Window
        self.root = ttk.Window(title="DataGuardian", themename="darkly")
        self.root.geometry("1200x760")
        
        # State
        self.protected_files = []
        self.emergency_codes = []
        self.ai_model_trained = False
        self.startup_verification_enabled = False
        self.remote_enabled = False
        self.monitoring_active = False

        # Layout
        self.setup_layout()
        self.build_sidebar()
        self.build_dashboard()
        self.build_log_panel()
        
        # Start
        self.root.mainloop()

    def setup_layout(self):
        # Layout frames
        self.sidebar = ttk.Frame(self.root, width=220)
        self.sidebar.pack(side=LEFT, fill=Y)
        self.sidebar.pack_propagate(False)
        
        self.main = ttk.Frame(self.root, padding=14)
        self.main.pack(side=RIGHT, fill=BOTH, expand=YES)

        # Status bar
        self.status_bar = ttk.Frame(self.root)
        self.status_bar.pack(side=BOTTOM, fill=X)
        
        self.status_label = ttk.Label(self.status_bar, text="SECURE - UI Demo")
        self.status_label.pack(side=LEFT, padx=10, pady=6)
        
        self.clock_label = ttk.Label(self.status_bar, text="")
        self.clock_label.pack(side=RIGHT, padx=10)
        self.update_clock()

    def build_sidebar(self):
        ttk.Label(self.sidebar, text="DataGuardian", font=("Arial", 16, "bold")).pack(pady=20)
        ttk.Label(self.sidebar, text="Secure - Detect - Control").pack(pady=(0, 20))

        nav_buttons = [
            ("Dashboard", self.show_dashboard),
            ("Protected Files", self.show_protected_files),
            ("Encryption", self.show_encryption),
            ("Anchoring", self.show_anchoring),
            ("AI Threat Detector", self.show_ai_detector),
            ("Startup Verification", self.show_startup_verification),
            ("Remote Management", self.show_remote_management),
            ("Monitoring", self.show_monitoring),
            ("Settings", self.show_settings),
            ("Panic", self.show_panic_panel),
            ("Exit", self.root.quit)
        ]
        
        for text, command in nav_buttons:
            style = "danger" if text in ["Panic", "Exit"] else "secondary"
            ttk.Button(self.sidebar, text=text, command=command, 
                      bootstyle=f"{style}-outline", width=20).pack(pady=3, padx=10)

    def build_dashboard(self):
        self.clear_main()
        ttk.Label(self.main, text="Security Overview", font=("Arial", 16, "bold")).pack(anchor=W, pady=(0,10))

        # Cards frame
        cards = ttk.Frame(self.main)
        cards.pack(fill=X, pady=10)

        self.card_protected = self.make_card(cards, "Protected Files", "0")
        self.card_threats = self.make_card(cards, "Active Threats", "0")
        self.card_network = self.make_card(cards, "Network Status", "Secure")
        self.card_activity = self.make_card(cards, "System Load", "Normal")

        # Action buttons
        actions = ttk.Frame(self.main)
        actions.pack(fill=X, pady=10)
        
        ttk.Button(actions, text="Add Protected File", bootstyle="primary", 
                  command=self.add_protected_file).pack(side=LEFT, padx=5)
        ttk.Button(actions, text="Run Quick Scan", bootstyle="info", 
                  command=self.stub_quick_scan).pack(side=LEFT, padx=5)
        ttk.Button(actions, text="Train AI Model", bootstyle="warning", 
                  command=self.stub_train_model).pack(side=LEFT, padx=5)
        ttk.Button(actions, text="Generate Emergency Codes", bootstyle="danger", 
                  command=self.generate_emergency_codes).pack(side=LEFT, padx=5)

    def make_card(self, parent, title, value):
        frame = ttk.LabelFrame(parent, text=title, padding=10)
        frame.pack(side=LEFT, expand=YES, fill=BOTH, padx=5)
        
        lbl = ttk.Label(frame, text=value, font=("Arial", 18, "bold"))
        lbl.pack()
        return lbl

    def build_log_panel(self):
        ttk.Separator(self.main, orient="horizontal").pack(fill=X, pady=10)
        ttk.Label(self.main, text="Activity Log", font=("Arial", 12, "bold")).pack(anchor=W)
        
        self.log_box = tk.Text(self.main, wrap="word", height=8, 
                              bg="#2b2b2b", fg="#ffffff", font=("Consolas", 9))
        self.log_box.pack(fill=BOTH, expand=YES, pady=5)

    def show_dashboard(self):
        self.build_dashboard()
        self.log("Switched to Dashboard")

    def show_protected_files(self):
        self.clear_main()
        ttk.Label(self.main, text="Protected Files", font=("Arial", 14, "bold")).pack(anchor=W, pady=10)
        
        # Treeview for files
        frame = ttk.Frame(self.main)
        frame.pack(fill=BOTH, expand=YES)
        
        cols = ("Name", "Path", "Anchored", "Status")
        self.files_tree = ttk.Treeview(frame, columns=cols, show="headings", height=10)
        
        for col in cols:
            self.files_tree.heading(col, text=col)
            self.files_tree.column(col, width=200 if col != "Path" else 400)
        
        self.files_tree.pack(side=LEFT, fill=BOTH, expand=YES)
        
        scrollbar = ttk.Scrollbar(frame, orient="vertical", command=self.files_tree.yview)
        scrollbar.pack(side=RIGHT, fill=Y)
        self.files_tree.configure(yscrollcommand=scrollbar.set)
        
        # Buttons
        btn_frame = ttk.Frame(self.main)
        btn_frame.pack(fill=X, pady=10)
        
        ttk.Button(btn_frame, text="Add", bootstyle="primary", 
                  command=self.add_protected_file).pack(side=LEFT, padx=5)
        ttk.Button(btn_frame, text="Remove", bootstyle="danger", 
                  command=self.remove_selected_file).pack(side=LEFT, padx=5)
        ttk.Button(btn_frame, text="Encrypt Selected", bootstyle="warning", 
                  command=self.stub_encrypt_selected).pack(side=LEFT, padx=5)
        ttk.Button(btn_frame, text="Anchor Selected", bootstyle="info", 
                  command=self.stub_anchor_selected).pack(side=LEFT, padx=5)
        
        self.refresh_files_tree()
        self.log("Opened Protected Files view")

    def show_encryption(self):
        self.clear_main()
        ttk.Label(self.main, text="Encryption", font=("Arial", 14, "bold")).pack(anchor=W, pady=10)
        
        info_frame = ttk.LabelFrame(self.main, text="Encryption Settings", padding=10)
        info_frame.pack(fill=X, pady=10)
        
        ttk.Label(info_frame, text="Algorithm: AES-256").pack(anchor=W)
        ttk.Label(info_frame, text="Key Derivation: Argon2").pack(anchor=W, pady=5)
        
        btn_frame = ttk.Frame(info_frame)
        btn_frame.pack(fill=X, pady=10)
        
        ttk.Button(btn_frame, text="Encrypt All Protected Files", bootstyle="warning", 
                  command=self.stub_encrypt_all).pack(side=LEFT, padx=5)
        ttk.Button(btn_frame, text="Decrypt Selected", bootstyle="primary", 
                  command=self.stub_decrypt_selected).pack(side=LEFT, padx=5)
        
        self.log("Opened Encryption panel")

    def show_anchoring(self):
        self.clear_main()
        ttk.Label(self.main, text="Anchoring & Tamper Protection", font=("Arial", 14, "bold")).pack(anchor=W, pady=10)
        
        info_frame = ttk.LabelFrame(self.main, text="Anchoring Information", padding=10)
        info_frame.pack(fill=X, pady=10)
        
        ttk.Label(info_frame, text="Anchoring prevents files from being moved or copied by monitoring file locations.").pack(anchor=W)
        
        btn_frame = ttk.Frame(info_frame)
        btn_frame.pack(fill=X, pady=10)
        
        ttk.Button(btn_frame, text="Apply Anchoring", bootstyle="info", 
                  command=self.stub_anchor_selected).pack(side=LEFT, padx=5)
        ttk.Button(btn_frame, text="Remove Anchoring", bootstyle="danger", 
                  command=self.stub_remove_anchor).pack(side=LEFT, padx=5)
        ttk.Button(btn_frame, text="Scan for Moved Files", bootstyle="primary", 
                  command=self.stub_scan_moved).pack(side=LEFT, padx=5)
        
        self.log("Opened Anchoring panel")

    def show_ai_detector(self):
        self.clear_main()
        ttk.Label(self.main, text="AI Threat Detector", font=("Arial", 14, "bold")).pack(anchor=W, pady=10)
        
        status_frame = ttk.LabelFrame(self.main, text="AI Model Status", padding=10)
        status_frame.pack(fill=X, pady=10)
        
        self.ai_status_lbl = ttk.Label(status_frame, text=f"Model Trained: {self.ai_model_trained}")
        self.ai_status_lbl.pack(anchor=W)
        
        btn_frame = ttk.Frame(status_frame)
        btn_frame.pack(fill=X, pady=10)
        
        ttk.Button(btn_frame, text="Train Model", bootstyle="warning", 
                  command=self.stub_train_model).pack(side=LEFT, padx=5)
        ttk.Button(btn_frame, text="Save Model", bootstyle="info", 
                  command=self.stub_save_model).pack(side=LEFT, padx=5)
        ttk.Button(btn_frame, text="Load Model", bootstyle="primary", 
                  command=self.stub_load_model).pack(side=LEFT, padx=5)
        
        self.log("Opened AI Threat Detector")

    def show_startup_verification(self):
        self.clear_main()
        ttk.Label(self.main, text="Startup Verification (OTP)", font=("Arial", 14, "bold")).pack(anchor=W, pady=10)
        
        settings_frame = ttk.LabelFrame(self.main, text="OTP Settings", padding=10)
        settings_frame.pack(fill=X, pady=10)
        
        self.sv_var = tk.BooleanVar(value=self.startup_verification_enabled)
        ttk.Checkbutton(settings_frame, text="Enable Startup Verification", 
                       variable=self.sv_var, command=self.toggle_startup_verification).pack(anchor=W)
        
        btn_frame = ttk.Frame(settings_frame)
        btn_frame.pack(fill=X, pady=10)
        
        ttk.Button(btn_frame, text="Configure OTP", bootstyle="info", 
                  command=self.stub_configure_startup).pack(side=LEFT, padx=5)
        ttk.Button(btn_frame, text="Test OTP Send", bootstyle="primary", 
                  command=self.stub_send_otp).pack(side=LEFT, padx=5)
        
        self.log("Opened Startup Verification")

    def show_remote_management(self):
        self.clear_main()
        ttk.Label(self.main, text="Remote Management", font=("Arial", 14, "bold")).pack(anchor=W, pady=10)
        
        remote_frame = ttk.LabelFrame(self.main, text="Remote Control", padding=10)
        remote_frame.pack(fill=X, pady=10)
        
        btn_frame = ttk.Frame(remote_frame)
        btn_frame.pack(fill=X, pady=10)
        
        ttk.Button(btn_frame, text="Enable Remote Dashboard", bootstyle="primary", 
                  command=self.stub_enable_remote).pack(side=LEFT, padx=5)
        ttk.Button(btn_frame, text="Connect to Server", bootstyle="info", 
                  command=self.stub_connect_remote).pack(side=LEFT, padx=5)
        ttk.Button(btn_frame, text="Send Heartbeat", bootstyle="secondary", 
                  command=self.stub_send_heartbeat).pack(side=LEFT, padx=5)
        
        self.log("Opened Remote Management")

    def show_monitoring(self):
        self.clear_main()
        ttk.Label(self.main, text="Monitoring & Sensors", font=("Arial", 14, "bold")).pack(anchor=W, pady=10)
        
        monitor_frame = ttk.LabelFrame(self.main, text="Monitoring Options", padding=10)
        monitor_frame.pack(fill=X, pady=10)
        
        self.mon_file_var = tk.BooleanVar(value=True)
        self.mon_net_var = tk.BooleanVar(value=True)
        self.mon_proc_var = tk.BooleanVar(value=True)
        
        ttk.Checkbutton(monitor_frame, text="File System Monitoring", variable=self.mon_file_var).pack(anchor=W)
        ttk.Checkbutton(monitor_frame, text="Network Monitoring", variable=self.mon_net_var).pack(anchor=W)
        ttk.Checkbutton(monitor_frame, text="Process Monitoring", variable=self.mon_proc_var).pack(anchor=W)
        
        ttk.Button(monitor_frame, text="Start/Stop Monitoring", bootstyle="primary", 
                  command=self.toggle_monitoring).pack(pady=10)
        
        self.log("Opened Monitoring panel")

    def show_settings(self):
        self.clear_main()
        ttk.Label(self.main, text="Settings", font=("Arial", 14, "bold")).pack(anchor=W, pady=10)
        
        settings_frame = ttk.LabelFrame(self.main, text="Application Settings", padding=10)
        settings_frame.pack(fill=X, pady=10)
        
        theme_frame = ttk.Frame(settings_frame)
        theme_frame.pack(fill=X, pady=5)
        ttk.Label(theme_frame, text="Theme:").pack(side=LEFT)
        ttk.Button(theme_frame, text="Dark", bootstyle="secondary", 
                  command=lambda: self.log("Theme: Dark")).pack(side=LEFT, padx=5)
        ttk.Button(theme_frame, text="Light", bootstyle="secondary", 
                  command=lambda: self.log("Theme: Light")).pack(side=LEFT, padx=5)
        
        autolock_frame = ttk.Frame(settings_frame)
        autolock_frame.pack(fill=X, pady=5)
        ttk.Label(autolock_frame, text="Auto-lock:").pack(side=LEFT)
        ttk.Button(autolock_frame, text="5 min", bootstyle="info", 
                  command=lambda: self.log("Auto-lock: 5 min")).pack(side=LEFT, padx=5)
        ttk.Button(autolock_frame, text="30 min", bootstyle="info", 
                  command=lambda: self.log("Auto-lock: 30 min")).pack(side=LEFT, padx=5)
        
        self.log("Opened Settings")

    def show_panic_panel(self):
        self.clear_main()
        ttk.Label(self.main, text="Panic & Emergency", font=("Arial", 14, "bold")).pack(anchor=W, pady=10)
        
        panic_frame = ttk.LabelFrame(self.main, text="Emergency Controls", padding=10)
        panic_frame.pack(fill=X, pady=10)
        
        btn_frame = ttk.Frame(panic_frame)
        btn_frame.pack(fill=X, pady=10)
        
        ttk.Button(btn_frame, text="Trigger Panic", bootstyle="danger", 
                  command=self.stub_trigger_panic).pack(side=LEFT, padx=5)
        ttk.Button(btn_frame, text="Generate Emergency Codes", bootstyle="primary", 
                  command=self.generate_emergency_codes).pack(side=LEFT, padx=5)
        ttk.Button(btn_frame, text="Use Emergency Code", bootstyle="warning", 
                  command=self.use_emergency_code).pack(side=LEFT, padx=5)
        
        self.log("Opened Panic panel")

    # File management methods
    def add_protected_file(self):
        path = filedialog.askopenfilename(title="Select file to protect")
        if path:
            name = os.path.basename(path)
            self.protected_files.append({
                'name': name, 
                'path': path, 
                'anchored': False, 
                'status': 'Protected'
            })
            self.log(f"Added protected file: {name}")
            if hasattr(self, 'files_tree'):
                self.refresh_files_tree()
            if hasattr(self, 'card_protected'):
                self.card_protected.config(text=str(len(self.protected_files)))

    def remove_selected_file(self):
        if not hasattr(self, 'files_tree'):
            return
        sel = self.files_tree.selection()
        if not sel:
            messagebox.showinfo("Remove file", "No file selected.")
            return
        
        item = self.files_tree.item(sel[0])['values']
        name = item[0]
        self.protected_files = [f for f in self.protected_files if f['name'] != name]
        self.log(f"Removed protected file: {name}")
        self.refresh_files_tree()
        if hasattr(self, 'card_protected'):
            self.card_protected.config(text=str(len(self.protected_files)))

    def refresh_files_tree(self):
        if not hasattr(self, 'files_tree'):
            return
        for item in self.files_tree.get_children():
            self.files_tree.delete(item)
        for f in self.protected_files:
            self.files_tree.insert('', END, values=(
                f['name'], f['path'], 
                "Yes" if f['anchored'] else "No", 
                f['status']
            ))

    # Emergency codes
    def generate_emergency_codes(self, count=5):
        codes = []
        for _ in range(count):
            codes.append('-'.join([secrets.token_hex(2).upper() for _ in range(4)]))
        self.emergency_codes = codes
        self.log(f"Generated {len(codes)} emergency codes")
        messagebox.showinfo("Emergency Codes", "\n".join(codes))

    def use_emergency_code(self):
        code = simpledialog.askstring("Emergency Code", "Enter emergency code:")
        if code and code in self.emergency_codes:
            self.emergency_codes.remove(code)
            self.log("Emergency code used and consumed")
            messagebox.showinfo("Emergency", "Code accepted. Emergency unlock performed.")
        else:
            messagebox.showerror("Emergency", "Invalid or missing code.")

    # Toggle methods
    def toggle_startup_verification(self):
        self.startup_verification_enabled = self.sv_var.get()
        self.log(f"Startup Verification: {self.startup_verification_enabled}")

    def toggle_monitoring(self):
        self.monitoring_active = not self.monitoring_active
        state = "started" if self.monitoring_active else "stopped"
        self.log(f"Monitoring {state}")
        if hasattr(self, 'card_activity'):
            self.card_activity.config(text="Active" if self.monitoring_active else "Idle")

    # Stub methods
    def stub_quick_scan(self):
        self.log("Quick scan completed - No threats found")

    def stub_train_model(self):
        self.ai_model_trained = True
        if hasattr(self, 'ai_status_lbl'):
            self.ai_status_lbl.config(text=f"Model Trained: {self.ai_model_trained}")
        self.log("AI model training completed")

    def stub_save_model(self):
        self.log("AI model saved to disk")

    def stub_load_model(self):
        self.ai_model_trained = True
        self.log("AI model loaded from disk")

    def stub_configure_startup(self):
        self.log("Startup verification configuration opened")

    def stub_send_otp(self):
        self.log("OTP generated and sent")

    def stub_enable_remote(self):
        self.remote_enabled = True
        self.log("Remote management enabled")

    def stub_connect_remote(self):
        if self.remote_enabled:
            self.log("Connected to remote server")
        else:
            self.log("Remote not enabled. Please enable first.")

    def stub_send_heartbeat(self):
        self.log("Heartbeat sent to remote server")

    def stub_encrypt_selected(self):
        self.log("Encrypting selected files")

    def stub_encrypt_all(self):
        self.log("Encrypting all protected files")

    def stub_decrypt_selected(self):
        self.log("Decrypting selected files")

    def stub_anchor_selected(self):
        self.log("Applying anchoring to selected files")

    def stub_remove_anchor(self):
        self.log("Removing anchoring from selected files")

    def stub_scan_moved(self):
        self.log("Scanning for moved files - None found")

    def stub_trigger_panic(self):
        self.log("Panic triggered - Visual alarm activated")
        messagebox.showwarning("PANIC", "Panic mode activated!")

    # Utility methods
    def log(self, message):
        timestamp = datetime.now().strftime("%H:%M:%S")
        formatted_message = f"[{timestamp}] {message}\n"
        if hasattr(self, 'log_box'):
            self.log_box.insert(tk.END, formatted_message)
            self.log_box.see(tk.END)

    def update_clock(self):
        self.clock_label.config(text=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        self.root.after(1000, self.update_clock)

    def clear_main(self):
        for widget in self.main.winfo_children():
            widget.destroy()

if __name__ == "__main__":
    DataGuardianUI()
