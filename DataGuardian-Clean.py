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
        self.root = ttk.Window(
            title="DataGuardian - Feature Showcase",
            themename="darkly"
        )
        self.root.geometry("1200x760")
        self.root.resizable(True, True)
        self.root.option_add("*Font", "Segoe UI 10")

        # Top-level state (UI-only)
        self.protected_files = []
        self.emergency_codes = []
        self.ai_model_trained = False
        self.startup_verification_enabled = False
        self.remote_enabled = False
        self.monitoring_active = False

        # Layout frames
        self.sidebar = ttk.Frame(self.root, width=220, bootstyle="dark")
        self.sidebar.pack(side=LEFT, fill=Y)
        self.main = ttk.Frame(self.root, padding=14)
        self.main.pack(side=RIGHT, fill=BOTH, expand=YES)

        # Status bar
        self.status_bar = ttk.Frame(self.root, bootstyle="dark")
        self.status_bar.pack(side=BOTTOM, fill=X)
        self.status_label = ttk.Label(self.status_bar, text="SECURE - UI Only Demo")
        self.status_label.pack(side=LEFT, padx=10, pady=6)
        self.clock_label = ttk.Label(self.status_bar, text="")
        self.clock_label.pack(side=RIGHT, padx=10)
        self.update_clock()

        # Build components
        self.build_sidebar()
        self.build_dashboard()
        self.build_log_panel()

        # Start
        self.root.mainloop()

    # ----------------------------
    # Sidebar
    # ----------------------------
    def build_sidebar(self):
        ttk.Label(self.sidebar, text="DataGuardian", font=("Segoe UI Semibold", 16), bootstyle="inverse-dark")\
            .pack(pady=(24, 4), fill=X)
        ttk.Label(self.sidebar, text="Secure - Detect - Control", font=("Segoe UI", 9), foreground="#9aa0ac",
                  bootstyle="inverse-dark").pack(pady=(0, 18), fill=X)

        nav = [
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
        for label, cmd in nav:
            style = "secondary-outline" if "Exit" not in label and "Panic" not in label else ("danger-outline" if "Panic" in label else "danger-outline")
            ttk.Button(self.sidebar, text=label, command=cmd, bootstyle=style, width=22).pack(pady=6, padx=12)

    # ----------------------------
    # Dashboard
    # ----------------------------
    def build_dashboard(self):
        self.clear_main()
        header = ttk.Label(self.main, text="Security Overview", font=("Segoe UI Semibold", 16), bootstyle="inverse-dark")
        header.pack(anchor=W)

        cards = ttk.Frame(self.main)
        cards.pack(fill=X, pady=(8, 12))

        self.card_protected = self.make_card(cards, "Protected Files", "0")
        self.card_threats = self.make_card(cards, "Active Threats", "0")
        self.card_network = self.make_card(cards, "Network Status", "Secure")
        self.card_activity = self.make_card(cards, "System Load", "Normal")

        # Quick action row
        actions = ttk.Frame(self.main)
        actions.pack(fill=X, pady=(6, 12))
        ttk.Button(actions, text="Add Protected File", bootstyle="primary", command=self.add_protected_file).pack(side=LEFT, padx=6)
        ttk.Button(actions, text="Run Quick Scan", bootstyle="info", command=self.stub_quick_scan).pack(side=LEFT, padx=6)
        ttk.Button(actions, text="Train AI Model", bootstyle="warning", command=self.stub_train_model).pack(side=LEFT, padx=6)
        ttk.Button(actions, text="Generate Emergency Codes", bootstyle="danger", command=self.generate_emergency_codes).pack(side=LEFT, padx=6)

    def make_card(self, parent, title, value):
        frame = ttk.Frame(parent, bootstyle="secondary", padding=12)
        frame.pack(side=LEFT, expand=YES, fill=BOTH, padx=6)
        ttk.Label(frame, text=title, font=("Segoe UI", 10)).pack(anchor=W)
        lbl = ttk.Label(frame, text=value, font=("Segoe UI Bold", 20))
        lbl.pack(anchor=W, pady=(6,0))
        return lbl

    # ----------------------------
    # Protected Files View
    # ----------------------------
    def show_protected_files(self):
        self.clear_main()
        ttk.Label(self.main, text="Protected Files", font=("Segoe UI Semibold", 14)).pack(anchor=W)
        frame = ttk.Frame(self.main)
        frame.pack(fill=BOTH, expand=YES, pady=(8,0))

        cols = ("Name", "Path", "Anchored", "Status")
        self.files_tree = ttk.Treeview(frame, columns=cols, show="headings", height=12)
        for c in cols:
            self.files_tree.heading(c, text=c)
            self.files_tree.column(c, width=200 if c!="Path" else 420)
        self.files_tree.pack(side=LEFT, fill=BOTH, expand=YES)

        vsb = ttk.Scrollbar(frame, orient="vertical", command=self.files_tree.yview)
        vsb.pack(side=RIGHT, fill=Y)
        self.files_tree.configure(yscrollcommand=vsb.set)

        # Buttons
        btns = ttk.Frame(self.main)
        btns.pack(fill=X, pady=8)
        ttk.Button(btns, text="Add", bootstyle="primary", command=self.add_protected_file).pack(side=LEFT, padx=6)
        ttk.Button(btns, text="Remove", bootstyle="danger", command=self.remove_selected_file).pack(side=LEFT, padx=6)
        ttk.Button(btns, text="Encrypt Selected", bootstyle="warning", command=self.stub_encrypt_selected).pack(side=LEFT, padx=6)
        ttk.Button(btns, text="Anchor Selected", bootstyle="info", command=self.stub_anchor_selected).pack(side=LEFT, padx=6)

        self.refresh_files_tree()

    def add_protected_file(self):
        path = filedialog.askopenfilename(title="Select file to protect")
        if path:
            name = os.path.basename(path)
            self.protected_files.append({'name': name, 'path': path, 'anchored': False, 'status': 'Protected'})
            self.log(f"Added protected file: {name}")
            self.refresh_files_tree()
            self.card_protected.config(text=str(len(self.protected_files)))

    def remove_selected_file(self):
        sel = self._get_tree_selection(self.files_tree)
        if not sel:
            messagebox.showinfo("Remove file", "No file selected.")
            return
        idx = sel[0]
        item = self.files_tree.item(idx)['values']
        name = item[0]
        self.protected_files = [f for f in self.protected_files if f['name'] != name]
        self.log(f"Removed protected file: {name}")
        self.refresh_files_tree()
        self.card_protected.config(text=str(len(self.protected_files)))

    def refresh_files_tree(self):
        if not hasattr(self, 'files_tree'):
            return
        for i in self.files_tree.get_children():
            self.files_tree.delete(i)
        for f in self.protected_files:
            self.files_tree.insert('', END, values=(f['name'], f['path'], "Yes" if f['anchored'] else "No", f['status']))

    # ----------------------------
    # Encryption / Anchoring
    # ----------------------------
    def show_encryption(self):
        self.clear_main()
        ttk.Label(self.main, text="Encryption", font=("Segoe UI Semibold", 14)).pack(anchor=W)
        f = ttk.Frame(self.main, padding=12)
        f.pack(fill=X, pady=(6,0))
        ttk.Label(f, text="Default Algorithm: AES-256").grid(row=0, column=0, sticky=W)
        ttk.Label(f, text="KDF: Argon2 (recommended)").grid(row=1, column=0, sticky=W, pady=(4,0))
        ttk.Button(f, text="Encrypt All Protected Files", bootstyle="warning", command=self.stub_encrypt_all).grid(row=0, column=1, padx=12)
        ttk.Button(f, text="Decrypt Selected", bootstyle="primary", command=self.stub_decrypt_selected).grid(row=1, column=1, padx=12)

    def show_anchoring(self):
        self.clear_main()
        ttk.Label(self.main, text="Anchoring & Tamper Protection", font=("Segoe UI Semibold", 14)).pack(anchor=W)
        f = ttk.Frame(self.main, padding=12)
        f.pack(fill=X)
        ttk.Label(f, text="Anchoring makes files harder to move/copy by monitoring and re-anchoring.").pack(anchor=W)
        ttk.Button(f, text="Apply Anchoring to Selected", bootstyle="info", command=self.stub_anchor_selected).pack(side=LEFT, padx=6, pady=8)
        ttk.Button(f, text="Remove Anchoring", bootstyle="danger", command=self.stub_remove_anchor).pack(side=LEFT, padx=6, pady=8)
        ttk.Button(f, text="Scan for Moved Files", bootstyle="primary", command=self.stub_scan_moved).pack(side=LEFT, padx=6, pady=8)

    # ----------------------------
    # AI Threat Detector
    # ----------------------------
    def show_ai_detector(self):
        self.clear_main()
        ttk.Label(self.main, text="AI Threat Detector", font=("Segoe UI Semibold", 14)).pack(anchor=W)
        f = ttk.Frame(self.main, padding=12)
        f.pack(fill=X)
        self.ai_status_lbl = ttk.Label(f, text=f"Model Trained: {self.ai_model_trained}", bootstyle="secondary")
        self.ai_status_lbl.pack(anchor=W)
        ttk.Button(f, text="Train Model (simulate)", bootstyle="warning", command=self.stub_train_model).pack(side=LEFT, padx=6, pady=8)
        ttk.Button(f, text="Save Model", bootstyle="info", command=self.stub_save_model).pack(side=LEFT, padx=6, pady=8)
        ttk.Button(f, text="Load Model", bootstyle="primary", command=self.stub_load_model).pack(side=LEFT, padx=6, pady=8)
        ttk.Button(f, text="Show Threat Summary", bootstyle="danger", command=self.stub_show_threat_summary).pack(side=LEFT, padx=6, pady=8)

    # ----------------------------
    # Startup Verification / OTP
    # ----------------------------
    def show_startup_verification(self):
        self.clear_main()
        ttk.Label(self.main, text="Startup Verification (OTP)", font=("Segoe UI Semibold", 14)).pack(anchor=W)
        f = ttk.Frame(self.main, padding=12)
        f.pack(fill=X)
        self.sv_var = tk.BooleanVar(value=self.startup_verification_enabled)
        ttk.Checkbutton(f, text="Enable Startup Verification", bootstyle="success-round-toggle", variable=self.sv_var,
                        command=self.toggle_startup_verification).pack(anchor=W)
        ttk.Button(f, text="Configure OTP / Email", bootstyle="info", command=self.stub_configure_startup).pack(pady=8)
        ttk.Button(f, text="Test OTP Send", bootstyle="primary", command=self.stub_send_otp).pack(pady=8)

    def toggle_startup_verification(self):
        self.startup_verification_enabled = bool(self.sv_var.get())
        self.log(f"Startup Verification set to: {self.startup_verification_enabled}")

    # ----------------------------
    # Remote Management
    # ----------------------------
    def show_remote_management(self):
        self.clear_main()
        ttk.Label(self.main, text="Remote Management", font=("Segoe UI Semibold", 14)).pack(anchor=W)
        f = ttk.Frame(self.main, padding=12)
        f.pack(fill=X)
        ttk.Button(f, text="Enable Remote Dashboard", bootstyle="primary", command=self.stub_enable_remote).pack(side=LEFT, padx=6, pady=8)
        ttk.Button(f, text="Connect to Remote Server", bootstyle="info", command=self.stub_connect_remote).pack(side=LEFT, padx=6, pady=8)
        ttk.Button(f, text="Send Heartbeat Now", bootstyle="secondary", command=self.stub_send_heartbeat).pack(side=LEFT, padx=6, pady=8)

    # ----------------------------
    # Monitoring
    # ----------------------------
    def show_monitoring(self):
        self.clear_main()
        ttk.Label(self.main, text="Monitoring & Sensors", font=("Segoe UI Semibold", 14)).pack(anchor=W)
        f = ttk.Frame(self.main, padding=12)
        f.pack(fill=X)
        self.mon_file_var = tk.BooleanVar(value=True)
        self.mon_net_var = tk.BooleanVar(value=True)
        self.mon_proc_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(f, text="File System Monitoring", variable=self.mon_file_var, bootstyle="success-round-toggle").pack(anchor=W)
        ttk.Checkbutton(f, text="Network Monitoring", variable=self.mon_net_var, bootstyle="info-round-toggle").pack(anchor=W)
        ttk.Checkbutton(f, text="Process Monitoring", variable=self.mon_proc_var, bootstyle="warning-round-toggle").pack(anchor=W)
        ttk.Button(f, text="Start/Stop Monitoring", bootstyle="primary", command=self.toggle_monitoring).pack(pady=8)

    def toggle_monitoring(self):
        self.monitoring_active = not self.monitoring_active
        state = "started" if self.monitoring_active else "stopped"
        self.log(f"Monitoring {state}")
        self.card_activity.config(text="Active" if self.monitoring_active else "Idle")

    # ----------------------------
    # Settings
    # ----------------------------
    def show_settings(self):
        self.clear_main()
        ttk.Label(self.main, text="Settings", font=("Segoe UI Semibold", 14)).pack(anchor=W)
        f = ttk.Frame(self.main, padding=12)
        f.pack(fill=X)
        ttk.Label(f, text="Theme").grid(row=0, column=0, sticky=W)
        ttk.Button(f, text="Apply Dark Theme", bootstyle="secondary", command=lambda: self.log("Theme: Dark")).grid(row=0, column=1, padx=6)
        ttk.Button(f, text="Apply Light Theme", bootstyle="secondary", command=lambda: self.log("Theme: Light")).grid(row=0, column=2, padx=6)

        ttk.Label(f, text="Auto-lock (minutes)").grid(row=1, column=0, sticky=W, pady=(8,0))
        ttk.Button(f, text="Set to 5", bootstyle="info", command=lambda: self.log("Auto-lock set: 5")).grid(row=1, column=1, padx=6)
        ttk.Button(f, text="Set to 30", bootstyle="info", command=lambda: self.log("Auto-lock set: 30")).grid(row=1, column=2, padx=6)

    # ----------------------------
    # Panic / Emergency
    # ----------------------------
    def show_panic_panel(self):
        self.clear_main()
        ttk.Label(self.main, text="Panic & Emergency", font=("Segoe UI Semibold", 14), bootstyle="danger").pack(anchor=W)
        f = ttk.Frame(self.main, padding=12)
        f.pack(fill=X)
        ttk.Button(f, text="Trigger Panic (visual)", bootstyle="danger", command=self.stub_trigger_panic).pack(side=LEFT, padx=6)
        ttk.Button(f, text="Generate Emergency Codes", bootstyle="primary", command=self.generate_emergency_codes).pack(side=LEFT, padx=6)
        ttk.Button(f, text="Use Emergency Code", bootstyle="warning", command=self.use_emergency_code).pack(side=LEFT, padx=6)

    def generate_emergency_codes(self, count=5):
        codes = []
        for _ in range(count):
            codes.append('-'.join([secrets.token_hex(2).upper() for _ in range(4)]))
        self.emergency_codes = codes
        self.log(f"Emergency codes generated ({len(codes)}).")
        messagebox.showinfo("Emergency Codes", "\n".join(codes))

    def use_emergency_code(self):
        code = simpledialog.askstring("Emergency Code", "Enter emergency code:")
        if code and code in self.emergency_codes:
            self.emergency_codes.remove(code)
            self.log("Emergency code used and consumed.")
            messagebox.showinfo("Emergency", "Code accepted. Emergency unlock performed (UI only).")
        else:
            messagebox.showerror("Emergency", "Invalid or missing code.")

    # ----------------------------
    # Logging Panel
    # ----------------------------
    def build_log_panel(self):
        # right/bottom area: activity log always visible
        ttk.Separator(self.main, orient="horizontal").pack(fill=X, pady=(12,8))
        ttk.Label(self.main, text="Activity Log", font=("Segoe UI Semibold", 12)).pack(anchor=W)
        self.log_box = tk.Text(self.main, wrap="word", height=10, bg="#101214", fg="#eaeaea", relief="flat", font=("Consolas", 10))
        self.log_box.pack(fill=BOTH, expand=YES, pady=(8,0))

    def log(self, text):
        ts = datetime.now().strftime("%H:%M:%S")
        if not hasattr(self, 'log_box') or self.log_box is None:
            print(f"{ts} | {text}")
            return
        self.log_box.insert(END, f"{ts} | {text}\n")
        self.log_box.see(END)

    # ----------------------------
    # Stubs for actions (no backend)
    # ----------------------------
    def stub_quick_scan(self):
        self.log("Quick scan started (UI-only). Results: no threats found.")

    def stub_train_model(self):
        self.ai_model_trained = True
        if hasattr(self, 'ai_status_lbl'):
            self.ai_status_lbl.config(text=f"Model Trained: {self.ai_model_trained}")
        self.log("AI model training simulated (UI).")

    def stub_save_model(self):
        self.log("AI model saved to disk (simulated).")

    def stub_load_model(self):
        self.ai_model_trained = True
        self.log("AI model loaded from disk (simulated).")

    def stub_show_threat_summary(self):
        self.log("Threat Summary: SECURE. (UI demo)")

    def stub_configure_startup(self):
        self.log("Startup verification configuration opened (UI-only).")

    def stub_send_otp(self):
        self.log("OTP generated and 'sent' to configured channels (simulated).")

    def stub_enable_remote(self):
        self.remote_enabled = True
        self.log("Remote management enabled (UI-only).")

    def stub_connect_remote(self):
        if self.remote_enabled:
            self.log("Connected to remote server (simulated).")
        else:
            self.log("Remote not enabled. Please enable before connecting.")

    def stub_send_heartbeat(self):
        self.log("Heartbeat sent to remote management server (simulated).")

    def stub_encrypt_selected(self):
        sel = self._get_tree_selection(self.files_tree) if hasattr(self, 'files_tree') else []
        if not sel:
            self.log("Encrypt selected: No selection.")
            return
        idx = sel[0]
        item = self.files_tree.item(idx)['values'][0]
        self.log(f"Encrypting selected file: {item} (simulated).")

    def stub_encrypt_all(self):
        self.log("Encrypting all protected files (simulated).")

    def stub_decrypt_selected(self):
        self.log("Decrypt selected (simulated).")

    def stub_anchor_selected(self):
        sel = self._get_tree_selection(self.files_tree) if hasattr(self, 'files_tree') else []
        if not sel:
            self.log("Anchor selected: No selection.")
            return
        idx = sel[0]
        item = self.files_tree.item(idx)['values'][0]
        # Mark in internal list
        for f in self.protected_files:
            if f['name'] == item:
                f['anchored'] = True
        self.refresh_files_tree()
        self.log(f"Anchored file: {item} (simulated).")

    def stub_remove_anchor(self):
        sel = self._get_tree_selection(self.files_tree) if hasattr(self, 'files_tree') else []
        if not sel:
            self.log("Remove anchor: No selection.")
            return
        idx = sel[0]
        item = self.files_tree.item(idx)['values'][0]
        for f in self.protected_files:
            if f['name'] == item:
                f['anchored'] = False
        self.refresh_files_tree()
        self.log(f"Anchor removed: {item} (simulated).")

    def stub_scan_moved(self):
        self.log("Scanning file system for moved anchored files (simulated). None found.")

    def stub_trigger_panic(self):
        self.log("Panic triggered — visual alarm (UI-only).")
        messagebox.showwarning("PANIC", "Panic triggered (UI demo).")

    def _get_tree_selection(self, tree):
        try:
            sel = tree.selection()
            return sel
        except Exception:
            return []

    # ----------------------------
    # Utilities
    # ----------------------------
    def update_clock(self):
        self.clock_label.config(text=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        self.root.after(1000, self.update_clock)

    def clear_main(self):
        for widget in self.main.winfo_children():
            widget.destroy()

    def show_dashboard(self):
        self.build_dashboard()

# Run preview
if __name__ == "__main__":
    DataGuardianUI()
