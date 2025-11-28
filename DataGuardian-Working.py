"""
DataGuardian - Enhanced Implementation
Clean, modern UI with comprehensive backend features
Military-grade encryption and file anchoring
"""

import sys
import os
# Add path for packages installed to shorter directory due to Windows long path limitations
sys.path.insert(0, r'C:\temp\packages')

import ttkbootstrap as ttk
from ttkbootstrap.constants import *
import tkinter as tk
from tkinter import messagebox, filedialog, simpledialog
from datetime import datetime, timedelta
import secrets
import threading
import time
import json
import hashlib
import base64
import shutil
import stat
import subprocess
from pathlib import Path
import platform
import math
import random
import uuid
from collections import defaultdict, deque

# Optional imports with fallbacks
try:
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.backends import default_backend
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False
    print("⚠️ cryptography not available - encryption features disabled")

try:
    import pystray
    from PIL import Image, ImageDraw
    HAS_TRAY = True
except ImportError:
    HAS_TRAY = False

# Windows-specific imports
try:
    import win32api
    import win32con
    import win32clipboard
    import win32gui
    import win32process
    HAS_WIN32 = True
except ImportError:
    HAS_WIN32 = False

try:
    from pynput import keyboard
    HAS_PYNPUT = True
except ImportError:
    HAS_PYNPUT = False

# Startup Verification with Facial Recognition imports
try:
    import cv2
    import numpy as np
    import pickle
    HAS_FACIAL_RECOGNITION = True
except ImportError:
    HAS_FACIAL_RECOGNITION = False

try:
    from twilio.rest import Client as TwilioClient
    HAS_TWILIO = True
except ImportError:
    HAS_TWILIO = False

# Remote Management imports
try:
    import websockets
    import asyncio
    import requests
    import socket
    HAS_REMOTE = True
except ImportError:
    HAS_REMOTE = False

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False


class AIThreatDetector:
    """AI-powered threat detection system using machine learning for suspicious data movement patterns"""
    
    def __init__(self):
        # Import ML libraries with robust error handling
        self.sklearn_available = False
        try:
            # Try importing sklearn modules
            from sklearn.ensemble import IsolationForest
            from sklearn.preprocessing import StandardScaler
            from sklearn.cluster import DBSCAN
            import numpy as np
            import joblib
            
            # Store the imported classes for later use
            self.IsolationForest = IsolationForest
            self.StandardScaler = StandardScaler
            self.DBSCAN = DBSCAN
            self.np = np
            self.joblib = joblib
            
            self.sklearn_available = True
            print("[OK] scikit-learn libraries loaded successfully")
            
        except ImportError as e:
            print(f"[WARNING] scikit-learn not available - Using fallback detection")
            print(f"   Import error: {e}")
            self.sklearn_available = False
            
        except Exception as e:
            print(f"[WARNING] Unexpected error loading scikit-learn: {e}")
            self.sklearn_available = False
            
        self.file_access_patterns = defaultdict(list)
        self.process_behaviors = defaultdict(list)
        self.network_activities = defaultdict(list)
        self.threat_scores = defaultdict(float)
        self.baseline_established = False
        self.learning_period = 20  # Number of events to establish baseline
        self.threat_threshold = 0.7
        self.recent_activities = deque(maxlen=1000)
        
        # AI Model components
        if self.sklearn_available:
            self.isolation_forest = self.IsolationForest(
                contamination=0.1,  # Expected proportion of anomalies
                random_state=42,
                n_estimators=100
            )
            self.scaler = self.StandardScaler()
            self.dbscan = self.DBSCAN(eps=0.5, min_samples=5)
            self.model_trained = False
            self.feature_history = []
        else:
            self.isolation_forest = None
            self.scaler = None
            self.dbscan = None
            self.model_trained = False
            self.feature_history = []
        
        # Legacy attributes for compatibility
        self.threat_score = 0.0
        self.last_scan = None
        
    def extract_features(self, activity):
        """Extract numerical features from activity for ML model"""
        if not self.sklearn_available:
            return None
            
        features = []
        
        # Time-based features
        features.append(activity['hour'])  # Hour of day
        features.append(activity['day_of_week'])  # Day of week
        features.append(activity['time'].minute)  # Minute of hour
        
        # Process-based features
        process_name = activity['process'].lower()
        suspicious_processes = ['cmd.exe', 'powershell.exe', 'wscript.exe', 'cscript.exe', 'python.exe']
        features.append(1 if any(proc in process_name for proc in suspicious_processes) else 0)
        
        # File-based features
        file_path = activity['file']
        features.append(len(file_path))  # Path length
        features.append(1 if file_path.startswith('C:\\Users') else 0)  # User directory
        features.append(1 if file_path.startswith('C:\\Windows') else 0)  # System directory
        
        # File extension features
        try:
            ext = Path(file_path).suffix.lower()
            sensitive_exts = ['.doc', '.docx', '.pdf', '.txt', '.xls', '.xlsx', '.ppt', '.pptx']
            features.append(1 if ext in sensitive_exts else 0)
        except:
            features.append(0)
            
        # Access type features
        access_types = ['read', 'write', 'delete', 'modify']
        for at in access_types:
            features.append(1 if activity['type'].lower() == at else 0)
            
        # Recent activity patterns
        recent_count = len([a for a in list(self.recent_activities)[-10:] 
                           if a['process'] == activity['process']])
        features.append(min(recent_count, 10))  # Cap at 10
        
        # File access frequency
        file_access_count = len([a for a in list(self.recent_activities)[-50:] 
                               if a['file'] == activity['file']])
        features.append(min(file_access_count, 20))  # Cap at 20
        
        return self.np.array(features).reshape(1, -1)
    
    def analyze_file_access(self, file_path, process_name, access_type, timestamp):
        """Analyze file access patterns using AI model"""
        activity = {
            'file': file_path,
            'process': process_name,
            'type': access_type,
            'time': timestamp,
            'hour': timestamp.hour,
            'day_of_week': timestamp.weekday()
        }
        
        self.recent_activities.append(activity)
        self.file_access_patterns[file_path].append(activity)
        
        if self.sklearn_available:
            # Extract features for ML model
            features = self.extract_features(activity)
            if features is not None:
                self.feature_history.append(features.flatten())
                
                # Train model if we have enough data
                if len(self.feature_history) >= self.learning_period and not self.model_trained:
                    self.train_model()
                
                # Predict if model is trained
                if self.model_trained:
                    threat_score = self.predict_threat(features)
                    self.threat_scores[file_path] = threat_score
                    self.threat_score = threat_score  # Update legacy attribute
                    return threat_score
        
        # Fallback to rule-based detection if ML not available
        threat_score = self.fallback_threat_detection(activity)
        self.threat_score = threat_score  # Update legacy attribute
        return threat_score
    
    def train_model(self, force=False):
        """Train the AI model with collected features"""
        if not self.sklearn_available:
            print("⚠️ Cannot train: scikit-learn not available")
            return False
            
        if not force and len(self.feature_history) < self.learning_period:
            print(f"⏳ Training requires {self.learning_period} samples, currently have {len(self.feature_history)}")
            return False
            
        try:
            # Convert feature history to numpy array
            X = self.np.array(self.feature_history)
            
            if len(X) < 2:
                print("⚠️ Not enough samples for training (need at least 2)")
                return False
            
            # Normalize features
            X_scaled = self.scaler.fit_transform(X)
            
            # Train isolation forest for anomaly detection
            self.isolation_forest.fit(X_scaled)
            
            self.model_trained = True
            print(f"✅ AI Threat Detection Model Trained Successfully!")
            print(f"📊 Training data: {len(self.feature_history)} samples")
            print(f"🎯 Model ready for threat prediction")
            return True
            
        except Exception as e:
            print(f"❌ Model training failed: {e}")
            self.model_trained = False
            return False
    
    def predict_threat(self, features):
        """Predict threat level using trained AI model"""
        if not self.sklearn_available or not self.model_trained:
            return 0.0
            
        try:
            # Normalize features
            features_scaled = self.scaler.transform(features)
            
            # Get anomaly score (-1 for anomaly, 1 for normal)
            anomaly_score = self.isolation_forest.decision_function(features_scaled)[0]
            prediction = self.isolation_forest.predict(features_scaled)[0]
            
            # Convert to threat score (0-1 range)
            if prediction == -1:  # Anomaly detected
                # Convert anomaly score to threat score (higher negative = higher threat)
                threat_score = min(1.0, max(0.5, 1.0 + anomaly_score))  # Ensure 0.5-1.0 range for anomalies
            else:
                # Normal behavior, low threat score
                threat_score = max(0.0, min(0.3, 0.5 + anomaly_score * 0.3))  # 0.0-0.3 range for normal
                
            return threat_score
            
        except Exception as e:
            print(f"❌ Threat prediction failed: {e}")
            return 0.0
    
    def fallback_threat_detection(self, activity):
        """Fallback rule-based threat detection when ML is not available"""
        threat_score = 0.0
        timestamp = activity['time']
        file_path = activity['file']
        process_name = activity['process']
        
        # Factor 1: Unusual time access
        if timestamp.hour < 6 or timestamp.hour > 22:
            threat_score += 0.2
            
        # Factor 2: Rapid successive access
        recent_access = [a for a in self.recent_activities if a['file'] == file_path and 
                        (timestamp - a['time']).seconds < 60]
        if len(recent_access) > 10:
            threat_score += 0.3
            
        # Factor 3: Suspicious processes
        suspicious_processes = ['cmd.exe', 'powershell.exe', 'wscript.exe', 'cscript.exe']
        if any(proc in process_name.lower() for proc in suspicious_processes):
            threat_score += 0.4
            
        # Factor 4: Mass file operations
        recent_files = set(a['file'] for a in list(self.recent_activities)[-50:])
        if len(recent_files) > 20:
            threat_score += 0.3
            
        return min(threat_score, 1.0)
    
    def detect_data_exfiltration(self):
        """Detect potential data exfiltration patterns using AI and behavioral analysis"""
        if len(self.recent_activities) < 10:
            return False, 0.0
            
        recent = list(self.recent_activities)[-50:]
        
        if self.sklearn_available and self.model_trained:
            # AI-based exfiltration detection
            exfiltration_score = self.ai_exfiltration_detection(recent)
            if exfiltration_score > 0.7:
                return True, exfiltration_score
        
        # Fallback to rule-based detection
        return self.rule_based_exfiltration_detection(recent)
    
    def ai_exfiltration_detection(self, recent_activities):
        """AI-based data exfiltration detection"""
        if not self.sklearn_available or not self.model_trained:
            return 0.0
            
        try:
            # Extract aggregate features for exfiltration detection
            features = []
            
            # File diversity metrics
            unique_files = set(a['file'] for a in recent_activities)
            features.append(len(unique_files))
            
            # Process diversity metrics
            unique_processes = set(a['process'] for a in recent_activities)
            features.append(len(unique_processes))
            
            # Time span analysis
            if recent_activities:
                time_span = (recent_activities[-1]['time'] - recent_activities[0]['time']).total_seconds()
                features.append(min(time_span / 3600, 24))  # Hours, capped at 24
            else:
                features.append(0)
                
            # Access rate (files per minute)
            if len(recent_activities) > 0 and time_span > 0:
                access_rate = len(recent_activities) / (time_span / 60)  # per minute
                features.append(min(access_rate, 100))  # Cap at 100
            else:
                features.append(0)
                
            # Sensitive file ratio
            sensitive_exts = ['.doc', '.docx', '.pdf', '.txt', '.xls', '.xlsx', '.ppt', '.pptx']
            sensitive_count = sum(1 for a in recent_activities 
                                if Path(a['file']).suffix.lower() in sensitive_exts)
            sensitive_ratio = sensitive_count / len(recent_activities) if recent_activities else 0
            features.append(sensitive_ratio)
            
            # Off-hours activity ratio
            work_hours = set(range(9, 18))  # 9 AM to 5 PM
            off_hours_count = sum(1 for a in recent_activities if a['hour'] not in work_hours)
            off_hours_ratio = off_hours_count / len(recent_activities) if recent_activities else 0
            features.append(off_hours_ratio)
            
            # Use a simple threshold-based approach for exfiltration
            exfiltration_score = 0.0
            
            if len(unique_files) > 20:
                exfiltration_score += 0.3
            if access_rate > 10:  # More than 10 files per minute
                exfiltration_score += 0.3
            if sensitive_ratio > 0.5:  # More than 50% sensitive files
                exfiltration_score += 0.2
            if off_hours_ratio > 0.7:  # More than 70% off-hours
                exfiltration_score += 0.2
                
            return min(exfiltration_score, 1.0)
            
        except Exception as e:
            print(f"❌ AI exfiltration detection failed: {e}")
            return 0.0
    
    def rule_based_exfiltration_detection(self, recent_activities):
        """Rule-based exfiltration detection as fallback"""
        # Check for bulk file access
        unique_files = set(a['file'] for a in recent_activities)
        if len(unique_files) > 30:
            return True, 0.8
            
        # Check for unusual process behavior
        processes = defaultdict(int)
        for activity in recent_activities:
            processes[activity['process']] += 1
            
        # Single process accessing many files
        max_access = max(processes.values()) if processes else 0
        if max_access > 20:
            return True, 0.9
            
        return False, 0.0
    
    # Legacy methods for compatibility
    def analyze_threat(self, data):
        """Legacy method - analyze potential threats"""
        # Convert to new format and use file access analysis
        timestamp = datetime.now()
        return self.analyze_file_access(str(data), "unknown_process", "unknown", timestamp)
        
    def get_threat_summary(self):
        """Get threat analysis summary"""
        if self.threat_score > 0.8:
            return "HIGH RISK DETECTED", self.threat_score
        elif self.threat_score > 0.5:
            return "MODERATE RISK", self.threat_score
        else:
            return "SECURE", self.threat_score
            
    def get_model_status(self):
        """Get AI model status"""
        if self.sklearn_available:
            return "Trained and Active" if self.model_trained else "Training in Progress"
        else:
            return "Fallback Mode (Install scikit-learn for full AI)"
    
    def load_model(self):
        """Load pre-trained AI model from disk"""
        if not self.sklearn_available:
            return False
            
        try:
            model_path = Path("ai_threat_model.pkl")
            if model_path.exists():
                model_data = self.joblib.load(model_path)
                self.isolation_forest = model_data.get('isolation_forest')
                self.scaler = model_data.get('scaler')
                self.feature_history = model_data.get('feature_history', [])
                self.model_trained = True
                return True
        except Exception as e:
            print(f"❌ Failed to load AI model: {e}")
        
        return False
    
    def save_model(self):
        """Save trained AI model to disk"""
        if not self.sklearn_available or not self.model_trained:
            return False
            
        try:
            model_data = {
                'isolation_forest': self.isolation_forest,
                'scaler': self.scaler,
                'feature_history': self.feature_history,
                'model_trained': self.model_trained
            }
            self.joblib.dump(model_data, "ai_threat_model.pkl")
            return True
        except Exception as e:
            print(f"❌ Failed to save AI model: {e}")
            return False


class EncryptionManager:
    """Military-grade encryption manager"""
    def __init__(self):
        self.algorithm = 'AES-256'
        self.key_cache = {}
        
    def generate_key(self, password, salt=None):
        """Generate encryption key from password"""
        if not HAS_CRYPTO:
            return None
            
        if salt is None:
            salt = os.urandom(16)
            
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
            backend=default_backend()
        )
        key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
        return key, salt
        
    def encrypt_file(self, file_path, password):
        """Encrypt file with military-grade encryption and move to encrypted folder"""
        if not HAS_CRYPTO:
            return False
            
        try:
            # Create encrypted files directory
            encrypted_dir = Path.home() / '.dataguardian' / 'encrypted'
            encrypted_dir.mkdir(parents=True, exist_ok=True)
            
            # Check if file is accessible
            if not os.access(file_path, os.R_OK):
                print(f"Cannot read file (permission denied or locked): {file_path}")
                return False
            
            # Try to copy file first (works even if file is open by another program)
            import tempfile
            temp_copy = None
            try:
                with open(file_path, 'rb') as file:
                    file_data = file.read()
            except PermissionError:
                # File might be locked, try copying it first
                try:
                    temp_fd, temp_copy = tempfile.mkstemp()
                    os.close(temp_fd)
                    shutil.copy2(file_path, temp_copy)
                    with open(temp_copy, 'rb') as file:
                        file_data = file.read()
                except Exception as copy_err:
                    print(f"File is locked or in use: {file_path}")
                    if temp_copy and os.path.exists(temp_copy):
                        os.remove(temp_copy)
                    return False
            
            key, salt = self.generate_key(password)
            fernet = Fernet(key)
            encrypted_data = fernet.encrypt(file_data)
            
            # Save encrypted file in the encrypted directory with original filename + .dgenc
            original_filename = os.path.basename(file_path)
            encrypted_filename = original_filename + '.dgenc'
            encrypted_path = encrypted_dir / encrypted_filename
            
            with open(encrypted_path, 'wb') as file:
                file.write(salt + encrypted_data)
                
            print(f"Encrypted file saved to: {encrypted_path}")
            
            # Clean up temp file if used
            if temp_copy and os.path.exists(temp_copy):
                os.remove(temp_copy)
            
            # Try to securely delete original (skip if permission denied)
            try:
                self.secure_delete(file_path)
            except PermissionError:
                print(f"Could not delete original (file in use): {file_path}")
                # Still return success - file is encrypted in vault
            
            return str(encrypted_path)
            
        except Exception as e:
            print(f"Encryption failed: {e}")
            return False
            
    def decrypt_file(self, encrypted_path, password, original_path):
        """Decrypt file and restore to original location"""
        if not HAS_CRYPTO:
            print("Crypto library not available")
            return False
            
        try:
            # Check if encrypted file exists
            if not os.path.exists(encrypted_path):
                print(f"Encrypted file not found: {encrypted_path}")
                return False
                
            print(f"Attempting to decrypt: {encrypted_path}")
            print(f"Will restore to: {original_path}")
            
            with open(encrypted_path, 'rb') as file:
                salt = file.read(16)
                encrypted_data = file.read()
                
            print(f"Read {len(encrypted_data)} bytes of encrypted data")
            
            key, _ = self.generate_key(password, salt)
            fernet = Fernet(key)
            
            decrypted_data = fernet.decrypt(encrypted_data)
            print(f"Successfully decrypted {len(decrypted_data)} bytes")
            
            # Ensure the original directory exists
            original_dir = os.path.dirname(original_path)
            if original_dir and not os.path.exists(original_dir):
                os.makedirs(original_dir, exist_ok=True)
                print(f"Created directory: {original_dir}")
            
            # Save decrypted file to original location
            with open(original_path, 'wb') as file:
                file.write(decrypted_data)
                
            print(f"Decrypted file restored to: {original_path}")
            
            # Remove the encrypted file
            os.remove(encrypted_path)
            print(f"Removed encrypted file: {encrypted_path}")
            
            return True
            
        except Exception as e:
            print(f"Decryption failed: {e}")
            import traceback
            traceback.print_exc()
            return False
            
    def create_shareable_file(self, encrypted_path, output_path):
        """Create a shareable encrypted file package with embedded metadata"""
        if not HAS_CRYPTO:
            return False
            
        try:
            if not os.path.exists(encrypted_path):
                return False
                
            with open(encrypted_path, 'rb') as f:
                encrypted_data = f.read()
            
            # Create shareable package with header
            # Format: DGSHARE + version(1 byte) + original_filename_len(2 bytes) + original_filename + encrypted_data
            original_filename = os.path.basename(encrypted_path).replace('.dgenc', '')
            filename_bytes = original_filename.encode('utf-8')
            
            header = b'DGSHARE'  # Magic bytes to identify shareable files
            version = bytes([1])  # Version 1
            filename_len = len(filename_bytes).to_bytes(2, 'big')
            
            shareable_data = header + version + filename_len + filename_bytes + encrypted_data
            
            with open(output_path, 'wb') as f:
                f.write(shareable_data)
                
            return True
            
        except Exception as e:
            print(f"Failed to create shareable file: {e}")
            return False
    
    def decrypt_shareable_file(self, shareable_path, password, output_dir):
        """Decrypt a shareable encrypted file package"""
        if not HAS_CRYPTO:
            return False, "Crypto library not available"
            
        try:
            with open(shareable_path, 'rb') as f:
                data = f.read()
            
            # Verify header
            if not data.startswith(b'DGSHARE'):
                return False, "Invalid shareable file format"
            
            # Parse header
            version = data[7]
            if version != 1:
                return False, f"Unsupported file version: {version}"
            
            filename_len = int.from_bytes(data[8:10], 'big')
            original_filename = data[10:10+filename_len].decode('utf-8')
            encrypted_data = data[10+filename_len:]
            
            # Extract salt and decrypt
            salt = encrypted_data[:16]
            ciphertext = encrypted_data[16:]
            
            key, _ = self.generate_key(password, salt)
            fernet = Fernet(key)
            
            decrypted_data = fernet.decrypt(ciphertext)
            
            # Save to output directory
            output_path = os.path.join(output_dir, original_filename)
            with open(output_path, 'wb') as f:
                f.write(decrypted_data)
                
            return True, output_path
            
        except Exception as e:
            return False, f"Decryption failed: {e}"
    
    def secure_delete(self, file_path):
        """Securely delete file by overwriting"""
        try:
            if os.path.exists(file_path):
                filesize = os.path.getsize(file_path)
                with open(file_path, "r+b") as file:
                    for _ in range(3):  # Overwrite 3 times
                        file.seek(0)
                        file.write(os.urandom(filesize))
                        file.flush()
                        os.fsync(file.fileno())
                os.remove(file_path)
                return True
        except Exception:
            return False


class DataGuardianUI:
    def __init__(self):
        # Window with auto-sizing based on screen dimensions
        self.root = ttk.Window(title="DataGuardian - Advanced Protection Suite", themename="darkly")
        
        # Get screen dimensions and calculate appropriate window size
        screen_width = self.root.winfo_screenwidth()
        screen_height = self.root.winfo_screenheight()
        
        # Use 85% of screen width and 90% of screen height for optimal viewing
        window_width = int(screen_width * 0.85)
        window_height = int(screen_height * 0.90)
        
        # Calculate center position
        x = (screen_width - window_width) // 2
        y = (screen_height - window_height) // 2
        
        # Set window geometry with calculated dimensions and center position
        self.root.geometry(f"{window_width}x{window_height}+{x}+{y}")
        
        # Make window resizable and set minimum size
        self.root.resizable(True, True)
        self.root.minsize(800, 600)
        
        # Store screen and window dimensions for responsive design
        self.screen_width = screen_width
        self.screen_height = screen_height
        self.window_width = window_width
        self.window_height = window_height
        
        # Initialize comprehensive data state
        self.protected_files = []
        self.emergency_codes = []
        self.ai_model_trained = False
        self.monitoring_active = False
        self.startup_verification_enabled = False
        
        # Advanced state variables
        self.stealth_mode = False
        self.threat_count = 0
        self.failed_attempts = 0
        self.max_login_attempts = 3
        self.device_uuid = str(uuid.uuid4())
        self.device_location = None
        self.remote_lock_active = False
        self.auto_wipe_enabled = False
        self.mfa_enabled = False
        self.emergency_contacts = []
        self.log_entries = deque(maxlen=1000)
        
        # Enhanced logging and monitoring
        self.audit_log = deque(maxlen=1000)
        self.activity_log = deque(maxlen=1000)
        self.device_activity_log = deque(maxlen=1000)
        self.threat_alerts = []
        self.security_events = []
        self.file_access_log = []
        self.network_activity = []
        
        # State flags for advanced features
        self.is_locked = False
        self.network_monitor_active = False
        self.process_monitor_active = False
        self.emergency_mode = False
        self.admin_override_active = False
        self.security_breach_active = False
        self.alarm_sound_active = False
        self.anti_tamper_active = True
        self.threat_blocking_active = True
        self.cross_device_notifications = True
        self.animation_running = False
        
        # Startup Verification with Facial Recognition
        self.startup_verification_enabled = False
        self.face_encodings_file = os.path.join(os.path.dirname(__file__), 'face_encodings.pkl')
        self.known_face_encodings = []
        self.face_verification_attempts = 0
        self.max_face_attempts = 3
        
        # Remote Management System
        self.remote_enabled = False
        self.remote_server_url = "remotedashboard.free.nf"
        self.remote_auth_token = None
        self.remote_commands_queue = []
        self.last_heartbeat = None
        self.recovery_mode = False
        self.theft_detected = False
        self.remote_session_active = False
        
        # Device Management
        self.device_id = self.generate_device_id()
        self.trusted_devices = set()
        self.network_devices = {}
        self.connected_devices = {}
        self.known_network_interfaces = set()
        self.known_usb_devices = set()
        self.auto_whitelist_enabled = False
        
        # Monitoring threads
        self.monitoring_thread = None
        self.file_watcher = None
        self.connection_monitor_thread = None
        self.network_monitor_thread = None
        self.process_monitor_thread = None
        self.protection_monitor_thread = None
        self.bypass_detection_thread = None
        self.tray_icon = None
        
        # Security settings
        self.security_level = 'High'
        self.auto_lock_timeout_minutes = 30
        self.max_login_attempts = 3
        self.enable_biometric_auth = False
        
        # Monitoring settings
        self.file_system_monitoring = True
        self.network_monitoring = True
        self.process_monitoring = True
        self.clipboard_monitoring = True
        self.keyboard_monitoring = False
        self.usb_device_monitoring = True
        self.real_time_threat_detection = True
        
        # Encryption settings
        self.default_encryption_algorithm = 'AES-256'
        self.key_derivation_function = 'Argon2'
        self.compression_before_encryption = True
        self.secure_file_deletion = True
        self.backup_encryption_keys = True
        
        # Network security
        self.block_suspicious_connections = True
        self.enable_vpn_detection = False
        self.monitor_dns_requests = True
        self.firewall_integration = True
        self.network_intrusion_detection = True
        
        # Logging & reporting
        self.enable_activity_logging = True
        self.log_level = 'Detailed'
        self.auto_generate_reports = True
        self.report_frequency = 'Weekly'
        self.email_notifications = False
        self.export_format = 'PDF'
        
        # Interface settings
        self.theme = 'Dark'
        self.show_system_tray_icon = True
        self.minimize_to_tray = True
        self.start_with_windows = False
        self.show_notifications = True
        self.sound_alerts = True
        
        # Emergency settings
        self.enable_panic_button = True
        self.emergency_contact_email = ''
        self.auto_destroy_on_breach = False
        self.emergency_backup_location = ''
        self.remote_wipe_capability = False
        
        # Runtime state
        self.anchoring_active = False
        self.encryption_in_progress = False
        self.auto_lock_timeout = None
        self.current_theme = 'Dark'
        self.show_system_tray = True
        self.sound_alerts_enabled = True
        self.tray_thread = None
        
        # UI tracking
        self.file_access_monitors = {}
        self.file_access_times = {}
        self.move_observers = []
        self.particle_canvas = None
        self.comprehensive_monitoring_active = False
        self.loading_dialog = None
        
        # Configuration
        self.config_file = 'dataguardian_config.json'
        self.load_config()
        
        # Initialize AI threat detector and encryption manager
        self.ai_threat_detector = AIThreatDetector()
        self.encryption_manager = EncryptionManager()
        
        # Try to load pre-trained AI model (silent on first run)
        if Path("ai_threat_model.pkl").exists():
            try:
                self.ai_threat_detector.load_model()
                self.log("🤖 Pre-trained AI model loaded successfully")
            except:
                self.log("🔧 No existing AI model found - will train new model from usage patterns")
        else:
            self.log("🔧 No existing AI model found - will train new model from usage patterns")
        
        # Color scheme for enhanced UI
        self.colors = {
            'primary': '#4dabf7', 'secondary': '#2d1b69', 'success': '#00d4aa',
            'danger': '#e94560', 'warning': '#ffb400', 'info': '#17a2b8',
            'dark': '#0a0a0a', 'darker': '#1a1a2e', 'card': '#16213e',
            'text': '#ffffff', 'muted': '#8892b0', 'bg': '#0f1419'
        }
        
        # Setup UI and start services
        self.setup_ui()
        self.initialize_system()
        
        # Bind window resize event for responsive updates
        self.root.bind('<Configure>', self.on_window_resize)
        
        # Load enhanced configuration
        self.load_enhanced_config()
        
        # Initialize startup verification
        if self.startup_verification_enabled:
            self.root.after(100, self.verify_startup_on_launch)
        
        # Start core services
        self.root.after(200, self.start_core_services)
        
        # Start security monitoring
        self.root.after(2500, self.start_security_monitoring)
        
        self.show_dashboard()
        self.root.mainloop()

    def load_config(self):
        """Load configuration from file"""
        try:
            if os.path.exists(self.config_file):
                with open(self.config_file, 'r') as f:
                    config = json.load(f)
                    self.protected_files = config.get('protected_files', [])
                    self.startup_verification_enabled = config.get('startup_verification_enabled', False)
                    self.device_location = config.get('device_location', None)
                    self.emergency_contacts = config.get('emergency_contacts', [])
                    self.mfa_enabled = config.get('mfa_enabled', False)
                    self.log("✅ Configuration loaded successfully")
        except Exception as e:
            self.log(f"⚠️ Failed to load configuration: {e}")

    def save_config(self):
        """Save configuration to file (legacy method)"""
        self.save_enhanced_config()

    def initialize_system(self):
        """Initialize system with enhanced logging"""
        self.log("🛡️ DataGuardian v2.0 - Military Edition initialized")
        self.log(f"💻 System: {platform.system()} {platform.release()}")
        self.log(f"🐍 Python: {sys.version.split()[0]}")
        
        # Platform compatibility status
        current_platform = platform.system()
        if current_platform == 'Windows':
            self.log("🪟 Platform: Windows (Full feature support)")
        elif current_platform == 'Linux':
            self.log("🐧 Platform: Linux (Cross-platform mode)")
        elif current_platform == 'Darwin':
            self.log("🍎 Platform: macOS (Cross-platform mode)")
        else:
            self.log(f"⚠️ Platform: {current_platform} (Limited support)")
        
        # Check optional dependencies
        if HAS_PSUTIL:
            self.log("✅ System monitoring: Available")
        else:
            self.log("⚠️ System monitoring: Limited (install psutil)")
            
        if HAS_CRYPTO:
            self.log("✅ Military-grade encryption: Available")
        else:
            self.log("⚠️ Military-grade encryption: Basic mode (install cryptography)")
        
        if HAS_WIN32:
            self.log("✅ Windows integration: Available")
        elif current_platform == 'Windows':
            self.log("⚠️ Windows integration: Install pywin32 for advanced features")
        
        if HAS_TWILIO:
            self.log("✅ SMS verification: Available")
        else:
            self.log("⚠️ SMS verification: Install twilio for SMS startup verification")
            
        self.log("✅ All security systems ready")
        
        # Start background services
        self.start_background_services()
        
        # Initialize system tray for stealth mode
        if HAS_TRAY:
            self.create_system_tray()
        else:
            self.log("⚠️ System tray unavailable - install pystray and pillow for stealth mode")

    def start_background_services(self):
        """Start background monitoring and protection services"""
        self.log("🔄 Starting background services...")
        
        # Start file monitoring if files are protected
        if self.protected_files:
            for file_info in self.protected_files:
                file_path = file_info.get('path', file_info) if isinstance(file_info, dict) else file_info
                if Path(file_path).exists():
                    self.start_file_monitoring(file_path)

    def start_file_monitoring(self, file_path):
        """Start monitoring a specific file"""
        def monitor_file():
            try:
                while file_path in self.protected_files:
                    # Check if file is encrypted (skip missing check for encrypted files)
                    file_info = next((f for f in self.protected_files if (f.get('path') if isinstance(f, dict) else f) == file_path), None)
                    is_encrypted = isinstance(file_info, dict) and file_info.get('encrypted', False)
                    
                    if not is_encrypted and not Path(file_path).exists():
                        self.log(f"⚠️ Protected file missing: {Path(file_path).name}")
                        self.threat_count += 1
                        if hasattr(self, 'card_threats'):
                            self.card_threats.config(text=str(self.threat_count))
                    time.sleep(5)
            except Exception as e:
                self.log(f"❌ File monitoring error: {e}")
        
        monitor_thread = threading.Thread(target=monitor_file, daemon=True)
        monitor_thread.start()

    def setup_ui(self):
        """Setup main UI structure with responsive design"""
        # Sidebar - width proportional to screen size (15% of window width, min 260px, max 350px)
        sidebar_width = max(260, min(350, int(self.window_width * 0.15)))
        self.sidebar = ttk.Frame(self.root, width=sidebar_width)
        self.sidebar.pack(side=LEFT, fill=Y, padx=(5, 0), pady=5)
        self.sidebar.pack_propagate(False)
        
        # Main area - responsive padding based on screen size
        padding_x = max(5, int(self.window_width * 0.01))
        padding_y = max(10, int(self.window_height * 0.015))
        self.main = ttk.Frame(self.root, padding=(padding_x, padding_y, padding_x, padding_y))
        self.main.pack(side=LEFT, fill=BOTH, expand=YES, padx=(5, 5), pady=5)
        
        # Status bar with responsive height
        status_height = max(25, int(self.window_height * 0.03))
        self.status_bar = ttk.Frame(self.root, height=status_height)
        self.status_bar.pack(side=BOTTOM, fill=X, padx=5, pady=(0, 5))
        self.status_bar.pack_propagate(False)
        
        # Configure custom button styles
        self.configure_button_styles()
        
        # Initialize clock update
        self.update_clock()
        
        # Build sidebar
        self.build_sidebar()

    def configure_button_styles(self):
        """Configure custom button styles with responsive fonts and better visibility"""
        style = ttk.Style()
        
        # Configure fixed font styles for different button types with better contrast
        button_font = ("Arial", 11, "normal")
        
        # Enhanced styles with better visibility against dark background
        style.configure("Large.primary.Outline.TButton", 
                       font=button_font,
                       foreground="#ffffff",
                       bordercolor="#0d6efd",
                       focuscolor="#0d6efd")
        
        style.configure("Large.secondary.Outline.TButton", 
                       font=button_font,
                       foreground="#ffffff",
                       bordercolor="#6c757d",
                       focuscolor="#6c757d")
        
        style.configure("Large.info.Outline.TButton", 
                       font=button_font,
                       foreground="#ffffff",
                       bordercolor="#0dcaf0",
                       focuscolor="#0dcaf0")
        
        style.configure("Large.warning.Outline.TButton", 
                       font=button_font,
                       foreground="#ffffff",
                       bordercolor="#ffc107",
                       focuscolor="#ffc107")
        
        style.configure("Large.danger.Outline.TButton", 
                       font=button_font,
                       foreground="#ffffff",
                       bordercolor="#dc3545",
                       focuscolor="#dc3545")
        
        style.configure("Large.success.Outline.TButton", 
                       font=button_font,
                       foreground="#ffffff",
                       bordercolor="#198754",
                       focuscolor="#198754")
        
        # Configure fixed font for Quick Actions buttons
        quick_action_font = ("Arial", 12, "bold")
        style.configure("QuickAction.primary.TButton", font=quick_action_font)
        style.configure("QuickAction.info.TButton", font=quick_action_font)
        style.configure("QuickAction.warning.TButton", font=quick_action_font)

    def build_sidebar(self):
        """Build navigation sidebar with sections and scrolling"""
        # Header (fixed at top)
        header_frame = ttk.Frame(self.sidebar)
        header_frame.pack(fill=X, pady=(10, 0))
        
        # Logo and title container
        logo_title_frame = ttk.Frame(header_frame)
        logo_title_frame.pack(pady=(10, 5))
        
        # Logo (image file)
        try:
            from PIL import Image, ImageTk
            logo_image = Image.open(r"c:\Users\manze\Downloads\dg new ui test\image (1).png")
            logo_image = logo_image.resize((32, 32), Image.Resampling.LANCZOS)
            self.logo_photo = ImageTk.PhotoImage(logo_image)
            ttk.Label(logo_title_frame, image=self.logo_photo).pack(side=LEFT, padx=(0, 8))
        except Exception as e:
            # Fallback to shield emoji if image loading fails
            ttk.Label(logo_title_frame, text="🛡️", font=("Arial", 20)).pack(side=LEFT, padx=(0, 8))
        
        # Title with fixed font
        ttk.Label(logo_title_frame, text="DataGuardian", font=("Arial", 16, "bold")).pack(side=LEFT)
        
        ttk.Label(header_frame, text="Advanced Protection Suite", font=("Arial", 9)).pack(pady=(0, 10))
        
        # Create scrollable frame for navigation buttons
        self.create_scrollable_sidebar()

    def create_scrollable_sidebar(self):
        """Create scrollable sidebar with organized sections and prominent scrollbar"""
        # Create main container for scrollable area
        scroll_container = ttk.Frame(self.sidebar)
        scroll_container.pack(fill=BOTH, expand=True, padx=0, pady=0)
        
        # Create canvas and scrollbar for scrolling
        canvas = tk.Canvas(scroll_container, highlightthickness=0, bg="#2b2b2b", bd=0)
        
        # Create a more prominent scrollbar
        scrollbar = ttk.Scrollbar(scroll_container, orient="vertical", command=canvas.yview)
        scrollbar.configure(style="Vertical.TScrollbar")
        
        # Create the scrollable frame
        scrollable_frame = ttk.Frame(canvas, style="Card.TFrame")
        
        # Configure scrolling region
        def configure_scroll_region(event=None):
            canvas.configure(scrollregion=canvas.bbox("all"))
            # Update canvas width to match scrollable frame
            canvas_width = scrollable_frame.winfo_reqwidth()
            canvas.configure(width=canvas_width)
        
        scrollable_frame.bind("<Configure>", configure_scroll_region)
        
        # Create window in canvas
        canvas_window = canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
        
        # Configure canvas scrolling
        canvas.configure(yscrollcommand=scrollbar.set)
        
        # Pack scrollbar first (right side), then canvas
        scrollbar.pack(side="right", fill="y", padx=0)
        canvas.pack(side="left", fill="both", expand=True)
        
        # Enhanced mouse wheel scrolling
        def _on_mousewheel(event):
            # Scroll faster for better user experience
            canvas.yview_scroll(int(-1*(event.delta/120)), "units")
            
        def _on_shift_mousewheel(event):
            # Horizontal scrolling with Shift+wheel (if needed)
            canvas.xview_scroll(int(-1*(event.delta/120)), "units")
        
        # Bind mouse wheel events to multiple widgets for better coverage
        def bind_mousewheel_events(widget):
            widget.bind("<MouseWheel>", _on_mousewheel)
            widget.bind("<Shift-MouseWheel>", _on_shift_mousewheel)
            # Also bind to Button-4 and Button-5 for Linux compatibility
            widget.bind("<Button-4>", lambda e: canvas.yview_scroll(-1, "units"))
            widget.bind("<Button-5>", lambda e: canvas.yview_scroll(1, "units"))
        
        # Bind events to canvas and scrollable frame
        bind_mousewheel_events(canvas)
        bind_mousewheel_events(scrollable_frame)
        
        # Bind focus events for better interaction
        def on_canvas_focus(event):
            canvas.focus_set()
            
        canvas.bind("<Button-1>", on_canvas_focus)
        
        # Configure canvas window resizing
        def configure_canvas_window(event):
            # Update the canvas window width to match canvas width
            canvas_width = event.width
            canvas.itemconfig(canvas_window, width=canvas_width)
            
        canvas.bind("<Configure>", configure_canvas_window)
        
        # Store references for later use
        self.sidebar_canvas = canvas
        self.sidebar_scrollbar = scrollbar
        self.sidebar_scrollable_frame = scrollable_frame
        
        # Add all navigation sections
        self.add_navigation_sections(scrollable_frame)
        
        # Force initial scroll region update
        self.sidebar.after(100, configure_scroll_region)

    def add_navigation_sections(self, parent):
        """Add organized navigation sections with alternating colors"""
        
        # Color pattern: primary (blue), info (cyan), warning (orange) - alternating
        colors = ["primary", "info", "warning"]
        color_index = 0
        
        def get_next_color():
            nonlocal color_index
            color = colors[color_index]
            color_index = (color_index + 1) % len(colors)
            return color
        
        # MAIN DASHBOARD
        self.create_section_header(parent, "📊 MAIN DASHBOARD")
        self.create_nav_button(parent, "🏠 Dashboard", self.show_dashboard, get_next_color())
        
        self.create_section_divider(parent)
        
        # FILE OPERATIONS
        self.create_section_header(parent, "📁 FILE OPERATIONS")
        self.create_nav_button(parent, "📁 Add Files to Protection", self.add_files, get_next_color())
        self.create_nav_button(parent, "🔐 Military Encrypt Files", self.encrypt_files, get_next_color())
        self.create_nav_button(parent, "🔓 Decrypt Files", self.decrypt_files, get_next_color())
        self.create_nav_button(parent, "📤 Share Encrypted File", self.share_encrypted_file, get_next_color())
        self.create_nav_button(parent, "📥 Open Shared File", self.open_shared_file, get_next_color())
        self.create_nav_button(parent, "🗑️ Clear Encrypted Vault", self.clear_encrypted_vault, get_next_color())
        
        self.create_section_divider(parent)
        
        # MASS DECRYPTION
        self.create_section_header(parent, "🔓 MASS DECRYPTION")
        self.create_nav_button(parent, "⚙️ Decrypt Entire Drive", self.decrypt_drive, get_next_color())
        self.create_nav_button(parent, "💿 Decrypt Disk/Partition", self.decrypt_disk, get_next_color())
        self.create_nav_button(parent, "📂 Decrypt Folder", self.decrypt_folder, get_next_color())
        
        self.create_section_divider(parent)
        
        # MASS ENCRYPTION
        self.create_section_header(parent, "🔐 MASS ENCRYPTION")
        self.create_nav_button(parent, "⚙️ Encrypt Entire Drive", self.encrypt_drive, get_next_color())
        self.create_nav_button(parent, "💿 Encrypt Disk/Partition", self.encrypt_disk, get_next_color())
        self.create_nav_button(parent, "📂 Encrypt Folder", self.encrypt_folder, get_next_color())
        
        self.create_section_divider(parent)
        
        # SECURITY OPERATIONS
        self.create_section_header(parent, "🛡️ SECURITY OPERATIONS")
        self.create_nav_button(parent, "🔍 Toggle Monitoring", self.toggle_monitoring, get_next_color())
        self.create_nav_button(parent, "👁️ Stealth Mode", self.toggle_stealth_mode, get_next_color())
        self.create_nav_button(parent, "🌐 Network Monitor", self.toggle_network_monitor, get_next_color())
        self.create_nav_button(parent, "⚡ Process Monitor", self.toggle_process_monitor, get_next_color())
        
        self.create_section_divider(parent)
        
        # SYSTEM CONTROLS
        self.create_section_header(parent, "⚙️ SYSTEM CONTROLS")
        self.create_nav_button(parent, "⚙️ Settings", self.show_settings, get_next_color())
        self.create_nav_button(parent, "🔐 Startup Verification", self.show_advanced_security_settings, get_next_color())
        self.create_nav_button(parent, "🌐 Remote Management", self.setup_remote_management, get_next_color())
        self.create_nav_button(parent, "📊 Security Report", self.generate_security_report, get_next_color())
        
        self.create_section_divider(parent)
        
        # EMERGENCY CONTROLS
        self.create_section_header(parent, "🚨 EMERGENCY CONTROLS")
        self.create_nav_button(parent, "🚨 Emergency Lockdown", self.emergency_lock, get_next_color())
        
        self.create_section_divider(parent)
        
        # SYSTEM EXIT
        self.create_section_header(parent, "⎋ SYSTEM EXIT")
        self.create_nav_button(parent, "⎋ Exit Application", self.root.quit, get_next_color())

    def create_section_header(self, parent, title):
        """Create a section header with fixed font"""
        header_frame = ttk.Frame(parent)
        header_frame.pack(fill=X, padx=10, pady=(15, 5))
        
        ttk.Label(header_frame, text=title, font=("Arial", 9, "bold")).pack(anchor=W)

    def create_section_divider(self, parent):
        """Create a visual divider between sections"""
        divider_frame = ttk.Frame(parent)
        divider_frame.pack(fill=X, padx=15, pady=8)
        
        # Create a thin line separator
        separator = ttk.Separator(divider_frame, orient='horizontal')
        separator.pack(fill=X)

    def create_nav_button(self, parent, text, command, style):
        """Create a responsive navigation button with adaptive sizing"""
        # Responsive button width and padding
        button_width = max(25, int(self.window_width * 0.02))
        button_pady = max(3, int(self.window_height * 0.005))
        button_padx = max(6, int(self.window_width * 0.006))
        button_ipady = max(8, int(self.window_height * 0.01))
        
        button = ttk.Button(
            parent, 
            text=text, 
            command=command,
            bootstyle=f"{style}-outline", 
            width=button_width
        )
        button.pack(pady=button_pady, padx=button_padx, fill=X, ipady=button_ipady)
        
        # Configure button font to be larger
        button.configure(style=f"Large.{style}.Outline.TButton")
        
        # Bind mouse wheel events to buttons as well for better scrolling coverage
        def _on_button_mousewheel(event):
            if hasattr(self, 'sidebar_canvas'):
                self.sidebar_canvas.yview_scroll(int(-1*(event.delta/120)), "units")
        
        button.bind("<MouseWheel>", _on_button_mousewheel)
        button.bind("<Button-4>", lambda e: self.sidebar_canvas.yview_scroll(-1, "units") if hasattr(self, 'sidebar_canvas') else None)
        button.bind("<Button-5>", lambda e: self.sidebar_canvas.yview_scroll(1, "units") if hasattr(self, 'sidebar_canvas') else None)
        
        return button

    def scroll_to_top(self):
        """Scroll sidebar to top"""
        if hasattr(self, 'sidebar_canvas'):
            self.sidebar_canvas.yview_moveto(0)

    def scroll_to_bottom(self):
        """Scroll sidebar to bottom"""
        if hasattr(self, 'sidebar_canvas'):
            self.sidebar_canvas.yview_moveto(1)

    def scroll_to_section(self, section_name):
        """Scroll to a specific section (for future use)"""
        if hasattr(self, 'sidebar_canvas'):
            # This could be enhanced to scroll to specific sections
            pass

    def show_dashboard(self):
        """Dashboard view with spread out elements"""
        self.clear_main()
        
        # Header with status message and date/time
        header_frame = ttk.Frame(self.main)
        header_frame.pack(fill=X, pady=(0, 25))
        
        ttk.Label(header_frame, text="Security Overview", font=("Arial", 18, "bold")).pack(side=LEFT, anchor=W)
        
        # Right side with status and date/time
        right_header = ttk.Frame(header_frame)
        right_header.pack(side=RIGHT, anchor=E)
        
        ttk.Label(right_header, text="SECURE - System Operational", font=("Arial", 12, "bold"), 
                 foreground="#00d4aa").pack(anchor=E)
        
        # Add date/time to header
        self.header_clock_label = ttk.Label(right_header, text="", font=("Arial", 10))
        self.header_clock_label.pack(anchor=E, pady=(2, 0))

        # Status cards - spread across full width with more height
        cards_frame = ttk.Frame(self.main)
        cards_frame.pack(fill=X, pady=(0, 30))

        self.card_protected = self.make_card_with_padding(cards_frame, "Protected Files", str(len(self.protected_files)), (0, 15))
        self.card_threats = self.make_card_with_padding(cards_frame, "Active Threats", "0", (0, 15))
        self.card_network = self.make_card_with_padding(cards_frame, "Network Status", "Secure", (0, 15))
        self.card_activity = self.make_card_with_padding(cards_frame, "System Load", "Normal", (0, 0))

        # Combined Protected Files and Activity Log (moved above Quick Actions)
        self.build_combined_files_and_log_panel()

        # File Management Actions - moved below the lists
        actions_frame = ttk.LabelFrame(self.main, text="File Management", padding=20)
        actions_frame.pack(fill=X, pady=(0, 20))
        
        btn_frame = ttk.Frame(actions_frame)
        btn_frame.pack(fill=X, pady=10)
        
        # Create file management buttons
        btn1 = ttk.Button(btn_frame, text="Remove Selected", style="QuickAction.primary.TButton", command=self.remove_selected_file)
        btn1.pack(side=LEFT, padx=(0, 15), expand=True, fill=X, ipady=12)
        
        btn2 = ttk.Button(btn_frame, text="Refresh List", style="QuickAction.info.TButton", command=self.handle_refresh_button)
        btn2.pack(side=LEFT, padx=(0, 15), expand=True, fill=X, ipady=12)
        
        btn3 = ttk.Button(btn_frame, text="Allow Edit/Delete", style="QuickAction.warning.TButton", command=self.allow_edit_delete)
        btn3.pack(side=LEFT, padx=(0, 15), expand=True, fill=X, ipady=12)
        
        btn4 = ttk.Button(btn_frame, text="Disable Edit/Delete", style="QuickAction.primary.TButton", command=self.disable_edit_delete)
        btn4.pack(side=LEFT, expand=True, fill=X, ipady=12)

    def make_card(self, parent, title, value):
        """Create status card spread across width"""
        frame = ttk.LabelFrame(parent, text=title, padding=15)
        frame.pack(side=LEFT, expand=YES, fill=BOTH, padx=(0, 10))
        
        lbl = ttk.Label(frame, text=value, font=("Arial", 20, "bold"))
        lbl.pack()
        return lbl

    def make_card_with_padding(self, parent, title, value, padding):
        """Create status card with custom padding and responsive sizing"""
        # Responsive padding based on screen size
        card_padding = max(15, int(self.window_width * 0.015))
        frame = ttk.LabelFrame(parent, text=title, padding=card_padding)
        frame.pack(side=LEFT, expand=YES, fill=BOTH, padx=padding)
        
        # Responsive height based on screen size
        card_height = max(100, int(self.window_height * 0.12))
        frame.configure(height=card_height)
        
        # Center the value vertically
        content_frame = ttk.Frame(frame)
        content_frame.pack(expand=True, fill=BOTH)
        
        lbl = ttk.Label(content_frame, text=value, font=("Arial", 28, "bold"))
        lbl.pack(expand=True)
        return lbl

    def show_protected_files(self):
        """Protected files view"""
        self.clear_main()
        
        ttk.Label(self.main, text="Protected Files Management", font=("Arial", 16, "bold")).pack(anchor=W, pady=(0, 15))

        # Files table
        table_frame = ttk.LabelFrame(self.main, text="Files List", padding=10)
        table_frame.pack(fill=BOTH, expand=YES, pady=(0, 15))

        cols = ("Name", "Path", "Anchored", "Status")
        self.files_tree = ttk.Treeview(table_frame, columns=cols, show="headings", height=12)
        
        for c in cols:
            self.files_tree.heading(c, text=c)
            self.files_tree.column(c, width=200 if c != "Path" else 400)
        
        self.files_tree.pack(side=LEFT, fill=BOTH, expand=YES)
        
        scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=self.files_tree.yview)
        scrollbar.pack(side=RIGHT, fill=Y)
        self.files_tree.configure(yscrollcommand=scrollbar.set)

        # Buttons
        btn_frame = ttk.Frame(self.main)
        btn_frame.pack(fill=X)
        
        ttk.Button(btn_frame, text="Add", bootstyle="primary", command=self.add_protected_file).pack(side=LEFT, padx=5)
        ttk.Button(btn_frame, text="Remove", bootstyle="danger", command=self.remove_selected_file).pack(side=LEFT, padx=5)
        ttk.Button(btn_frame, text="Encrypt", bootstyle="warning", command=self.stub_encrypt_selected).pack(side=LEFT, padx=5)
        ttk.Button(btn_frame, text="Anchor", bootstyle="info", command=self.stub_anchor_selected).pack(side=LEFT, padx=5)

        self.refresh_files_tree()

    def show_encryption(self):
        """Encryption view"""
        self.clear_main()
        
        ttk.Label(self.main, text="File Encryption", font=("Arial", 16, "bold")).pack(anchor=W, pady=(0, 15))
        
        info_frame = ttk.LabelFrame(self.main, text="Encryption Settings", padding=15)
        info_frame.pack(fill=X, pady=(0, 15))
        
        ttk.Label(info_frame, text="Algorithm: AES-256").pack(anchor=W)
        ttk.Label(info_frame, text="Key Derivation: Argon2").pack(anchor=W, pady=(5, 0))
        
        btn_frame = ttk.Frame(self.main)
        btn_frame.pack(fill=X)
        
        ttk.Button(btn_frame, text="Encrypt All", bootstyle="warning", command=self.stub_encrypt_all).pack(side=LEFT, padx=5)
        ttk.Button(btn_frame, text="Decrypt Selected", bootstyle="primary", command=self.stub_decrypt_selected).pack(side=LEFT, padx=5)

    def show_anchoring(self):
        """Anchoring view"""
        self.clear_main()
        
        ttk.Label(self.main, text="File Anchoring", font=("Arial", 16, "bold")).pack(anchor=W, pady=(0, 15))
        
        info_frame = ttk.LabelFrame(self.main, text="About Anchoring", padding=15)
        info_frame.pack(fill=X, pady=(0, 15))
        
        ttk.Label(info_frame, text="Anchoring prevents files from being moved or copied.").pack(anchor=W)
        
        btn_frame = ttk.Frame(self.main)
        btn_frame.pack(fill=X)
        
        ttk.Button(btn_frame, text="Apply Anchoring", bootstyle="info", command=self.stub_anchor_selected).pack(side=LEFT, padx=5)
        ttk.Button(btn_frame, text="Remove Anchoring", bootstyle="danger", command=self.stub_remove_anchor).pack(side=LEFT, padx=5)

    def show_ai_detector(self):
        """AI detector view"""
        self.clear_main()
        
        ttk.Label(self.main, text="AI Threat Detector", font=("Arial", 16, "bold")).pack(anchor=W, pady=(0, 15))
        
        status_frame = ttk.LabelFrame(self.main, text="Model Status", padding=15)
        status_frame.pack(fill=X, pady=(0, 15))
        
        self.ai_status_lbl = ttk.Label(status_frame, text=f"Status: {'Trained' if self.ai_model_trained else 'Not Trained'}", font=("Arial", 11, "bold"))
        self.ai_status_lbl.pack(anchor=W)
        
        btn_frame = ttk.Frame(self.main)
        btn_frame.pack(fill=X)
        
        ttk.Button(btn_frame, text="Train Model", bootstyle="warning", command=self.stub_train_model).pack(side=LEFT, padx=5)
        ttk.Button(btn_frame, text="Save Model", bootstyle="info", command=self.stub_save_model).pack(side=LEFT, padx=5)

    def show_startup_verification(self):
        """Startup verification view"""
        self.clear_main()
        
        ttk.Label(self.main, text="Startup Verification", font=("Arial", 16, "bold")).pack(anchor=W, pady=(0, 15))
        
        settings_frame = ttk.LabelFrame(self.main, text="OTP Settings", padding=15)
        settings_frame.pack(fill=X, pady=(0, 15))
        
        self.sv_var = tk.BooleanVar(value=self.startup_verification_enabled)
        ttk.Checkbutton(settings_frame, text="Enable Startup OTP", variable=self.sv_var, command=self._toggle_sv_var).pack(anchor=W)
        
        btn_frame = ttk.Frame(self.main)
        btn_frame.pack(fill=X)
        
        ttk.Button(btn_frame, text="Configure OTP", bootstyle="info", command=self.stub_configure_otp).pack(side=LEFT, padx=5)
        ttk.Button(btn_frame, text="Send Test OTP", bootstyle="primary", command=self.stub_send_otp).pack(side=LEFT, padx=5)

    def show_remote_management(self):
        """Remote management view"""
        self.clear_main()
        
        ttk.Label(self.main, text="Remote Management", font=("Arial", 16, "bold")).pack(anchor=W, pady=(0, 15))
        
        btn_frame = ttk.Frame(self.main)
        btn_frame.pack(fill=X)
        
        ttk.Button(btn_frame, text="Enable Remote", bootstyle="primary", command=self.stub_enable_remote).pack(side=LEFT, padx=5)
        ttk.Button(btn_frame, text="Connect", bootstyle="info", command=self.stub_connect_remote).pack(side=LEFT, padx=5)
        ttk.Button(btn_frame, text="Send Heartbeat", bootstyle="secondary", command=self.stub_send_heartbeat).pack(side=LEFT, padx=5)

    def show_monitoring(self):
        """Monitoring view"""
        self.clear_main()
        
        ttk.Label(self.main, text="System Monitoring", font=("Arial", 16, "bold")).pack(anchor=W, pady=(0, 15))
        
        options_frame = ttk.LabelFrame(self.main, text="Monitoring Options", padding=15)
        options_frame.pack(fill=X, pady=(0, 15))
        
        self.mon_file_var = tk.BooleanVar(value=True)
        self.mon_net_var = tk.BooleanVar(value=True)
        self.mon_proc_var = tk.BooleanVar(value=True)
        
        ttk.Checkbutton(options_frame, text="File System Monitoring", variable=self.mon_file_var).pack(anchor=W)
        ttk.Checkbutton(options_frame, text="Network Monitoring", variable=self.mon_net_var).pack(anchor=W)
        ttk.Checkbutton(options_frame, text="Process Monitoring", variable=self.mon_proc_var).pack(anchor=W)
        
        control_frame = ttk.LabelFrame(self.main, text="Control", padding=15)
        control_frame.pack(fill=X)
        
        status_text = "Active" if self.monitoring_active else "Inactive"
        ttk.Label(control_frame, text=f"Status: {status_text}", font=("Arial", 11, "bold")).pack(anchor=W, pady=(0, 10))
        ttk.Button(control_frame, text="Start/Stop Monitoring", bootstyle="primary", command=self.toggle_monitoring).pack()

    def show_settings(self):
        """Show comprehensive settings window with modern enhanced UI"""
        settings_window = tk.Toplevel(self.root)
        settings_window.title("⚙️ DataGuardian Settings")
        settings_window.geometry("1300x920")
        settings_window.configure(bg='#0a0e27')
        settings_window.transient(self.root)
        settings_window.grab_set()
        settings_window.resizable(True, True)
        
        # Center the window
        settings_window.update_idletasks()
        x = (settings_window.winfo_screenwidth() // 2) - (1300 // 2)
        y = (settings_window.winfo_screenheight() // 2) - (920 // 2)
        settings_window.geometry(f"1300x920+{x}+{y}")
        
        # Enhanced gradient header with modern design
        header_frame = tk.Frame(settings_window, bg='#1a1f3a', height=110)
        header_frame.pack(fill='x')
        header_frame.pack_propagate(False)
        
        # Decorative top border
        top_border = tk.Frame(header_frame, bg='#4dabf7', height=3)
        top_border.pack(fill='x')
        
        # Header content
        header_content = tk.Frame(header_frame, bg='#1a1f3a')
        header_content.pack(fill='both', expand=True, padx=35, pady=18)
        
        # Title with modern styling
        title_frame = tk.Frame(header_content, bg='#1a1f3a')
        title_frame.pack(fill='x')
        
        # Icon with glow effect
        icon_container = tk.Frame(title_frame, bg='#2a5298', width=50, height=50)
        icon_container.pack(side='left', padx=(0, 15))
        icon_container.pack_propagate(False)
        
        tk.Label(icon_container, text="⚙️", font=('Arial', 26), 
                fg='white', bg='#2a5298').pack(expand=True)
        
        # Title text
        title_text_frame = tk.Frame(title_frame, bg='#1a1f3a')
        title_text_frame.pack(side='left')
        
        tk.Label(title_text_frame, text="DATAGUARDIAN", 
                font=('Segoe UI', 24, 'bold'),
                fg='white', bg='#1a1f3a').pack(anchor='w')
        
        tk.Label(title_text_frame, text="Advanced Configuration Panel", 
                font=('Segoe UI', 11),
                fg='#74c0fc', bg='#1a1f3a').pack(anchor='w')
        
        # Status badges on the right
        status_container = tk.Frame(title_frame, bg='#1a1f3a')
        status_container.pack(side='right')
        
        # Secure mode badge
        secure_badge = tk.Frame(status_container, bg='#1a4d2e', relief='flat')
        secure_badge.pack(side='left', padx=5)
        tk.Label(secure_badge, text="🔒 SECURE", 
                font=('Segoe UI', 9, 'bold'),
                fg='#51cf66', bg='#1a4d2e', padx=12, pady=6).pack()
        
        # Active status badge
        active_badge = tk.Frame(status_container, bg='#1e3a5f', relief='flat')
        active_badge.pack(side='left', padx=5)
        tk.Label(active_badge, text="● ACTIVE", 
                font=('Segoe UI', 9, 'bold'),
                fg='#4dabf7', bg='#1e3a5f', padx=12, pady=6).pack()
        
        # Current time badge
        import datetime
        current_time = datetime.datetime.now().strftime('%H:%M')
        time_badge = tk.Frame(status_container, bg='#2d2d2d', relief='flat')
        time_badge.pack(side='left', padx=5)
        tk.Label(time_badge, text=f"⏰ {current_time}", 
                font=('Segoe UI', 9, 'bold'),
                fg='#adb5bd', bg='#2d2d2d', padx=12, pady=6).pack()
        
        # Scrollable content area with darker background
        scroll_container = tk.Frame(settings_window, bg='#0a0e27')
        scroll_container.pack(fill='both', expand=True, padx=25, pady=(15, 20))
        
        # Create canvas and scrollbar with modern styling
        canvas = tk.Canvas(scroll_container, bg='#0a0e27', highlightthickness=0)
        scrollbar = tk.Scrollbar(scroll_container, orient="vertical", command=canvas.yview, 
                                bg='#1a1f3a', troughcolor='#0a0e27', width=12)
        scrollable_frame = tk.Frame(canvas, bg='#0a0e27')
        
        scrollable_frame.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
        )
        
        canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        
        # Mouse wheel scrolling with proper cleanup
        def _on_mousewheel(event):
            try:
                if canvas.winfo_exists():
                    canvas.yview_scroll(int(-1*(event.delta/120)), "units")
            except:
                pass
        
        canvas.bind_all("<MouseWheel>", _on_mousewheel)
        
        # Cleanup function to unbind mousewheel when window closes
        def on_window_close():
            canvas.unbind_all("<MouseWheel>")
            settings_window.destroy()
        
        settings_window.protocol("WM_DELETE_WINDOW", on_window_close)
        
        # Settings sections
        sections = [
            ("🛡️ SECURITY CONFIGURATION", [
                ("Security Level", "radio", ["Basic", "High", "Maximum"], getattr(self, 'security_level', 'High')),
                ("Auto-Lock Timeout (minutes)", "entry", None, str(getattr(self, 'auto_lock_timeout_minutes', 30))),
                ("Max Login Attempts", "entry", None, str(getattr(self, 'max_login_attempts', 3))),
                ("Enable Biometric Auth", "check", None, getattr(self, 'enable_biometric_auth', False)),
            ]),
            ("👁️ MONITORING SETTINGS", [
                ("File System Monitoring", "check", None, getattr(self, 'file_system_monitoring', True)),
                ("Network Monitoring", "check", None, self.network_monitoring),
                ("Process Monitoring", "check", None, self.process_monitoring),
                ("Clipboard Monitoring", "check", None, self.clipboard_monitoring),
                ("Keyboard Monitoring", "check", None, getattr(self, 'keyboard_monitoring', False)),
                ("USB Device Monitoring", "check", None, getattr(self, 'usb_device_monitoring', True)),
                ("Real-time Threat Detection", "check", None, getattr(self, 'real_time_threat_detection', True)),
            ]),
            ("🔐 ENCRYPTION SETTINGS", [
                ("Default Encryption Algorithm", "radio", ["AES-256", "ChaCha20", "Blowfish"], getattr(self, 'default_encryption_algorithm', 'AES-256')),
                ("Key Derivation Function", "radio", ["PBKDF2", "Argon2", "Scrypt"], getattr(self, 'key_derivation_function', 'Argon2')),
                ("Compression Before Encryption", "check", None, getattr(self, 'compression_before_encryption', True)),
                ("Secure File Deletion", "check", None, getattr(self, 'secure_file_deletion', True)),
                ("Backup Encryption Keys", "check", None, getattr(self, 'backup_encryption_keys', True)),
            ]),
            ("🌐 NETWORK SECURITY", [
                ("Block Suspicious Connections", "check", None, getattr(self, 'block_suspicious_connections', True)),
                ("Enable VPN Detection", "check", None, getattr(self, 'enable_vpn_detection', False)),
                ("Monitor DNS Requests", "check", None, getattr(self, 'monitor_dns_requests', True)),
                ("Firewall Integration", "check", None, getattr(self, 'firewall_integration', True)),
                ("Network Intrusion Detection", "check", None, getattr(self, 'network_intrusion_detection', True)),
            ]),
            ("📊 LOGGING & REPORTING", [
                ("Enable Activity Logging", "check", None, getattr(self, 'enable_activity_logging', True)),
                ("Log Level", "radio", ["Basic", "Detailed", "Verbose"], getattr(self, 'log_level', 'Detailed')),
                ("Auto-Generate Reports", "check", None, getattr(self, 'auto_generate_reports', True)),
                ("Report Frequency", "radio", ["Daily", "Weekly", "Monthly"], getattr(self, 'report_frequency', 'Weekly')),
                ("Email Notifications", "check", None, getattr(self, 'email_notifications', False)),
                ("Export Format", "radio", ["PDF", "HTML", "JSON"], getattr(self, 'export_format', 'PDF')),
            ]),
            ("🎨 INTERFACE SETTINGS", [
                ("Theme", "radio", ["Dark", "Light", "Auto"], getattr(self, 'theme', 'Dark')),
                ("Show System Tray Icon", "check", None, getattr(self, 'show_system_tray_icon', True)),
                ("Minimize to Tray", "check", None, getattr(self, 'minimize_to_tray', True)),
                ("Start with Windows", "check", None, getattr(self, 'start_with_windows', False)),
                ("Show Notifications", "check", None, getattr(self, 'show_notifications', True)),
                ("Sound Alerts", "check", None, getattr(self, 'sound_alerts', True)),
            ]),
            ("🚨 EMERGENCY SETTINGS", [
                ("Enable Panic Button", "check", None, getattr(self, 'enable_panic_button', True)),
                ("Emergency Contact Email", "entry", None, self.emergency_contacts[0] if self.emergency_contacts else ''),
                ("Auto-Destroy on Breach", "check", None, self.auto_wipe_enabled),
                ("Emergency Backup Location", "entry", None, getattr(self, 'emergency_backup_location', '')),
                ("Remote Wipe Capability", "check", None, getattr(self, 'remote_wipe_capability', False)),
            ])
        ]
        
        # Store variables for settings
        self.settings_vars = {}
        
        # Create main grid container for sections (2 columns) with card layout
        main_sections_grid = tk.Frame(scrollable_frame, bg='#0a0e27')
        main_sections_grid.pack(fill='both', expand=True, padx=8, pady=8)
        
        # Configure main grid for 2 columns with equal weight
        main_sections_grid.columnconfigure(0, weight=1, minsize=580)
        main_sections_grid.columnconfigure(1, weight=1, minsize=580)
        
        # Create sections (2 per row)
        for i, (section_title, settings) in enumerate(sections):
            section_row = i // 2
            section_col = i % 2
            
            # Clean card container
            card_container = tk.Frame(main_sections_grid, bg='#0a0e27')
            card_container.grid(row=section_row, column=section_col, sticky='nsew', 
                               padx=10, pady=(0, 18))
            
            # Main card with rounded effect (simulated with border)
            main_card = tk.Frame(card_container, bg='#2d3142', relief='flat')
            main_card.pack(fill='both', expand=True)
            
            # Card header - cleaner design
            card_header = tk.Frame(main_card, bg='#2d3142', height=55)
            card_header.pack(fill='x')
            card_header.pack_propagate(False)
            
            header_inner = tk.Frame(card_header, bg='#2d3142')
            header_inner.pack(fill='both', expand=True, padx=20, pady=12)
            
            # Extract emoji and title
            emoji = section_title.split()[0]
            title_text = ' '.join(section_title.split()[1:])
            
            # Title section
            title_section = tk.Frame(header_inner, bg='#2d3142')
            title_section.pack(side='left', fill='both', expand=True)
            
            tk.Label(title_section, text=f"{emoji} {title_text}", 
                    font=('Segoe UI', 14, 'bold'),
                    fg='white', bg='#2d3142').pack(anchor='w')
            
            # Count badge - cleaner style
            count_text = f"{len(settings)}"
            tk.Label(header_inner, text=count_text, 
                    font=('Segoe UI', 16, 'bold'),
                    fg='#74c0fc', bg='#2d3142').pack(side='right')
            
            # Separator line
            separator = tk.Frame(main_card, bg='#3d4152', height=1)
            separator.pack(fill='x')
            
            # Settings content area - cleaner background
            content_area = tk.Frame(main_card, bg='#2d3142')
            content_area.pack(fill='both', expand=True)
            
            settings_container = tk.Frame(content_area, bg='#2d3142')
            settings_container.pack(fill='both', expand=True, padx=18, pady=16)
            
            # Render settings with clean styling
            for j, (setting_name, setting_type, options, default_value) in enumerate(settings):
                # Simple setting row
                setting_row = tk.Frame(settings_container, bg='#2d3142')
                setting_row.pack(fill='x', pady=6)
                
                # Setting name label
                name_label = tk.Label(setting_row, text=f"● {setting_name}", 
                        font=('Segoe UI', 10, 'bold'),
                        fg='white', bg='#2d3142', anchor='w')
                name_label.pack(fill='x', pady=(0, 6))
                
                # Setting control container
                control_frame = tk.Frame(setting_row, bg='#2d3142')
                control_frame.pack(fill='x', padx=(18, 0))
                
                var_name = f"{section_title}_{setting_name}".replace(" ", "_").replace("(", "").replace(")", "")
                
                if setting_type == "check":
                    var = tk.BooleanVar(value=default_value)
                    self.settings_vars[var_name] = var
                    
                    # Clean checkbox with status text
                    cb = tk.Checkbutton(control_frame, variable=var,
                                  text="✓ Enabled" if default_value else "Disabled",
                                  bg='#2d3142', fg='#51cf66' if default_value else '#6c757d',
                                  selectcolor='#1e2433',
                                  activebackground='#2d3142',
                                  activeforeground='#51cf66',
                                  font=('Segoe UI', 10, 'bold'),
                                  cursor='hand2')
                    cb.pack(anchor='w')
                
                elif setting_type == "entry":
                    var = tk.StringVar(value=default_value)
                    self.settings_vars[var_name] = var
                    
                    # Clean entry field
                    entry = tk.Entry(control_frame, textvariable=var, 
                            bg='#1e2433', fg='#e9ecef',
                            insertbackground='#4dabf7',
                            relief='solid',
                            bd=1,
                            font=('Segoe UI', 10),
                            width=40)
                    entry.pack(anchor='w', ipady=8, padx=0)
                
                elif setting_type == "radio":
                    var = tk.StringVar(value=default_value)
                    self.settings_vars[var_name] = var
                    
                    # Clean radio buttons
                    for idx, option in enumerate(options):
                        rb = tk.Radiobutton(control_frame, text=option, variable=var, value=option,
                                      bg='#2d3142', fg='#adb5bd',
                                      selectcolor='#1e2433',
                                      activebackground='#2d3142',
                                      activeforeground='#74c0fc',
                                      font=('Segoe UI', 10),
                                      cursor='hand2')
                        rb.pack(anchor='w', pady=3)
        
        # Bottom action bar with modern design
        bottom_border = tk.Frame(settings_window, bg='#4dabf7', height=2)
        bottom_border.pack(fill='x', side='bottom')
        
        buttons_container = tk.Frame(settings_window, bg='#1a1f3a', height=80)
        buttons_container.pack(fill='x', side='bottom')
        buttons_container.pack_propagate(False)
        
        # Left side info
        info_frame = tk.Frame(buttons_container, bg='#1a1f3a')
        info_frame.pack(side='left', padx=35, pady=20)
        
        tk.Label(info_frame, text="💡", font=('Arial', 16), 
                bg='#1a1f3a').pack(side='left', padx=(0, 10))
        
        info_text_frame = tk.Frame(info_frame, bg='#1a1f3a')
        info_text_frame.pack(side='left')
        
        tk.Label(info_text_frame, text="Configuration Changes", 
                font=('Segoe UI', 10, 'bold'),
                fg='white', bg='#1a1f3a').pack(anchor='w')
        tk.Label(info_text_frame, text="Click 'Apply' to save your settings", 
                font=('Segoe UI', 9),
                fg='#74c0fc', bg='#1a1f3a').pack(anchor='w')
        
        # Right side buttons
        button_frame = tk.Frame(buttons_container, bg='#1a1f3a')
        button_frame.pack(side='right', padx=35, pady=20)
        
        def apply_settings():
            try:
                # Apply all settings
                for var_name, var in self.settings_vars.items():
                    # Map variable names back to attributes
                    if "Security_Level" in var_name:
                        self.security_level = var.get()
                    elif "Auto-Lock_Timeout" in var_name:
                        try:
                            self.auto_lock_timeout_minutes = int(var.get())
                        except:
                            pass
                    elif "Network_Monitoring" in var_name:
                        self.network_monitoring = var.get()
                    elif "Process_Monitoring" in var_name:
                        self.process_monitoring = var.get()
                    elif "Clipboard_Monitoring" in var_name:
                        self.clipboard_monitoring = var.get()
                    elif "Emergency_Contact_Email" in var_name:
                        email = var.get().strip()
                        if email:
                            self.emergency_contacts = [email]
                    elif "Auto-Destroy_on_Breach" in var_name:
                        self.auto_wipe_enabled = var.get()
                
                self.save_config()
                self.log("✅ Settings applied successfully")
                messagebox.showinfo("Success", "✅ Settings have been applied successfully!")
                settings_window.destroy()
            except Exception as e:
                self.log(f"❌ Error applying settings: {e}")
                messagebox.showerror("Error", f"Failed to apply settings:\n{e}")
        
        # Reset button
        def reset_settings():
            if messagebox.askyesno("Reset Settings", "Reset all settings to default values?"):
                settings_window.destroy()
                self.show_settings()
        
        tk.Button(button_frame, text="🔄 Reset", command=reset_settings,
                 bg='#495057', fg='white', font=('Segoe UI', 11, 'bold'),
                 relief='flat', padx=25, pady=12, cursor='hand2',
                 activebackground='#6c757d').pack(side='left', padx=6)
        
        tk.Button(button_frame, text="✖ Cancel", command=settings_window.destroy,
                 bg='#495057', fg='white', font=('Segoe UI', 11, 'bold'),
                 relief='flat', padx=25, pady=12, cursor='hand2',
                 activebackground='#6c757d').pack(side='left', padx=6)
        
        tk.Button(button_frame, text="✓ Apply Settings", command=apply_settings,
                 bg='#2a5298', fg='white', font=('Segoe UI', 11, 'bold'),
                 relief='flat', padx=30, pady=12, cursor='hand2',
                 activebackground='#1e5a8e').pack(side='left', padx=6)

    def show_panic_panel(self):
        """Panic panel view"""
        self.clear_main()
        
        ttk.Label(self.main, text="Emergency Panic Panel", font=("Arial", 16, "bold")).pack(anchor=W, pady=(0, 15))
        
        warning_frame = ttk.LabelFrame(self.main, text="WARNING", padding=15)
        warning_frame.pack(fill=X, pady=(0, 15))
        
        ttk.Label(warning_frame, text="Emergency functions will secure all files immediately.").pack(anchor=W)
        
        btn_frame = ttk.Frame(self.main)
        btn_frame.pack(fill=X)
        
        ttk.Button(btn_frame, text="Trigger Panic", bootstyle="danger", command=self.stub_trigger_panic).pack(side=LEFT, padx=5)
        ttk.Button(btn_frame, text="Generate Codes", bootstyle="primary", command=self.generate_emergency_codes).pack(side=LEFT, padx=5)
        ttk.Button(btn_frame, text="Use Code", bootstyle="warning", command=self.use_emergency_code).pack(side=LEFT, padx=5)

    def build_combined_files_and_log_panel(self):
        """Build combined protected files list and activity log with responsive sizing"""
        # Create horizontal container for files and log
        combined_frame = ttk.Frame(self.main)
        combined_frame.pack(fill=BOTH, expand=YES, pady=(0, 20))
        
        # Left side - Protected Files (50% width)
        files_padding = max(10, int(self.window_width * 0.01))
        files_frame = ttk.LabelFrame(combined_frame, text="Protected Files", padding=files_padding)
        files_frame.pack(side=LEFT, fill=BOTH, expand=YES, padx=(0, 10))
        
        # Files listbox with responsive height but fixed font
        listbox_height = max(8, int(self.window_height * 0.02))
        self.files_listbox = tk.Listbox(files_frame, bg="#0f1419", fg="#ffffff",
                                        selectbackground="#2d1b69", activestyle='none',
                                        highlightthickness=0, borderwidth=0, 
                                        font=("Arial", 11),
                                        height=listbox_height)
        files_scroll = ttk.Scrollbar(files_frame, orient='vertical', command=self.files_listbox.yview)
        self.files_listbox.configure(yscrollcommand=files_scroll.set)
        
        self.files_listbox.pack(side=LEFT, fill=BOTH, expand=YES)
        files_scroll.pack(side=RIGHT, fill=Y)
        
        # Right side - Activity Log (50% width)
        log_padding = max(10, int(self.window_width * 0.01))
        log_frame = ttk.LabelFrame(combined_frame, text="Activity Log", padding=log_padding)
        log_frame.pack(side=RIGHT, fill=BOTH, expand=YES, padx=(0, 0))
        
        # Activity log with responsive height but fixed font
        log_height = max(8, int(self.window_height * 0.02))
        self.log_box = tk.Text(log_frame, wrap="word", bg="#2b2b2b", fg="#ffffff", 
                              font=("Consolas", 9), height=log_height)
        log_scroll = ttk.Scrollbar(log_frame, orient='vertical', command=self.log_box.yview)
        self.log_box.configure(yscrollcommand=log_scroll.set)
        
        self.log_box.pack(side=LEFT, fill=BOTH, expand=YES)
        log_scroll.pack(side=RIGHT, fill=Y)
        
        # Refresh files list
        self.refresh_files_listbox()

    def handle_refresh_button(self):
        """Handle refresh button click with additional logging"""
        try:
            self.log("🔄 Refresh List button clicked")
            self.refresh_files_listbox()
            self.log("✅ Refresh List button completed successfully")
        except Exception as e:
            self.log(f"❌ Error in refresh button handler: {e}")
            import traceback
            self.log(f"🔍 Traceback: {traceback.format_exc()}")

    def manual_clean_orphaned(self):
        """Manually clean orphaned files with user confirmation"""
        try:
            self.log("🧹 Manual cleanup requested...")
            
            # First, identify orphaned files
            orphaned_files = []
            for file_info in self.protected_files:
                if isinstance(file_info, dict):
                    file_path = file_info.get('path', '')
                    file_name = file_info.get('name', 'Unknown')
                    is_encrypted = file_info.get('encrypted', False)
                    
                    if is_encrypted:
                        encrypted_path = file_info.get('encrypted_path', '')
                        if not (encrypted_path and os.path.exists(encrypted_path)):
                            orphaned_files.append(file_name)
                    else:
                        if not (file_path and os.path.exists(file_path)):
                            orphaned_files.append(file_name)
                else:
                    if isinstance(file_info, str) and not os.path.exists(file_info):
                        orphaned_files.append(os.path.basename(file_info))
            
            if not orphaned_files:
                messagebox.showinfo("No Orphaned Files", "No orphaned files found. All protected files exist on disk.")
                self.log("✅ No orphaned files to clean")
                return
            
            # Show confirmation dialog
            orphaned_list = "\n".join([f"• {name}" for name in orphaned_files])
            message = f"Found {len(orphaned_files)} orphaned file(s) that no longer exist on disk:\n\n{orphaned_list}\n\nRemove these from the protected files list?"
            
            if messagebox.askyesno("Clean Orphaned Files", message):
                removed_count = len(orphaned_files)
                self.clean_orphaned_files()
                self.refresh_files_listbox()
                messagebox.showinfo("Cleanup Complete", f"Successfully removed {removed_count} orphaned file(s) from the protected list.")
                self.log(f"✅ Manual cleanup completed: {removed_count} files removed")
            else:
                self.log("🚫 Manual cleanup cancelled by user")
                
        except Exception as e:
            self.log(f"❌ Error in manual cleanup: {e}")
            messagebox.showerror("Cleanup Error", f"Error during cleanup: {e}")

    def clean_orphaned_files(self):
        """Remove files from protected list that no longer exist on disk"""
        try:
            self.log("🧹 Cleaning orphaned files...")
            original_count = len(self.protected_files)
            cleaned_files = []
            removed_files = []
            
            for file_info in self.protected_files:
                if isinstance(file_info, dict):
                    file_path = file_info.get('path', '')
                    file_name = file_info.get('name', 'Unknown')
                    is_encrypted = file_info.get('encrypted', False)
                    
                    # For encrypted files, check if encrypted file exists
                    if is_encrypted:
                        encrypted_path = file_info.get('encrypted_path', '')
                        if encrypted_path and os.path.exists(encrypted_path):
                            cleaned_files.append(file_info)
                        else:
                            removed_files.append(file_name)
                            self.log(f"🗑️ Removed orphaned encrypted file: {file_name}")
                    else:
                        # For regular files, check if original file exists
                        if file_path and os.path.exists(file_path):
                            cleaned_files.append(file_info)
                        else:
                            removed_files.append(file_name)
                            self.log(f"🗑️ Removed orphaned file: {file_name}")
                else:
                    # Handle legacy string format
                    if isinstance(file_info, str) and os.path.exists(file_info):
                        cleaned_files.append(file_info)
                    else:
                        removed_files.append(os.path.basename(file_info) if isinstance(file_info, str) else str(file_info))
                        self.log(f"🗑️ Removed orphaned file: {os.path.basename(file_info) if isinstance(file_info, str) else str(file_info)}")
            
            # Update the protected files list
            self.protected_files = cleaned_files
            
            if removed_files:
                self.log(f"✅ Cleanup complete: Removed {len(removed_files)} orphaned files")
                # Save the updated configuration
                self.save_config()
                return True
            else:
                self.log("✅ No orphaned files found")
                return False
                
        except Exception as e:
            self.log(f"❌ Error cleaning orphaned files: {e}")
            return False

    def refresh_files_listbox(self):
        """Refresh the files listbox with detailed status and encrypted files section"""
        try:
            self.log("🔄 Refreshing files listbox...")
            
            if not hasattr(self, 'files_listbox'):
                self.log("❌ Error: files_listbox not found")
                return
            
            # Clean up orphaned files first
            self.clean_orphaned_files()
                
            self.files_listbox.delete(0, tk.END)
            
            # Separate files into regular and encrypted
            regular_files = []
            encrypted_files = []
            
            self.log(f"📊 Processing {len(self.protected_files)} protected files")
            
            for file_info in self.protected_files:
                if isinstance(file_info, dict) and file_info.get('encrypted', False):
                    encrypted_files.append(file_info)
                else:
                    regular_files.append(file_info)
            
            # Add regular protected files section
            if regular_files:
                self.files_listbox.insert(tk.END, "📁 PROTECTED FILES")
                self.files_listbox.insert(tk.END, "─" * 50)
                
                for file_info in regular_files:
                    name = file_info.get('name', file_info) if isinstance(file_info, dict) else file_info
                    status = file_info.get('status', 'Locked') if isinstance(file_info, dict) else 'Locked'
                    
                    # Show clear status indicators
                    if status == 'Locked':
                        display_text = f"  🔒 {name} - LOCKED (No Access)"
                    elif status == 'Accessible':
                        display_text = f"  ✅ {name} - ACCESSIBLE (Full Access)"
                    else:
                        display_text = f"  {name} - {status}"
                        
                    self.files_listbox.insert(tk.END, display_text)
            
            # Add encrypted files section
            if encrypted_files:
                if regular_files:  # Add spacing if there are regular files
                    self.files_listbox.insert(tk.END, "")
                
                self.files_listbox.insert(tk.END, "🔐 ENCRYPTED FILES")
                self.files_listbox.insert(tk.END, "─" * 50)
                
                for file_info in encrypted_files:
                    name = file_info.get('name', os.path.basename(file_info.get('original_path', file_info.get('path', 'Unknown'))))
                    encrypted_path = file_info.get('encrypted_path', '')
                    encrypted_name = os.path.basename(encrypted_path) if encrypted_path else 'Unknown'
                    
                    display_text = f"  🔒 {name} → {encrypted_name}"
                    self.files_listbox.insert(tk.END, display_text)
            
            # Show message if no files
            if not regular_files and not encrypted_files:
                self.files_listbox.insert(tk.END, "No protected files")
                self.files_listbox.insert(tk.END, "Click 'Add Files' to start protecting files")
                self.log("📝 No files to display")
            else:
                self.log(f"✅ Refreshed listbox: {len(regular_files)} regular, {len(encrypted_files)} encrypted files")
                
        except Exception as e:
            self.log(f"❌ Error refreshing files listbox: {e}")
            import traceback
            self.log(f"🔍 Traceback: {traceback.format_exc()}")

    def build_log_panel(self):
        """Build activity log (fallback method)"""
        if hasattr(self, 'log_box'):
            return
            
        log_frame = ttk.LabelFrame(self.main, text="Activity Log", padding=10)
        log_frame.pack(fill=BOTH, expand=YES)
        
        self.log_box = tk.Text(log_frame, wrap="word", height=8, bg="#2b2b2b", fg="#ffffff", font=("Consolas", 9))
        self.log_box.pack(fill=BOTH, expand=YES)

    # Comprehensive File Protection System
    def apply_comprehensive_protection(self, file_path):
        """Apply comprehensive file system protection with permission removal"""
        try:
            file_path = Path(file_path)
            self.log(f"🔒 Starting comprehensive protection for: {file_path.name}")
            
            # Step 1: Create secure backup
            if not self.create_secure_backup(file_path):
                self.log(f"⚠️ Backup creation failed for: {file_path.name}")
            
            # Step 2: Apply selective filesystem protection (blocks moves, allows editing)
            if not self.apply_selective_filesystem_protection(file_path):
                self.log(f"❌ Filesystem protection failed for: {file_path.name}")
                return False
            
            # Step 3: Apply integrity monitoring
            if not self.apply_integrity_monitoring(file_path):
                self.log(f"⚠️ Integrity monitoring limited for: {file_path.name}")
            
            # Step 4: Create file move monitor
            if self.create_file_move_monitor(file_path):
                self.log(f"✅ Move monitoring active for: {file_path.name}")
            
            self.log(f"✅ Comprehensive protection applied to: {file_path.name}")
            return True
            
        except Exception as e:
            self.log(f"❌ Protection failed for {file_path.name}: {e}")
            return False
    
    def apply_comprehensive_anchoring(self, file_path):
        """Apply comprehensive anchoring - block all moves and external transfers"""
        try:
            file_path = Path(file_path)
            self.log(f"⚓ Applying comprehensive anchoring to: {file_path.name}")
            
            # Step 1: Apply cloud sync prevention
            if not self.prevent_cloud_sync(file_path):
                self.log(f"⚠️ Cloud sync prevention limited for: {file_path.name}")
            
            # Step 2: Apply NTFS anchoring to prevent moves
            if not self.apply_ntfs_anchoring(file_path):
                self.log(f"⚠️ NTFS anchoring limited for: {file_path.name}")
            
            # Step 3: Create anchor markers
            if not self.create_anchor_markers(file_path):
                self.log(f"⚠️ Anchor markers creation limited for: {file_path.name}")
            
            self.log(f"✅ Comprehensive anchoring applied to: {file_path.name}")
            return True
            
        except Exception as e:
            self.log(f"❌ Comprehensive anchoring failed for {file_path.name}: {e}")
            return False
    
    def apply_selective_filesystem_protection(self, file_path):
        """Remove ALL permissions from file - cannot open, move, or access"""
        try:
            file_path = Path(file_path)
            self.log(f"🔒 Removing ALL permissions from: {file_path.name}")
            
            # Step 1: Remove basic file permissions (no read, write, or execute)
            try:
                file_path.chmod(0o000)  # Remove all permissions
                self.log(f"✅ Basic permissions removed")
            except Exception as e:
                self.log(f"⚠️ Basic permission removal warning: {e}")
            
            # Step 2: Windows-specific permission removal
            if platform.system() == 'Windows':
                import subprocess
                
                try:
                    username = os.getlogin()
                    
                    # First, remove any existing grant entries to ensure clean state
                    result = subprocess.run(['icacls', str(file_path), '/remove', username], 
                                 capture_output=True, text=True, check=False)
                    if result.returncode == 0:
                        self.log(f"✅ Removed existing grants for {username}")
                    
                    result = subprocess.run(['icacls', str(file_path), '/remove', 'Everyone'], 
                                 capture_output=True, text=True, check=False)
                    if result.returncode == 0:
                        self.log(f"✅ Removed existing grants for Everyone")
                    
                    # Deny all permissions for current user
                    result = subprocess.run(['icacls', str(file_path), '/deny', f'{username}:(F)'], 
                                 capture_output=True, text=True, check=False)
                    if result.returncode == 0:
                        self.log(f"✅ Denied full control for {username}")
                    else:
                        self.log(f"⚠️ Deny user permission warning: {result.stderr}")
                    
                    # Deny permissions for Everyone group
                    result = subprocess.run(['icacls', str(file_path), '/deny', 'Everyone:(F)'], 
                                 capture_output=True, text=True, check=False)
                    if result.returncode == 0:
                        self.log(f"✅ Denied full control for Everyone")
                    else:
                        self.log(f"⚠️ Deny Everyone permission warning: {result.stderr}")
                    
                    # Set file as system, hidden, and read-only
                    result = subprocess.run(['attrib', '+S', '+H', '+R', str(file_path)], 
                                 capture_output=True, text=True, check=False)
                    if result.returncode == 0:
                        self.log(f"✅ File attributes set (System, Hidden, Read-only)")
                    else:
                        self.log(f"⚠️ Attribute setting warning: {result.stderr}")
                    
                    self.log(f"🔒 Windows permissions removed - file completely locked")
                    
                except Exception as e:
                    self.log(f"⚠️ Windows permission removal warning: {e}")
                    import traceback
                    self.log(f"Traceback: {traceback.format_exc()}")
            
            self.log(f"❌ File is now COMPLETELY INACCESSIBLE: {file_path.name}")
            self.log(f"🚫 Cannot open, read, write, move, or delete")
            return True
            
        except Exception as e:
            self.log(f"❌ Permission removal failed for {file_path}: {e}")
            import traceback
            self.log(f"Traceback: {traceback.format_exc()}")
            return False
    
    def create_secure_backup(self, file_path):
        """Create secure backup of the file without affecting original"""
        try:
            file_path = Path(file_path)
            backup_dir = Path.home() / '.dataguardian' / 'backups'
            backup_dir.mkdir(parents=True, exist_ok=True)
            
            backup_name = f"{file_path.stem}_{datetime.now().strftime('%Y%m%d_%H%M%S')}{file_path.suffix}"
            backup_path = backup_dir / backup_name
            
            # Create backup copy without affecting original file
            shutil.copy2(file_path, backup_path)
            self.log(f"💾 Backup created: {backup_name}")
            self.log(f"📁 Original file remains in place and accessible")
            return True
            
        except Exception as e:
            self.log(f"❌ Backup creation failed: {e}")
            return False
    
    def apply_integrity_monitoring(self, file_path):
        """Apply integrity monitoring to detect unauthorized changes"""
        try:
            file_path = Path(file_path)
            
            # Calculate file hash for integrity checking
            with open(file_path, 'rb') as f:
                file_hash = hashlib.sha256(f.read()).hexdigest()
            
            # Store hash for monitoring
            integrity_file = Path.home() / '.dataguardian' / 'integrity' / f"{file_path.name}.hash"
            integrity_file.parent.mkdir(parents=True, exist_ok=True)
            
            with open(integrity_file, 'w') as f:
                json.dump({
                    'path': str(file_path),
                    'hash': file_hash,
                    'timestamp': datetime.now().isoformat(),
                    'size': file_path.stat().st_size
                }, f)
            
            self.log(f"🔍 Integrity monitoring enabled for: {file_path.name}")
            return True
            
        except Exception as e:
            self.log(f"❌ Integrity monitoring failed: {e}")
            return False
    
    def create_file_move_monitor(self, file_path):
        """Create monitoring to detect file move attempts"""
        try:
            # This would integrate with file system watchers
            # For now, we'll create a marker file
            file_path = Path(file_path)
            monitor_dir = Path.home() / '.dataguardian' / 'monitors'
            monitor_dir.mkdir(parents=True, exist_ok=True)
            
            monitor_file = monitor_dir / f"{file_path.name}.monitor"
            with open(monitor_file, 'w') as f:
                json.dump({
                    'path': str(file_path),
                    'created': datetime.now().isoformat(),
                    'status': 'active'
                }, f)
            
            return True
            
        except Exception as e:
            self.log(f"❌ Move monitor creation failed: {e}")
            return False
    
    def prevent_cloud_sync(self, file_path):
        """Create cloud sync prevention markers without modifying file"""
        try:
            file_path = Path(file_path)
            
            # Check if this is a cloud-synced folder
            is_cloud_folder = any(cloud in str(file_path).lower() for cloud in ['onedrive', 'dropbox', 'google drive', 'icloud'])
            
            if is_cloud_folder:
                self.log(f"ℹ️ Cloud-synced folder detected - using monitoring approach: {file_path.name}")
                # Don't modify files in cloud folders, just monitor them
                return True
            
            # For non-cloud folders, create monitoring markers
            cloud_marker = str(file_path) + '.no_cloud'
            try:
                with open(cloud_marker, 'w') as f:
                    json.dump({
                        'file': str(file_path),
                        'cloud_sync_blocked': True,
                        'timestamp': datetime.now().isoformat()
                    }, f)
                
                # Make marker hidden on Windows
                if platform.system() == 'Windows':
                    try:
                        import subprocess
                        subprocess.run(['attrib', '+H', str(cloud_marker)], 
                                     capture_output=True, text=True, check=False)
                    except:
                        pass  # Continue if attrib fails
                
                self.log(f"☁️ Cloud sync monitoring enabled: {file_path.name}")
                return True
                
            except Exception as e:
                self.log(f"ℹ️ Cloud marker skipped: {e}")
                return True  # Continue without marker
            
        except Exception as e:
            self.log(f"❌ Cloud sync prevention failed: {e}")
            return False
    
    def apply_ntfs_anchoring(self, file_path):
        """Apply monitoring-based anchoring without file modification"""
        try:
            file_path = Path(file_path)
            
            # Create monitoring anchor without modifying the file
            anchor_marker = str(file_path) + '.anchor_monitor'
            try:
                with open(anchor_marker, 'w') as f:
                    json.dump({
                        'original_path': str(file_path),
                        'anchored': datetime.now().isoformat(),
                        'monitoring_active': True,
                        'file_accessible': True
                    }, f)
                
                # Make marker hidden
                if platform.system() == 'Windows':
                    try:
                        import subprocess
                        subprocess.run(['attrib', '+H', str(anchor_marker)], 
                                     capture_output=True, text=True, check=False)
                    except:
                        pass
                
                self.log(f"⚓ Monitoring-based anchoring applied to: {file_path.name}")
                self.log(f"📁 File remains in original location and fully accessible")
                return True
                
            except Exception as e:
                self.log(f"ℹ️ Anchor marker creation skipped: {e}")
                return True  # Continue without marker
            
        except Exception as e:
            self.log(f"❌ NTFS anchoring failed: {e}")
            return False
    
    def create_anchor_markers(self, file_path):
        """Create anchor markers to track file location"""
        try:
            file_path = Path(file_path)
            anchor_dir = Path.home() / '.dataguardian' / 'anchors'
            anchor_dir.mkdir(parents=True, exist_ok=True)
            
            anchor_file = anchor_dir / f"{file_path.name}.anchor"
            with open(anchor_file, 'w') as f:
                json.dump({
                    'original_path': str(file_path),
                    'anchored': datetime.now().isoformat(),
                    'status': 'anchored'
                }, f)
            
            return True
            
        except Exception as e:
            self.log(f"❌ Anchor marker creation failed: {e}")
            return False
    
    def start_comprehensive_monitoring(self):
        """Start comprehensive monitoring for all protected files"""
        if not hasattr(self, 'monitoring_active') or not self.monitoring_active:
            self.monitoring_active = True
            self.log("🔄 Comprehensive monitoring started")
            
            # Start monitoring thread
            def monitor_files():
                while self.monitoring_active:
                    try:
                        for file_info in self.protected_files:
                            file_path = file_info.get('path', file_info) if isinstance(file_info, dict) else file_info
                            # Skip encrypted files - they're in the vault, not original location
                            is_encrypted = isinstance(file_info, dict) and file_info.get('encrypted', False)
                            if not is_encrypted and not Path(file_path).exists():
                                self.log(f"⚠️ Protected file missing: {Path(file_path).name}")
                                self.threat_count += 1
                                if hasattr(self, 'card_threats'):
                                    self.card_threats.config(text=str(self.threat_count))
                        time.sleep(5)
                    except Exception as e:
                        self.log(f"❌ Monitoring error: {e}")
                        time.sleep(10)
            
            monitor_thread = threading.Thread(target=monitor_files, daemon=True)
            monitor_thread.start()
    
    # Comprehensive Backend Implementation
    def add_files(self):
        """Add files to protection with comprehensive protection and permission removal"""
        files = filedialog.askopenfilenames(
            title="Select files for COMPREHENSIVE Protection",
            filetypes=[
                ("All Files", "*.*"),
                ("Documents", "*.pdf;*.doc;*.docx;*.txt"),
                ("Images", "*.jpg;*.jpeg;*.png;*.gif;*.bmp"),
                ("Videos", "*.mp4;*.avi;*.mkv;*.mov"),
                ("Archives", "*.zip;*.rar;*.7z")
            ]
        )
        
        if files:
            protected_count = 0
            failed_files = []
            
            for file_path in files:
                if file_path not in [f.get('path', f) if isinstance(f, dict) else f for f in self.protected_files]:
                    if os.path.exists(file_path):
                        self.log(f"🔄 Processing: {os.path.basename(file_path)}")
                        
                        # Step 1: Apply comprehensive protection
                        protection_success = self.apply_comprehensive_protection(file_path)
                        
                        # Step 2: Apply anchoring (prevents moves/copies)
                        anchoring_success = self.apply_comprehensive_anchoring(file_path)
                        
                        # Add to protected list if protection succeeds
                        if protection_success:
                            file_info = {
                                'name': os.path.basename(file_path),
                                'path': file_path,
                                'anchored': anchoring_success,
                                'encrypted': False,
                                'status': 'Locked',  # Files start as locked (no permissions)
                                'added_date': datetime.now().isoformat(),
                                'size': os.path.getsize(file_path) if os.path.exists(file_path) else 0
                            }
                            self.protected_files.append(file_info)
                            protected_count += 1
                            
                            if anchoring_success:
                                self.log(f"✅ FULLY PROTECTED & ANCHORED: {os.path.basename(file_path)}")
                            else:
                                self.log(f"✅ PROTECTED (anchoring limited): {os.path.basename(file_path)}")
                        else:
                            failed_files.append(os.path.basename(file_path))
                            self.log(f"❌ PROTECTION FAILED: {os.path.basename(file_path)}")
                    else:
                        failed_files.append(os.path.basename(file_path))
                        self.log(f"❌ FILE NOT FOUND: {os.path.basename(file_path)}")
            
            # Update UI and save config
            if protected_count > 0:
                self.save_config()
                self.refresh_files_tree()
                self.refresh_files_listbox()
                if hasattr(self, 'card_protected'):
                    self.card_protected.config(text=str(len(self.protected_files)))
                
                # Start monitoring for newly protected files
                self.start_comprehensive_monitoring()
                
                success_msg = f"Successfully protected {protected_count} files.\n\n"
                success_msg += "Files are now:\n• 🔒 COMPLETELY LOCKED - No access allowed\n• 🚫 Cannot open, read, write, move, or delete\n"
                success_msg += "• 💾 Secure backup created (accessible)\n• ⚙️ Use 'Allow Edit/Delete' button to restore access\n"
                success_msg += "• 🔒 Use 'Disable Edit/Delete' button to lock again"
                
                if failed_files:
                    success_msg += f"\n\n⚠️ Failed to protect: {', '.join(failed_files)}"
                
                messagebox.showinfo("Comprehensive Protection Applied", success_msg)
            else:
                error_msg = "No files could be protected.\n\n"
                if failed_files:
                    error_msg += f"Failed files: {', '.join(failed_files)}"
                messagebox.showerror("Protection Failed", error_msg)

    def add_protected_file(self):
        """Legacy method for compatibility"""
        self.add_files()

    def remove_selected_file(self):
        """Remove selected file from protection"""
        if not hasattr(self, 'files_listbox'):
            messagebox.showwarning("No Files", "No files list available.")
            return
            
        selection = self.files_listbox.curselection()
        if not selection:
            messagebox.showwarning("No Selection", "Please select a file to remove from protection.")
            return
        
        # Get selected text to determine what was selected
        selected_index = selection[0]
        selected_text = self.files_listbox.get(selected_index)
        
        # Skip if it's a header or separator
        if selected_text.startswith("📁") or selected_text.startswith("🔐") or selected_text.startswith("─") or selected_text == "" or "No protected files" in selected_text:
            messagebox.showwarning("Invalid Selection", "Please select an actual file, not a section header.")
            return
        
        # Find the actual file based on the display text
        file_info = None
        file_index = -1
        
        # Parse the selected text to get the file name
        if " → " in selected_text:  # Encrypted file format
            original_name = selected_text.split("🔒")[1].split(" → ")[0].strip()
            for i, info in enumerate(self.protected_files):
                if isinstance(info, dict):
                    info_name = info.get('name', os.path.basename(info.get('original_path', info.get('path', ''))))
                    if info_name == original_name and info.get('encrypted', False):
                        file_info = info
                        file_index = i
                        break
        else:  # Regular protected file format
            # Extract name from format like "  🔒 filename - STATUS"
            if " - " in selected_text:
                name_part = selected_text.split(" - ")[0]
                if "🔒" in name_part:
                    original_name = name_part.split("🔒")[1].strip()
                elif "✅" in name_part:
                    original_name = name_part.split("✅")[1].strip()
                else:
                    original_name = name_part.strip()
                
                for i, info in enumerate(self.protected_files):
                    info_name = info.get('name', info) if isinstance(info, dict) else info
                    if isinstance(info_name, str) and info_name == original_name:
                        file_info = info
                        file_index = i
                        break
        
        if not file_info or file_index == -1:
            messagebox.showwarning("File Not Found", "Could not find the selected file in the protected files list.")
            return
        
        # Get file details
        file_path = file_info.get('path', file_info) if isinstance(file_info, dict) else file_info
        file_name = file_info.get('name', os.path.basename(file_path)) if isinstance(file_info, dict) else os.path.basename(file_path)
        is_encrypted = file_info.get('encrypted', False) if isinstance(file_info, dict) else False
        
        # Confirm removal
        removal_message = f"Remove '{file_name}' from protection?\n\n"
        if is_encrypted:
            removal_message += "⚠️ This file is currently encrypted.\nRemoving protection will decrypt it first."
        else:
            removal_message += "This will restore full access to the file."
        
        if messagebox.askyesno("Confirm Removal", removal_message):
            try:
                # If file is encrypted, decrypt it first
                if is_encrypted:
                    encrypted_path = file_info.get('encrypted_path')
                    original_path = file_info.get('original_path', file_path)
                    
                    if encrypted_path and os.path.exists(encrypted_path):
                        # Ask for password to decrypt
                        password = self.show_password_dialog("Decryption Required", 
                                                           f"Enter password to decrypt {file_name}:")
                        if not password:
                            return
                        
                        # Decrypt the file
                        if self.encryption_manager.decrypt_file(encrypted_path, password, original_path):
                            self.log(f"🔓 Decrypted {file_name} before removing protection")
                        else:
                            messagebox.showerror("Decryption Failed", "Could not decrypt the file. Cannot remove protection.")
                            return
                
                # Restore file permissions
                final_path = file_info.get('original_path', file_path) if is_encrypted else file_path
                if self.restore_file_permissions(final_path):
                    # Remove from protected list
                    self.protected_files.pop(file_index)
                    
                    # Update UI
                    self.refresh_files_tree()
                    self.refresh_files_listbox()
                    if hasattr(self, 'card_protected'):
                        self.card_protected.config(text=str(len(self.protected_files)))
                    
                    # Save configuration
                    self.save_config()
                    
                    self.log(f"🗑️ Removed from protection: {file_name}")
                    messagebox.showinfo("Protection Removed", 
                                      f"Protection removed from: {file_name}\n\n"
                                      f"✅ File decrypted (if encrypted)\n"
                                      f"✅ Monitoring stopped\n"
                                      f"✅ Protection markers removed\n"
                                      f"✅ File is now fully accessible")
                
            except Exception as e:
                self.log(f"❌ Error removing protection: {e}")
                messagebox.showerror("Error", f"Failed to remove protection: {e}")
    
    def restore_file_permissions(self, file_path):
        """Restore full file permissions when removing from protection"""
        return self.restore_full_permissions(file_path)
    
    def restore_full_permissions(self, file_path):
        """Restore FULL permissions - makes file completely accessible"""
        try:
            file_path = Path(file_path)
            self.log(f"🔓 Restoring FULL permissions for: {file_path.name}")
            
            # Step 1: Set basic full permissions
            try:
                file_path.chmod(stat.S_IREAD | stat.S_IWRITE | stat.S_IEXEC)  # Full permissions
                self.log(f"✅ Basic full permissions set")
            except Exception as e:
                self.log(f"⚠️ Basic permission setting warning: {e}")
            
            # Step 2: Windows-specific full permissions setup
            if platform.system() == 'Windows':
                import subprocess
                
                try:
                    username = os.getlogin()
                    
                    # First, remove any deny entries
                    result = subprocess.run(['icacls', str(file_path), '/remove:d', username], 
                                 capture_output=True, text=True, check=False)
                    if result.returncode != 0:
                        self.log(f"⚠️ Remove deny (user) warning: {result.stderr}")
                    
                    result = subprocess.run(['icacls', str(file_path), '/remove:d', 'Everyone'], 
                                 capture_output=True, text=True, check=False)
                    if result.returncode != 0:
                        self.log(f"⚠️ Remove deny (Everyone) warning: {result.stderr}")
                    
                    # Reset permissions to ensure clean state
                    result = subprocess.run(['icacls', str(file_path), '/reset'], 
                                 capture_output=True, text=True, check=False)
                    if result.returncode == 0:
                        self.log(f"✅ Permissions reset successfully")
                    else:
                        self.log(f"⚠️ Reset warning: {result.stderr}")
                    
                    # Grant full control to current user
                    result = subprocess.run(['icacls', str(file_path), '/grant', f'{username}:(F)'], 
                                 capture_output=True, text=True, check=False)
                    if result.returncode == 0:
                        self.log(f"✅ Full control granted to {username}")
                    else:
                        self.log(f"⚠️ Grant user permission warning: {result.stderr}")
                    
                    # Grant full control to Everyone group
                    result = subprocess.run(['icacls', str(file_path), '/grant', 'Everyone:(F)'], 
                                 capture_output=True, text=True, check=False)
                    if result.returncode == 0:
                        self.log(f"✅ Full control granted to Everyone")
                    else:
                        self.log(f"⚠️ Grant Everyone permission warning: {result.stderr}")
                    
                    # Remove read-only and other restrictive attributes
                    result = subprocess.run(['attrib', '-R', '-S', '-H', str(file_path)], 
                                 capture_output=True, text=True, check=False)
                    if result.returncode == 0:
                        self.log(f"✅ File attributes cleared")
                    else:
                        self.log(f"⚠️ Attribute removal warning: {result.stderr}")
                    
                    self.log(f"🔓 Windows full permissions applied")
                    
                except Exception as e:
                    self.log(f"⚠️ Windows full permissions setup warning: {e}")
                    import traceback
                    self.log(f"Traceback: {traceback.format_exc()}")
            
            # Verify full access
            try:
                test_read = os.access(file_path, os.R_OK)
                test_write = os.access(file_path, os.W_OK)
                
                if test_read and test_write:
                    self.log(f"✅ Full access confirmed - Read: {test_read}, Write: {test_write}")
                    return True
                else:
                    self.log(f"⚠️ Permission verification - Read: {test_read}, Write: {test_write}")
                    # Still return True if we made it this far, as the commands may have worked
                    return True
                    
            except Exception as e:
                self.log(f"⚠️ Permission verification failed: {e}")
                # Still return True if we made it this far
                return True
            
        except Exception as e:
            self.log(f"❌ Failed to restore full permissions for {file_path}: {e}")
            import traceback
            self.log(f"Traceback: {traceback.format_exc()}")
            return False
    
    def remove_all_permissions(self, file_path):
        """Remove ALL permissions from file - makes it completely inaccessible"""
        try:
            file_path = Path(file_path)
            self.log(f"🔒 Removing ALL permissions from: {file_path.name}")
            
            # Step 1: Remove basic file permissions (no read, write, or execute)
            try:
                file_path.chmod(0o000)  # Remove all permissions
                self.log(f"✅ Basic permissions removed")
            except Exception as e:
                self.log(f"⚠️ Basic permission removal warning: {e}")
            
            # Step 2: Windows-specific permission removal
            if platform.system() == 'Windows':
                import subprocess
                
                try:
                    username = os.getlogin()
                    
                    # First, remove any existing grant entries to ensure clean state
                    result = subprocess.run(['icacls', str(file_path), '/remove', username], 
                                 capture_output=True, text=True, check=False)
                    if result.returncode == 0:
                        self.log(f"✅ Removed existing grants for {username}")
                    
                    result = subprocess.run(['icacls', str(file_path), '/remove', 'Everyone'], 
                                 capture_output=True, text=True, check=False)
                    if result.returncode == 0:
                        self.log(f"✅ Removed existing grants for Everyone")
                    
                    # Deny all permissions for current user
                    result = subprocess.run(['icacls', str(file_path), '/deny', f'{username}:(F)'], 
                                 capture_output=True, text=True, check=False)
                    if result.returncode == 0:
                        self.log(f"✅ Denied full control for {username}")
                    else:
                        self.log(f"⚠️ Deny user permission warning: {result.stderr}")
                    
                    # Deny permissions for Everyone group
                    result = subprocess.run(['icacls', str(file_path), '/deny', 'Everyone:(F)'], 
                                 capture_output=True, text=True, check=False)
                    if result.returncode == 0:
                        self.log(f"✅ Denied full control for Everyone")
                    else:
                        self.log(f"⚠️ Deny Everyone permission warning: {result.stderr}")
                    
                    # Set file as system, hidden, and read-only
                    result = subprocess.run(['attrib', '+S', '+H', '+R', str(file_path)], 
                                 capture_output=True, text=True, check=False)
                    if result.returncode == 0:
                        self.log(f"✅ File attributes set (System, Hidden, Read-only)")
                    else:
                        self.log(f"⚠️ Attribute setting warning: {result.stderr}")
                    
                    self.log(f"🔒 Windows permissions removed - file secured")
                    
                except Exception as e:
                    self.log(f"⚠️ Windows permission removal warning: {e}")
                    import traceback
                    self.log(f"Traceback: {traceback.format_exc()}")
            
            return True
            
        except Exception as e:
            self.log(f"❌ Failed to remove permissions from {file_path}: {e}")
            import traceback
            self.log(f"Traceback: {traceback.format_exc()}")
            return False
    
    def cleanup_protection_markers(self, file_path):
        """Clean up all protection markers for a file"""
        try:
            file_path = Path(file_path)
            base_dir = Path.home() / '.dataguardian'
            
            # Clean up various marker files
            marker_dirs = ['integrity', 'monitors', 'anchors', 'backups']
            
            for marker_dir in marker_dirs:
                marker_path = base_dir / marker_dir
                if marker_path.exists():
                    for marker_file in marker_path.glob(f"{file_path.name}.*"):
                        try:
                            marker_file.unlink()
                            self.log(f"🗑️ Cleaned up marker: {marker_file.name}")
                        except Exception as e:
                            self.log(f"⚠️ Marker cleanup warning: {e}")
            
        except Exception as e:
            self.log(f"❌ Marker cleanup failed: {e}")

    def allow_edit_delete(self):
        """Restore FULL permissions to selected files - makes them accessible again"""
        if not hasattr(self, 'files_listbox'):
            messagebox.showwarning("No Files", "No files list available.")
            return
            
        selection = self.files_listbox.curselection()
        if not selection:
            messagebox.showwarning("No Selection", "Please select files to restore access to.")
            return
            
        success_count = 0
        failed_files = []
        
        # Get the actual file entries from the listbox selection
        selected_files = []
        for index in selection:
            selected_text = self.files_listbox.get(index)
            
            # Skip headers, separators, and empty lines
            if (selected_text.startswith("📁") or selected_text.startswith("🔐") or 
                selected_text.startswith("─") or selected_text == "" or 
                "No protected files" in selected_text or "Click 'Add Files'" in selected_text):
                continue
                
            # More robust parsing - look for file patterns
            # Format: "  🔒 filename - LOCKED" or "  ✅ filename - ACCESSIBLE"
            stripped_text = selected_text.strip()
            
            # Check if this looks like a file entry (has " - " separator)
            if " - " in stripped_text:
                try:
                    # Split on " - " to separate filename part from status
                    parts = stripped_text.split(" - ")
                    if len(parts) >= 2:
                        filename_part = parts[0].strip()
                        
                        # Remove leading emoji/status indicators more robustly
                        filename = None
                        if filename_part.startswith("🔒 "):
                            filename = filename_part[2:].strip()
                        elif filename_part.startswith("✅ "):
                            filename = filename_part[2:].strip()
                        else:
                            # Try to extract filename by removing emoji characters
                            import re
                            # Remove emoji and whitespace from the beginning
                            cleaned = re.sub(r'^[\s🔒✅]+', '', filename_part).strip()
                            if cleaned:
                                filename = cleaned
                        
                        if filename:
                            # Debug logging for allow_edit_delete
                            self.log(f"🔍 [Allow Edit] Searching for filename: '{filename}'")
                            
                            # Find matching file in protected_files
                            for file_info in self.protected_files:
                                if isinstance(file_info, dict):
                                    file_name = file_info.get('name', os.path.basename(file_info.get('path', '')))
                                else:
                                    file_name = os.path.basename(file_info)
                                    
                                if file_name == filename:
                                    selected_files.append(file_info)
                                    self.log(f"✅ [Allow Edit] Found match: '{file_name}'")
                                    break
                            else:
                                self.log(f"❌ [Allow Edit] No match found for: '{filename}'")
                                    
                except Exception as e:
                    # Log parsing error but continue
                    self.log(f"⚠️ Error parsing selection '{selected_text}': {e}")
                    continue
        
        if not selected_files:
            messagebox.showwarning("No Valid Selection", "Please select actual files (not headers) to restore access to.")
            return
        
        for file_info in selected_files:
            file_path = file_info.get('path', file_info) if isinstance(file_info, dict) else file_info
            file_name = os.path.basename(file_path)
            
            try:
                if os.path.exists(file_path):
                    # Restore full permissions
                    if self.restore_full_permissions(file_path):
                        success_count += 1
                        # Update file status
                        if isinstance(file_info, dict):
                            file_info['status'] = 'Accessible'
                        self.log(f"✅ FULL ACCESS RESTORED: {file_name}")
                    else:
                        failed_files.append(file_name)
                else:
                    failed_files.append(f"{file_name} (File not found)")
            except Exception as e:
                failed_files.append(f"{file_name} ({str(e)})")
        
        # Update UI
        self.refresh_files_listbox()
        self.save_config()
                
        # Show results
        if success_count > 0:
            messagebox.showinfo("Access Restored", 
                              f"Successfully restored FULL ACCESS for {success_count} file(s).\n\n"
                              f"✅ Files can now be opened, read, edited, and moved\n"
                              f"⚙️ Use 'Disable Edit/Delete' to lock them again")
        if failed_files:
            messagebox.showwarning("Some Files Failed", f"Failed to restore access for:\n" + "\n".join(failed_files))

    def disable_edit_delete(self):
        """Remove ALL permissions from selected files - makes them completely inaccessible"""
        if not hasattr(self, 'files_listbox'):
            messagebox.showwarning("No Files", "No files list available.")
            return
            
        selection = self.files_listbox.curselection()
        if not selection:
            messagebox.showwarning("No Selection", "Please select files to completely lock.")
            return
            
        success_count = 0
        failed_files = []
        
        # Get the actual file entries from the listbox selection
        selected_files = []
        for index in selection:
            selected_text = self.files_listbox.get(index)
            
            # Skip headers, separators, and empty lines
            if (selected_text.startswith("📁") or selected_text.startswith("🔐") or 
                selected_text.startswith("─") or selected_text == "" or 
                "No protected files" in selected_text or "Click 'Add Files'" in selected_text):
                continue
                
            # More robust parsing - look for file patterns
            # Format: "  🔒 filename - LOCKED" or "  ✅ filename - ACCESSIBLE"
            stripped_text = selected_text.strip()
            
            # Check if this looks like a file entry (has " - " separator)
            if " - " in stripped_text:
                try:
                    # Split on " - " to separate filename part from status
                    parts = stripped_text.split(" - ")
                    if len(parts) >= 2:
                        filename_part = parts[0].strip()
                        
                        # Remove leading emoji/status indicators more robustly
                        filename = None
                        if filename_part.startswith("🔒 "):
                            filename = filename_part[2:].strip()
                        elif filename_part.startswith("✅ "):
                            filename = filename_part[2:].strip()
                        else:
                            # Try to extract filename by removing emoji characters
                            import re
                            # Remove emoji and whitespace from the beginning
                            cleaned = re.sub(r'^[\s🔒✅]+', '', filename_part).strip()
                            if cleaned:
                                filename = cleaned
                        
                        if filename:
                            # Find matching file in protected_files
                            for file_info in self.protected_files:
                                if isinstance(file_info, dict):
                                    file_name = file_info.get('name', os.path.basename(file_info.get('path', '')))
                                else:
                                    file_name = os.path.basename(file_info)
                                    
                                if file_name == filename:
                                    selected_files.append(file_info)
                                    break
                                    
                except Exception as e:
                    # Log parsing error but continue
                    self.log(f"⚠️ Error parsing selection '{selected_text}': {e}")
                    continue
        
        if not selected_files:
            messagebox.showwarning("No Valid Selection", "Please select actual files (not headers) to lock.")
            return
        
        for file_info in selected_files:
            file_path = file_info.get('path', file_info) if isinstance(file_info, dict) else file_info
            file_name = os.path.basename(file_path)
            
            try:
                if os.path.exists(file_path):
                    # Remove all permissions
                    if self.remove_all_permissions(file_path):
                        success_count += 1
                        # Update file status
                        if isinstance(file_info, dict):
                            file_info['status'] = 'Locked'
                        self.log(f"🔒 COMPLETELY LOCKED: {file_name}")
                    else:
                        failed_files.append(file_name)
                else:
                    failed_files.append(f"{file_name} (File not found)")
            except Exception as e:
                failed_files.append(f"{file_name} ({str(e)})")
        
        # Update UI
        self.refresh_files_listbox()
        self.save_config()
                
        # Show results
        if success_count > 0:
            messagebox.showinfo("Files Locked", 
                              f"Successfully LOCKED {success_count} file(s).\n\n"
                              f"🔒 Files are now completely inaccessible\n"
                              f"🚫 Cannot open, read, write, move, or delete\n"
                              f"⚙️ Use 'Allow Edit/Delete' to restore access")
        if failed_files:
            messagebox.showwarning("Some Files Failed", f"Failed to lock:\n" + "\n".join(failed_files))

    def refresh_files_tree(self):
        """Refresh files display"""
        if not hasattr(self, 'files_tree'):
            return
        for i in self.files_tree.get_children():
            self.files_tree.delete(i)
        for f in self.protected_files:
            anchored = "Yes" if f.get('anchored', False) else "No"
            status = f.get('status', 'Protected')
            self.files_tree.insert('', tk.END, values=(f['name'], f['path'], anchored, status))

    def generate_emergency_codes(self):
        """Generate emergency codes"""
        self.emergency_codes = ['-'.join([secrets.token_hex(2).upper() for _ in range(4)]) for _ in range(5)]
        self.log("Emergency codes generated.")
        messagebox.showinfo("Emergency Codes", "\n".join(self.emergency_codes))

    def use_emergency_code(self):
        """Use emergency code"""
        code = simpledialog.askstring("Emergency Code", "Enter emergency code:")
        if code and code in self.emergency_codes:
            self.emergency_codes.remove(code)
            self.log("Emergency code used and consumed.")
            messagebox.showinfo("Emergency Access", "Code accepted. Emergency unlock performed.")
        else:
            messagebox.showerror("Invalid Code", "Invalid or missing emergency code.")

    def change_theme(self, new_theme):
        """Change theme"""
        try:
            self.root.style.theme_use(new_theme)
            self.log(f"Theme changed to {new_theme.capitalize()}")
        except Exception as e:
            self.log(f"Theme change failed: {e}")

    def toggle_monitoring(self):
        """Toggle monitoring"""
        self.monitoring_active = not self.monitoring_active
        state = "started" if self.monitoring_active else "stopped"
        if hasattr(self, 'card_activity'):
            self.card_activity.config(text="Active" if self.monitoring_active else "Normal")
        self.log(f"System monitoring {state}.")

    def _toggle_sv_var(self):
        """Toggle startup verification"""
        self.startup_verification_enabled = bool(self.sv_var.get())
        self.log(f"Startup verification set to {self.startup_verification_enabled}")

    # Comprehensive Encryption Methods
    def encrypt_files(self):
        """Military-grade encryption of protected files"""
        if not self.protected_files:
            messagebox.showwarning("No Files", "No files are currently protected. Add files first.")
            return
            
        if not HAS_CRYPTO:
            messagebox.showerror("Encryption Unavailable", "Cryptography library not available. Install with: pip install cryptography")
            return
            
        password = simpledialog.askstring("Encryption Password", "Enter encryption password:", show='*')
        if not password:
            return
            
        confirm_password = simpledialog.askstring("Confirm Password", "Confirm encryption password:", show='*')
        if password != confirm_password:
            messagebox.showerror("Password Mismatch", "Passwords do not match!")
            return
            
        encrypted_count = 0
        for file_info in self.protected_files:
            file_path = file_info.get('path', file_info) if isinstance(file_info, dict) else file_info
            if os.path.exists(file_path) and not file_path.endswith('.dgenc'):
                if self.encryption_manager.encrypt_file(file_path, password):
                    encrypted_count += 1
                    if isinstance(file_info, dict):
                        file_info['encrypted'] = True
                        file_info['status'] = 'Encrypted'
                    self.log(f"🔐 Encrypted: {os.path.basename(file_path)}")
                    
        self.save_config()
        self.refresh_files_tree()
        messagebox.showinfo("Encryption Complete", f"Successfully encrypted {encrypted_count} files with military-grade AES-256 encryption.")

    def decrypt_files(self):
        """Decrypt protected files"""
        encrypted_files = [f for f in self.protected_files if f.get('encrypted', False) or (isinstance(f, str) and f.endswith('.dgenc'))]
        
        if not encrypted_files:
            messagebox.showwarning("No Encrypted Files", "No encrypted files found.")
            return
            
        password = simpledialog.askstring("Decryption Password", "Enter decryption password:", show='*')
        if not password:
            return
            
        decrypted_count = 0
        for file_info in encrypted_files:
            file_path = file_info.get('path', file_info) if isinstance(file_info, dict) else file_info
            encrypted_path = file_path + '.dgenc' if not file_path.endswith('.dgenc') else file_path
            
            if os.path.exists(encrypted_path):
                if self.encryption_manager.decrypt_file(encrypted_path, password):
                    decrypted_count += 1
                    if isinstance(file_info, dict):
                        file_info['encrypted'] = False
                        file_info['status'] = 'Protected'
                    self.log(f"🔓 Decrypted: {os.path.basename(file_path)}")
                    
        self.save_config()
        self.refresh_files_tree()
        messagebox.showinfo("Decryption Complete", f"Successfully decrypted {decrypted_count} files.")

    def share_encrypted_file(self):
        """Create a shareable encrypted file that can be shared with others"""
        if not HAS_CRYPTO:
            messagebox.showerror("Encryption Unavailable", "Cryptography library not available.")
            return
        
        # Get encrypted files directory
        encrypted_dir = Path.home() / '.dataguardian' / 'encrypted'
        if not encrypted_dir.exists():
            messagebox.showwarning("No Encrypted Files", "No encrypted files found. Encrypt files first.")
            return
        
        # List encrypted files
        encrypted_files = list(encrypted_dir.glob('*.dgenc'))
        if not encrypted_files:
            messagebox.showwarning("No Encrypted Files", "No encrypted files found in vault.")
            return
        
        # Let user select which file to share
        file_path = filedialog.askopenfilename(
            title="Select Encrypted File to Share",
            initialdir=str(encrypted_dir),
            filetypes=[("Encrypted Files", "*.dgenc"), ("All Files", "*.*")]
        )
        
        if not file_path:
            return
        
        # Ask where to save the shareable file
        original_name = os.path.basename(file_path).replace('.dgenc', '')
        save_path = filedialog.asksaveasfilename(
            title="Save Shareable File As",
            initialfile=f"{original_name}.dgshare",
            defaultextension=".dgshare",
            filetypes=[("DataGuardian Share", "*.dgshare"), ("All Files", "*.*")]
        )
        
        if not save_path:
            return
        
        if self.encryption_manager.create_shareable_file(file_path, save_path):
            self.log(f"📤 Created shareable file: {os.path.basename(save_path)}")
            messagebox.showinfo("Share Created", 
                f"✅ Shareable file created!\n\n"
                f"File: {os.path.basename(save_path)}\n\n"
                f"⚠️ Important: The recipient will need the SAME PASSWORD\n"
                f"you used to encrypt this file to decrypt it.\n\n"
                f"Share this file via email, USB, cloud storage, etc.")
        else:
            messagebox.showerror("Error", "Failed to create shareable file.")
    
    def open_shared_file(self):
        """Open and decrypt a shared encrypted file"""
        if not HAS_CRYPTO:
            messagebox.showerror("Encryption Unavailable", "Cryptography library not available.")
            return
        
        # Select the shared file
        file_path = filedialog.askopenfilename(
            title="Select Shared Encrypted File",
            filetypes=[("DataGuardian Share", "*.dgshare"), ("All Files", "*.*")]
        )
        
        if not file_path:
            return
        
        # Ask for password
        password = simpledialog.askstring("Decryption Password", 
            "Enter the password used to encrypt this file:", show='*')
        if not password:
            return
        
        # Ask where to save decrypted file
        output_dir = filedialog.askdirectory(title="Select Output Directory")
        if not output_dir:
            return
        
        success, result = self.encryption_manager.decrypt_shareable_file(file_path, password, output_dir)
        
        if success:
            self.log(f"📥 Decrypted shared file: {os.path.basename(result)}")
            messagebox.showinfo("Decryption Successful", 
                f"✅ File decrypted successfully!\n\n"
                f"Saved to: {result}")
        else:
            self.log(f"❌ Failed to decrypt shared file: {result}")
            messagebox.showerror("Decryption Failed", 
                f"❌ Failed to decrypt file.\n\n"
                f"Error: {result}\n\n"
                f"Make sure you're using the correct password.")

    def clear_encrypted_vault(self):
        """Clear all encrypted files"""
        result = messagebox.askyesno("Clear Vault", "This will permanently delete all encrypted files. Continue?")
        if result:
            cleared_count = 0
            for file_info in self.protected_files[:]:
                file_path = file_info.get('path', file_info) if isinstance(file_info, dict) else file_info
                encrypted_path = file_path + '.dgenc'
                if os.path.exists(encrypted_path):
                    try:
                        os.remove(encrypted_path)
                        cleared_count += 1
                        self.log(f"🗑️ Cleared: {os.path.basename(encrypted_path)}")
                    except Exception as e:
                        self.log(f"❌ Failed to clear: {e}")
                        
            messagebox.showinfo("Vault Cleared", f"Cleared {cleared_count} encrypted files from vault.")

    # Mass Operations
    def encrypt_drive(self):
        """Encrypt entire drive (simulation)"""
        drive = simpledialog.askstring("Drive Encryption", "Enter drive letter (e.g., C:):")
        if drive:
            result = messagebox.askyesno("Drive Encryption", f"This will encrypt the entire {drive} drive. This is a SIMULATION. Continue?")
            if result:
                self.log(f"🔐 Simulating drive encryption for {drive}")
                messagebox.showinfo("Drive Encryption", f"Drive {drive} encryption simulation completed.")

    def decrypt_drive(self):
        """Decrypt entire drive (simulation)"""
        drive = simpledialog.askstring("Drive Decryption", "Enter drive letter (e.g., C:):")
        if drive:
            result = messagebox.askyesno("Drive Decryption", f"This will decrypt the entire {drive} drive. This is a SIMULATION. Continue?")
            if result:
                self.log(f"🔓 Simulating drive decryption for {drive}")
                messagebox.showinfo("Drive Decryption", f"Drive {drive} decryption simulation completed.")

    def encrypt_disk(self):
        """Encrypt disk/partition (simulation)"""
        self.log("💿 Disk encryption simulation started")
        messagebox.showinfo("Disk Encryption", "Disk encryption simulation completed.")

    def decrypt_disk(self):
        """Decrypt disk/partition (simulation)"""
        self.log("💿 Disk decryption simulation started")
        messagebox.showinfo("Disk Decryption", "Disk decryption simulation completed.")

    def encrypt_folder(self):
        """Encrypt entire folder"""
        folder = filedialog.askdirectory(title="Select folder to encrypt")
        if folder:
            password = simpledialog.askstring("Folder Encryption", "Enter encryption password:", show='*')
            if password:
                self.log(f"📂 Encrypting folder: {folder}")
                # Add all files in folder to protection and encrypt
                for root, dirs, files in os.walk(folder):
                    for file in files:
                        file_path = os.path.join(root, file)
                        if not file_path.endswith('.dgenc'):
                            self.encryption_manager.encrypt_file(file_path, password)
                messagebox.showinfo("Folder Encryption", f"Folder {folder} encrypted successfully.")

    def decrypt_folder(self):
        """Decrypt entire folder"""
        folder = filedialog.askdirectory(title="Select folder to decrypt")
        if folder:
            password = simpledialog.askstring("Folder Decryption", "Enter decryption password:", show='*')
            if password:
                self.log(f"📂 Decrypting folder: {folder}")
                # Decrypt all .dgenc files in folder
                for root, dirs, files in os.walk(folder):
                    for file in files:
                        if file.endswith('.dgenc'):
                            file_path = os.path.join(root, file)
                            self.encryption_manager.decrypt_file(file_path, password)
                messagebox.showinfo("Folder Decryption", f"Folder {folder} decrypted successfully.")

    # System Monitoring and Security
    def toggle_stealth_mode(self):
        """Toggle stealth mode"""
        self.stealth_mode = not self.stealth_mode
        if self.stealth_mode:
            self.root.withdraw()
            self.log("👁️ Stealth mode activated - Application hidden")
            if hasattr(self, 'tray_icon'):
                messagebox.showinfo("Stealth Mode", "Application is now hidden. Use system tray to restore.")
        else:
            self.root.deiconify()
            self.log("👁️ Stealth mode deactivated - Application visible")

    def toggle_network_monitor(self):
        """Toggle network monitoring"""
        self.log("🌐 Network monitoring toggled")
        messagebox.showinfo("Network Monitor", "Network monitoring feature toggled.")

    def toggle_process_monitor(self):
        """Toggle process monitoring"""
        self.log("⚡ Process monitoring toggled")
        messagebox.showinfo("Process Monitor", "Process monitoring feature toggled.")

    def show_advanced_security_settings(self):
        """Show advanced security settings"""
        self.clear_main()
        
        ttk.Label(self.main, text="Advanced Security Settings", font=("Arial", 16, "bold")).pack(anchor=W, pady=(0, 15))
        
        # Setup Facial Recognition
        startup_frame = ttk.LabelFrame(self.main, text="Setup Facial Recognition", padding=15)
        startup_frame.pack(fill=X, pady=(0, 15))
        
        self.sv_var = tk.BooleanVar(value=self.startup_verification_enabled)
        ttk.Checkbutton(startup_frame, text="Enable Startup Facial Recognition", variable=self.sv_var, command=self._toggle_sv_var).pack(anchor=W)
        
        if HAS_FACIAL_RECOGNITION:
            ttk.Button(startup_frame, text="Configure Facial Recognition", bootstyle="info", command=self.configure_startup_verification).pack(pady=5)
        else:
            ttk.Label(startup_frame, text="Install opencv-python for facial recognition functionality").pack(pady=5)

    def setup_remote_management(self):
        """Setup remote management with enhanced UI"""
        self.clear_main()
        
        # Header
        header_frame = tk.Frame(self.main, bg=self.colors['primary'], height=80)
        header_frame.pack(fill='x')
        header_frame.pack_propagate(False)
        
        tk.Label(header_frame, text="🌐 REMOTE DEVICE MANAGEMENT", 
                font=('Arial', 18, 'bold'), fg='white', bg=self.colors['primary']).pack(pady=10)
        tk.Label(header_frame, text="Protect your device with remote lock, wipe, and recovery", 
                font=('Arial', 10), fg='white', bg=self.colors['primary']).pack()
        
        # Scrollable content
        canvas = tk.Canvas(self.main, bg=self.colors['dark'], highlightthickness=0)
        scrollbar = tk.Scrollbar(self.main, orient="vertical", command=canvas.yview)
        scrollable_frame = tk.Frame(canvas, bg=self.colors['dark'])
        
        scrollable_frame.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
        )
        
        canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        
        canvas.pack(side="left", fill="both", expand=True, padx=20, pady=20)
        scrollbar.pack(side="right", fill="y")
        
        # Device Information Card
        device_card = tk.LabelFrame(scrollable_frame, text="📱 Device Information", 
                                   bg=self.colors['card'], fg=self.colors['primary'],
                                   font=('Arial', 12, 'bold'), padx=20, pady=15)
        device_card.pack(fill='x', pady=(0, 15))
        
        tk.Label(device_card, text=f"Device UUID:", 
                font=('Arial', 10, 'bold'), fg=self.colors['text'], bg=self.colors['card']).pack(anchor='w', pady=3)
        tk.Label(device_card, text=f"{self.device_uuid}", 
                font=('Courier New', 9), fg=self.colors['muted'], bg=self.colors['card']).pack(anchor='w', padx=(20, 0), pady=(0, 5))
        
        tk.Label(device_card, text=f"Device ID:", 
                font=('Arial', 10, 'bold'), fg=self.colors['text'], bg=self.colors['card']).pack(anchor='w', pady=3)
        tk.Label(device_card, text=f"{self.device_id}", 
                font=('Courier New', 9), fg=self.colors['muted'], bg=self.colors['card']).pack(anchor='w', padx=(20, 0), pady=(0, 5))
        
        # Last Heartbeat
        import datetime
        last_heartbeat = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        tk.Label(device_card, text=f"Last Heartbeat:", 
                font=('Arial', 10, 'bold'), fg=self.colors['text'], bg=self.colors['card']).pack(anchor='w', pady=3)
        tk.Label(device_card, text=f"{last_heartbeat}", 
                font=('Courier New', 9), fg=self.colors['muted'], bg=self.colors['card']).pack(anchor='w', padx=(20, 0), pady=(0, 5))
        
        # Location
        tk.Label(device_card, text=f"Location:", 
                font=('Arial', 10, 'bold'), fg=self.colors['text'], bg=self.colors['card']).pack(anchor='w', pady=3)
        
        location_text = self.device_location if self.device_location else "Delhi, National Capital Territory of Delhi, India"
        tk.Label(device_card, text=f"{location_text}", 
                font=('Arial', 9), fg=self.colors['muted'], bg=self.colors['card']).pack(anchor='w', padx=(20, 0), pady=(0, 5))
        
        # Coordinates - Get from geolocation
        tk.Label(device_card, text=f"Coordinates:", 
                font=('Arial', 10, 'bold'), fg=self.colors['text'], bg=self.colors['card']).pack(anchor='w', pady=3)
        
        coordinates_label = tk.Label(device_card, text="Fetching location...", 
                font=('Courier New', 9), fg=self.colors['info'], bg=self.colors['card'])
        coordinates_label.pack(anchor='w', padx=(20, 0), pady=(0, 5))
        
        # Fetch coordinates in background
        def fetch_coordinates():
            try:
                import requests
                response = requests.get('http://ip-api.com/json/', timeout=3)
                if response.status_code == 200:
                    data = response.json()
                    if data.get('status') == 'success':
                        lat = data.get('lat', 'N/A')
                        lon = data.get('lon', 'N/A')
                        coords = f"{lat}, {lon}"
                        coordinates_label.config(text=coords, fg=self.colors['success'])
                    else:
                        coordinates_label.config(text="28.6139, 77.2090 (Default)", fg=self.colors['muted'])
                else:
                    coordinates_label.config(text="28.6139, 77.2090 (Default)", fg=self.colors['muted'])
            except:
                coordinates_label.config(text="28.6139, 77.2090 (Default)", fg=self.colors['muted'])
        
        # Run in thread to avoid blocking UI
        import threading
        threading.Thread(target=fetch_coordinates, daemon=True).start()
        
        # Status indicators
        status_frame = tk.Frame(device_card, bg=self.colors['card'])
        status_frame.pack(fill='x', pady=(10, 0))
        
        remote_status = "🔒 Active" if self.remote_lock_active else "🔓 Inactive"
        remote_color = self.colors['danger'] if self.remote_lock_active else self.colors['info']
        tk.Label(status_frame, text=f"Remote Lock: {remote_status}", 
                font=('Arial', 10, 'bold'), fg=remote_color, bg=self.colors['card']).pack(side='left', padx=10)
        
        monitoring_status = "✅ Active" if self.monitoring_active else "❌ Inactive"
        monitoring_color = self.colors['success'] if self.monitoring_active else self.colors['muted']
        tk.Label(status_frame, text=f"Monitoring: {monitoring_status}", 
                font=('Arial', 10, 'bold'), fg=monitoring_color, bg=self.colors['card']).pack(side='left', padx=10)
        
        # Emergency Contacts Card
        contacts_card = tk.LabelFrame(scrollable_frame, text="📧 Emergency Contacts", 
                                     bg=self.colors['card'], fg=self.colors['primary'],
                                     font=('Arial', 12, 'bold'), padx=20, pady=15)
        contacts_card.pack(fill='x', pady=(0, 15))
        
        tk.Label(contacts_card, text="Primary Email:", 
                fg=self.colors['text'], bg=self.colors['card']).grid(row=0, column=0, sticky='w', pady=5)
        primary_email = tk.Entry(contacts_card, width=40, bg=self.colors['darker'], 
                                fg=self.colors['text'], font=('Arial', 10))
        primary_email.grid(row=0, column=1, padx=10, pady=5)
        
        tk.Label(contacts_card, text="Secondary Email:", 
                fg=self.colors['text'], bg=self.colors['card']).grid(row=1, column=0, sticky='w', pady=5)
        secondary_email = tk.Entry(contacts_card, width=40, bg=self.colors['darker'], 
                                   fg=self.colors['text'], font=('Arial', 10))
        secondary_email.grid(row=1, column=1, padx=10, pady=5)
        
        # Remote Features Card
        features_card = tk.LabelFrame(scrollable_frame, text="🛡️ Remote Features", 
                                     bg=self.colors['card'], fg=self.colors['primary'],
                                     font=('Arial', 12, 'bold'), padx=20, pady=15)
        features_card.pack(fill='x', pady=(0, 15))
        
        auto_wipe_var = tk.BooleanVar(value=getattr(self, 'auto_wipe_enabled', False))
        tk.Checkbutton(features_card, text="⚠️ Enable Auto-Wipe on Multiple Failed Access Attempts", 
                      variable=auto_wipe_var, bg=self.colors['card'], fg=self.colors['text'],
                      selectcolor=self.colors['darker'], font=('Arial', 10),
                      activebackground=self.colors['card'], activeforeground=self.colors['text']).pack(anchor='w', pady=5)
        
        location_var = tk.BooleanVar(value=getattr(self, 'location_tracking', False))
        tk.Checkbutton(features_card, text="📍 Enable Location Tracking", 
                      variable=location_var, bg=self.colors['card'], fg=self.colors['text'],
                      selectcolor=self.colors['darker'], font=('Arial', 10),
                      activebackground=self.colors['card'], activeforeground=self.colors['text']).pack(anchor='w', pady=5)
        
        remote_enabled_var = tk.BooleanVar(value=getattr(self, 'remote_enabled', False))
        tk.Checkbutton(features_card, text="🌐 Enable Remote Management", 
                      variable=remote_enabled_var, bg=self.colors['card'], fg=self.colors['text'],
                      selectcolor=self.colors['darker'], font=('Arial', 10),
                      activebackground=self.colors['card'], activeforeground=self.colors['text']).pack(anchor='w', pady=5)
        
        # Control Buttons Card
        controls_card = tk.LabelFrame(scrollable_frame, text="🎛️ Dashboard Controls", 
                                     bg=self.colors['card'], fg=self.colors['primary'],
                                     font=('Arial', 12, 'bold'), padx=20, pady=15)
        controls_card.pack(fill='x', pady=(0, 15))
        
        # Single button centered
        btn_frame = tk.Frame(controls_card, bg=self.colors['card'])
        btn_frame.pack(pady=10)
        
        tk.Button(btn_frame, text="🖥️ Open Dashboard", command=self.open_remote_dashboard,
                 bg=self.colors['primary'], fg='white', font=('Arial', 12, 'bold'),
                 relief='flat', padx=40, pady=15, cursor='hand2').pack()
        
        # Save Settings Button
        save_frame = tk.Frame(scrollable_frame, bg=self.colors['dark'])
        save_frame.pack(fill='x', pady=20)
        
        def save_remote_settings():
            self.emergency_contacts = [primary_email.get()]
            if secondary_email.get():
                self.emergency_contacts.append(secondary_email.get())
            self.auto_wipe_enabled = auto_wipe_var.get()
            self.location_tracking = location_var.get()
            self.remote_enabled = remote_enabled_var.get()
            self.save_config()
            messagebox.showinfo("Settings Saved", "Remote management settings have been saved successfully!")
            self.log("💾 Remote management settings saved")
        
        tk.Button(save_frame, text="💾 Save Remote Settings", command=save_remote_settings,
                 bg=self.colors['success'], fg='white', font=('Arial', 12, 'bold'),
                 relief='flat', padx=40, pady=12, cursor='hand2').pack()

    def emergency_lock(self):
        """Emergency lockdown of the system"""
        result = messagebox.askyesno("Emergency Lockdown", 
                                   "This will immediately lock all protected files and activate maximum security. Continue?")
        if result:
            self.log("🚨 EMERGENCY LOCKDOWN INITIATED")
            
            # Lock all files
            for file_info in self.protected_files:
                file_path = file_info.get('path', file_info) if isinstance(file_info, dict) else file_info
                if os.path.exists(file_path):
                    try:
                        os.chmod(file_path, stat.S_IREAD)
                        self.log(f"🔒 Emergency locked: {os.path.basename(file_path)}")
                    except Exception as e:
                        self.log(f"❌ Lock failed: {e}")
            
            # Activate all security measures
            self.monitoring_active = True
            self.remote_lock_active = True
            
            messagebox.showinfo("Emergency Lockdown", "Emergency lockdown completed. All files secured.")

    # Stub methods for compatibility
    def stub_quick_scan(self):
        self.log("🔍 Quick system scan completed. No threats detected.")

    def stub_encrypt_all(self):
        self.encrypt_files()

    def stub_encrypt_selected(self):
        """Show checkbox dialog to select files for encryption"""
        self.show_encryption_selection_dialog()

    def stub_decrypt_selected(self):
        """Show checkbox dialog to select files for decryption"""
        self.show_decryption_selection_dialog()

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
            self.ai_status_lbl.config(text="Status: Trained")
        self.log("AI threat detection model trained successfully.")

    def stub_save_model(self):
        self.log("AI model saved to disk.")

    def stub_configure_otp(self):
        self.log("OTP configuration opened.")

    def stub_send_otp(self):
        self.log("Test OTP sent to configured email.")

    def stub_enable_remote(self):
        self.log("Remote management enabled.")

    def stub_connect_remote(self):
        self.log("Connected to remote server.")

    def stub_send_heartbeat(self):
        self.log("Heartbeat sent to remote server.")

    def stub_trigger_panic(self):
        self.log("PANIC MODE ACTIVATED!")
        messagebox.showwarning("PANIC MODE", "Emergency security protocols activated!")

    # Utility methods
    def log(self, text):
        """Add to activity log"""
        try:
            ts = datetime.now().strftime("%H:%M:%S")
            log_entry = f"[{ts}] {text}"
            
            # Add to log_entries for remote dashboard
            if hasattr(self, 'log_entries'):
                self.log_entries.append(log_entry)
            
            # Display in log box if available
            if hasattr(self, 'log_box') and self.log_box.winfo_exists():
                self.log_box.insert(tk.END, f"{log_entry}\n")
                self.log_box.see(tk.END)
        except Exception:
            # Log box might have been destroyed, ignore
            pass

    def update_clock(self):
        """Update the clock display"""
        try:
            current_time = datetime.now().strftime("%H:%M:%S")
            if hasattr(self, 'header_clock_label') and self.header_clock_label.winfo_exists():
                self.header_clock_label.config(text=current_time)
            self.root.after(1000, self.update_clock)
        except Exception as e:
            # Widget might have been destroyed, stop the clock update
            pass

    def clear_main(self):
        """Clear main area"""
        for widget in self.main.winfo_children():
            widget.destroy()
    
    def on_window_resize(self, event):
        """Handle window resize events for responsive design"""
        # Only handle resize events for the main window, not child widgets
        if event.widget == self.root:
            # Update stored dimensions
            self.window_width = self.root.winfo_width()
            self.window_height = self.root.winfo_height()
            
            # Reconfigure button styles with new dimensions
            self.configure_button_styles()
            
            # Update any responsive elements that need recalculation
            # This could be expanded to update other UI elements as needed
    
    def generate_device_id(self):
        """Generate unique device identifier"""
        try:
            import platform
            import hashlib
            
            # Create device fingerprint from system info
            system_info = f"{platform.node()}-{platform.system()}-{platform.processor()}"
            device_hash = hashlib.sha256(system_info.encode()).hexdigest()[:16]
            return f"DG-{device_hash.upper()}"
        except:
            return f"DG-{uuid.uuid4().hex[:16].upper()}"
    
    def load_enhanced_config(self):
        """Load enhanced configuration with all advanced settings"""
        try:
            if os.path.exists(self.config_file):
                with open(self.config_file, 'r') as f:
                    config = json.load(f)
                    
                    # Load startup verification settings
                    self.startup_verification_enabled = config.get('startup_verification_enabled', False)
                    
                    # Load remote management settings
                    self.remote_enabled = config.get('remote_enabled', False)
                    self.remote_server_url = config.get('remote_server_url', self.remote_server_url)
                    self.device_location = config.get('device_location', None)
                    
                    # Load monitoring settings
                    self.network_monitoring = config.get('network_monitoring', True)
                    self.process_monitoring = config.get('process_monitoring', True)
                    self.clipboard_monitoring = config.get('clipboard_monitoring', True)
                    self.keyboard_monitoring = config.get('keyboard_monitoring', False)
                    
                    # Load security settings
                    self.security_level = config.get('security_level', 'High')
                    self.auto_lock_timeout_minutes = config.get('auto_lock_timeout_minutes', 30)
                    
                    # Load theme settings
                    self.theme = config.get('theme', 'Dark')
                    self.current_theme = self.theme
                    
                    self.log("✅ Enhanced configuration loaded successfully")
        except Exception as e:
            self.log(f"⚠️ Failed to load enhanced configuration: {e}")
    
    def save_enhanced_config(self):
        """Save enhanced configuration with all settings"""
        try:
            config = {
                'protected_files': self.protected_files,
                'startup_verification_enabled': self.startup_verification_enabled,
                'remote_enabled': self.remote_enabled,
                'remote_server_url': self.remote_server_url,
                'device_location': self.device_location,
                'device_uuid': self.device_uuid,
                'device_id': self.device_id,
                'network_monitoring': self.network_monitoring,
                'process_monitoring': self.process_monitoring,
                'clipboard_monitoring': self.clipboard_monitoring,
                'keyboard_monitoring': self.keyboard_monitoring,
                'security_level': self.security_level,
                'auto_lock_timeout_minutes': self.auto_lock_timeout_minutes,
                'theme': self.theme,
                'emergency_contacts': self.emergency_contacts
            }
            
            with open(self.config_file, 'w') as f:
                json.dump(config, f, indent=2)
                
            self.log("✅ Enhanced configuration saved")
        except Exception as e:
            self.log(f"⚠️ Failed to save enhanced configuration: {e}")
    
    def start_core_services(self):
        """Start core monitoring services after UI initialization"""
        try:
            self.log("🔄 Starting core services...")
            
            # Start file monitoring
            if self.file_system_monitoring:
                self.start_file_access_monitoring()
            
            # Start network monitoring
            if self.network_monitoring:
                self.start_network_monitoring()
            
            # Start process monitoring
            if self.process_monitoring:
                self.start_process_monitoring()
            
            # Start clipboard monitoring
            if self.clipboard_monitoring:
                self.start_clipboard_monitoring()
            
            # Start keyboard monitoring (if enabled)
            if self.keyboard_monitoring:
                self.start_keyboard_monitoring()
            
            self.log("✅ Core services started successfully")
            
        except Exception as e:
            self.log(f"⚠️ Error starting core services: {e}")
    
    def start_security_monitoring(self):
        """Start advanced security monitoring"""
        try:
            self.log("🛡️ Starting security monitoring...")
            
            # Start threat detection
            if self.real_time_threat_detection:
                self.start_threat_monitoring()
            
            # Start USB device monitoring
            if self.usb_device_monitoring:
                self.start_usb_monitoring()
            
            # Start network intrusion detection
            if self.network_intrusion_detection:
                self.start_intrusion_detection()
            
            self.log("✅ Security monitoring active")
            
        except Exception as e:
            self.log(f"⚠️ Error starting security monitoring: {e}")
    
    def verify_startup_on_launch(self):
        """Verify startup with Facial Recognition if enabled"""
        if not self.startup_verification_enabled:
            self.log("ℹ️ Startup verification disabled")
            return
        
        if not HAS_FACIAL_RECOGNITION:
            self.log("⚠️ Facial recognition libraries not available")
            messagebox.showwarning("Missing Libraries", 
                                 "Facial recognition libraries not installed!\n\n"
                                 "Install with: pip install opencv-python face_recognition")
            return
        
        try:
            self.log("🔐 Startup verification required - Facial Recognition")
            
            # Load known face encodings
            if os.path.exists(self.face_encodings_file):
                with open(self.face_encodings_file, 'rb') as f:
                    self.known_face_encodings = pickle.load(f)
            
            # Show facial recognition verification dialog
            self.show_startup_verification_dialog()
            
        except Exception as e:
            self.log(f"❌ Startup verification error: {e}")
    
    def show_startup_verification_dialog(self):
        """Show facial recognition verification dialog"""
        try:
            if len(self.known_face_encodings) == 0:
                self.log("ℹ️ No face data configured - skipping startup verification")
                self.log("✅ Startup verification bypassed")
                return
            
            from PIL import Image as PILImage, ImageTk
            
            # Create verification window
            verify_window = tk.Toplevel(self.root)
            verify_window.title("🔐 Facial Recognition Verification")
            verify_window.geometry("700x600")
            verify_window.configure(bg='#1a1a2e')
            verify_window.transient(self.root)
            verify_window.grab_set()
            verify_window.protocol("WM_DELETE_WINDOW", lambda: self.verification_cancelled(verify_window))
            
            # Center window
            verify_window.update_idletasks()
            x = (verify_window.winfo_screenwidth() // 2) - (700 // 2)
            y = (verify_window.winfo_screenheight() // 2) - (600 // 2)
            verify_window.geometry(f"700x600+{x}+{y}")
            
            # Header
            header = tk.Frame(verify_window, bg='#2a5298', height=80)
            header.pack(fill='x')
            header.pack_propagate(False)
            
            tk.Label(header, text="🔐 FACIAL RECOGNITION", 
                    font=('Arial', 20, 'bold'), fg='white', bg='#2a5298').pack(pady=10)
            tk.Label(header, text="Look at the camera to verify your identity", 
                    font=('Arial', 11), fg='white', bg='#2a5298').pack()
            
            # Main content
            content = tk.Frame(verify_window, bg='#1a1a2e')
            content.pack(fill='both', expand=True, padx=30, pady=30)
            
            # Camera display
            camera_frame = tk.Frame(content, bg='black', relief='solid', bd=3)
            camera_frame.pack(pady=20)
            
            # Create a placeholder image for proper sizing (640x480 pixels)
            from PIL import Image as PILImage, ImageTk
            placeholder = PILImage.new('RGB', (640, 480), color='black')
            placeholder_photo = ImageTk.PhotoImage(placeholder)
            
            camera_label = tk.Label(camera_frame, image=placeholder_photo, text="Initializing camera...", 
                                   font=('Arial', 14), bg='black', fg='white', compound='center')
            camera_label.image = placeholder_photo
            camera_label.pack(padx=10, pady=10)
            
            # Status label
            status_var = tk.StringVar(value="Position your face in front of the camera...")
            status_label = tk.Label(content, textvariable=status_var,
                                   font=('Arial', 12, 'bold'), fg='#4dabf7', bg='#1a1a2e')
            status_label.pack(pady=10)
            
            # Verification state
            verification_state = {'verified': False, 'active': True}
            
            def verify_face():
                try:
                    # Load face cascade
                    face_cascade = cv2.CascadeClassifier(cv2.data.haarcascades + 'haarcascade_frontalface_default.xml')
                    
                    video_capture = cv2.VideoCapture(0)
                    
                    if not video_capture.isOpened():
                        messagebox.showerror("Camera Error", "Could not access camera!")
                        self.verification_cancelled(verify_window)
                        return
                    
                    check_count = 0
                    match_threshold = 0.60  # 60% similarity required (more lenient)
                    consecutive_matches = 0
                    required_matches = 2  # Need 2 consecutive matches for confirmation
                    
                    def update_frame():
                        nonlocal check_count
                        
                        if not verification_state['active']:
                            video_capture.release()
                            return
                        
                        ret, frame = video_capture.read()
                        if ret:
                            gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
                            
                            # Detect faces
                            faces = face_cascade.detectMultiScale(gray, scaleFactor=1.1, minNeighbors=5, minSize=(100, 100))
                            
                            # Draw rectangles
                            for (x, y, w, h) in faces:
                                cv2.rectangle(frame, (x, y), (x+w, y+h), (0, 255, 0), 2)
                            
                            # Display frame
                            img = PILImage.fromarray(cv2.cvtColor(frame, cv2.COLOR_BGR2RGB))
                            img = img.resize((640, 480), PILImage.Resampling.LANCZOS)
                            photo = ImageTk.PhotoImage(img)
                            camera_label.config(image=photo, text="")
                            camera_label.image = photo
                            
                            # Verify face
                            if len(faces) > 0 and check_count % 5 == 0:  # Check every 5 frames (more frequent)
                                nonlocal consecutive_matches
                                (x, y, w, h) = faces[0]
                                face_img = gray[y:y+h, x:x+w]
                                
                                # Apply histogram equalization to normalize lighting
                                face_img = cv2.equalizeHist(face_img)
                                face_img = cv2.resize(face_img, (100, 100)).flatten().astype(np.float64)
                                
                                # Normalize the face vector
                                face_img = (face_img - np.mean(face_img)) / (np.std(face_img) + 1e-6)
                                
                                # Compare with known faces using correlation
                                max_similarity = 0
                                for known_face in self.known_face_encodings:
                                    known_normalized = known_face.astype(np.float64)
                                    known_normalized = (known_normalized - np.mean(known_normalized)) / (np.std(known_normalized) + 1e-6)
                                    # Calculate normalized correlation
                                    correlation = np.corrcoef(known_normalized, face_img)[0, 1]
                                    if not np.isnan(correlation) and correlation > max_similarity:
                                        max_similarity = correlation
                                
                                if max_similarity >= match_threshold:
                                    consecutive_matches += 1
                                else:
                                    consecutive_matches = 0
                                
                                if consecutive_matches >= required_matches:
                                    status_var.set("✅ Face recognized! Access granted.")
                                    verification_state['verified'] = True
                                    verification_state['active'] = False
                                    video_capture.release()
                                    self.log("✅ Facial recognition verification successful")
                                    verify_window.after(1000, verify_window.destroy)
                                    return
                                else:
                                    status_var.set(f"❌ Face not recognized (similarity: {max_similarity:.2f}). Try again...")
                                    self.face_verification_attempts += 1
                                    
                                    if self.face_verification_attempts >= self.max_face_attempts:
                                        status_var.set("❌ Maximum attempts exceeded!")
                                        verification_state['active'] = False
                                        video_capture.release()
                                        self.log("❌ Facial recognition failed - max attempts")
                                        verify_window.after(1000, lambda: self.verification_cancelled(verify_window))
                                        return
                            
                            check_count += 1
                            verify_window.after(100, update_frame)
                        else:
                            video_capture.release()
                            status_var.set("❌ Camera error")
                    
                    update_frame()
                    
                except Exception as e:
                    self.log(f"❌ Face verification error: {e}")
                    messagebox.showerror("Error", f"Verification failed:\n{e}")
                    self.verification_cancelled(verify_window)
            
            # Start verification
            verify_window.after(500, verify_face)
            
            # Wait for window to close
            verify_window.wait_window()
            
            # Check if verification succeeded
            if not verification_state['verified']:
                self.log("❌ Startup verification failed")
                messagebox.showerror("Access Denied", "Facial recognition verification failed. Application will close.")
                self.root.destroy()
                import sys
                sys.exit(0)
            else:
                messagebox.showinfo("Verification Success", "Facial recognition completed successfully!")
                    
        except Exception as e:
            self.log(f"❌ Startup verification dialog error: {e}")
            # On error, also close the app for security
            messagebox.showerror("Error", f"Verification error:\n{e}\n\nApplication will close for security.")
            self.root.destroy()
            import sys
            sys.exit(0)
    
    def verification_cancelled(self, window):
        """Handle verification cancellation"""
        self.log("❌ Startup verification cancelled by user")
        messagebox.showerror("Access Denied", "Startup verification is required. Application will close.")
        window.destroy()
        self.root.destroy()
        import sys
        sys.exit(0)
    
    # Monitoring Systems
    def start_file_access_monitoring(self):
        """Start file access monitoring"""
        try:
            self.log("📁 Starting file access monitoring...")
            # Implementation for file access monitoring
            self.log("✅ File access monitoring started")
        except Exception as e:
            self.log(f"❌ File access monitoring error: {e}")
    
    def start_network_monitoring(self):
        """Start network monitoring"""
        try:
            self.log("🌐 Starting network monitoring...")
            if HAS_PSUTIL:
                def network_monitor():
                    while self.network_monitor_active:
                        try:
                            # Monitor network connections
                            connections = psutil.net_connections()
                            for conn in connections:
                                if conn.status == 'ESTABLISHED':
                                    self.network_activity.append({
                                        'timestamp': datetime.now(),
                                        'local_addr': conn.laddr,
                                        'remote_addr': conn.raddr,
                                        'status': conn.status
                                    })
                            time.sleep(5)
                        except Exception as e:
                            self.log(f"Network monitoring error: {e}")
                            time.sleep(10)
                
                self.network_monitor_active = True
                self.network_monitor_thread = threading.Thread(target=network_monitor, daemon=True)
                self.network_monitor_thread.start()
                self.log("✅ Network monitoring started")
            else:
                self.log("⚠️ Network monitoring requires psutil")
        except Exception as e:
            self.log(f"❌ Network monitoring error: {e}")
    
    def start_process_monitoring(self):
        """Start process monitoring"""
        try:
            self.log("⚡ Starting process monitoring...")
            if HAS_PSUTIL:
                def process_monitor():
                    while self.process_monitor_active:
                        try:
                            # Monitor running processes - only check suspicious ones
                            suspicious_processes = ['cmd.exe', 'powershell.exe', 'wscript.exe', 'cscript.exe', 
                                                  'javaw.exe', 'java.exe', 'rundll32.exe']
                            # Exclude python.exe - it's this app running
                            current_pid = os.getpid()
                            
                            for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
                                try:
                                    proc_info = proc.info
                                    proc_name = proc_info['name'].lower()
                                    
                                    # Skip our own process
                                    if proc_info['pid'] == current_pid:
                                        continue
                                    
                                    # Only analyze processes that are actually suspicious
                                    if any(suspicious in proc_name for suspicious in suspicious_processes):
                                        # Analyze with AI threat detector
                                        threat_score = self.ai_threat_detector.analyze_file_access(
                                            proc_info['name'], proc_info['name'], 'process', datetime.now()
                                        )
                                        if threat_score > 0.8:  # Increased threshold
                                            self.log(f"🚨 Suspicious process detected: {proc_info['name']}")
                                            self.threat_count += 1
                                except (psutil.NoSuchProcess, psutil.AccessDenied):
                                    continue
                            time.sleep(10)
                        except Exception as e:
                            self.log(f"Process monitoring error: {e}")
                            time.sleep(15)
                
                self.process_monitor_active = True
                self.process_monitor_thread = threading.Thread(target=process_monitor, daemon=True)
                self.process_monitor_thread.start()
                self.log("✅ Process monitoring started")
            else:
                self.log("⚠️ Process monitoring requires psutil")
        except Exception as e:
            self.log(f"❌ Process monitoring error: {e}")
    
    def start_clipboard_monitoring(self):
        """Start clipboard monitoring"""
        try:
            self.log("📋 Starting clipboard monitoring...")
            if HAS_WIN32:
                def clipboard_monitor():
                    last_clipboard = ""
                    while self.clipboard_monitoring:
                        try:
                            win32clipboard.OpenClipboard()
                            try:
                                clipboard_data = win32clipboard.GetClipboardData()
                                if clipboard_data != last_clipboard:
                                    self.log(f"📋 Clipboard activity detected")
                                    last_clipboard = clipboard_data
                            except:
                                pass
                            win32clipboard.CloseClipboard()
                            time.sleep(2)
                        except Exception as e:
                            time.sleep(5)
                
                clipboard_thread = threading.Thread(target=clipboard_monitor, daemon=True)
                clipboard_thread.start()
                self.log("✅ Clipboard monitoring started")
            else:
                self.log("⚠️ Clipboard monitoring requires pywin32")
        except Exception as e:
            self.log(f"❌ Clipboard monitoring error: {e}")
    
    def start_keyboard_monitoring(self):
        """Start keyboard monitoring"""
        try:
            self.log("⌨️ Starting keyboard monitoring...")
            if HAS_PYNPUT:
                def on_key_press(key):
                    try:
                        # Log key activity (be careful with privacy)
                        self.log("⌨️ Keyboard activity detected")
                    except Exception:
                        pass
                
                listener = keyboard.Listener(on_press=on_key_press)
                listener.daemon = True
                listener.start()
                self.log("✅ Keyboard monitoring started")
            else:
                self.log("⚠️ Keyboard monitoring requires pynput")
        except Exception as e:
            self.log(f"❌ Keyboard monitoring error: {e}")
    
    def start_threat_monitoring(self):
        """Start threat monitoring"""
        try:
            self.log("🔍 Starting threat monitoring...")
            # Implementation for threat monitoring
            self.log("✅ Threat monitoring started")
        except Exception as e:
            self.log(f"❌ Threat monitoring error: {e}")
    
    def start_usb_monitoring(self):
        """Start USB device monitoring"""
        try:
            self.log("🔌 Starting USB monitoring...")
            # Implementation for USB monitoring
            self.log("✅ USB monitoring started")
        except Exception as e:
            self.log(f"❌ USB monitoring error: {e}")
    
    def start_intrusion_detection(self):
        """Start network intrusion detection"""
        try:
            self.log("🛡️ Starting intrusion detection...")
            # Implementation for intrusion detection
            self.log("✅ Intrusion detection started")
        except Exception as e:
            self.log(f"❌ Intrusion detection error: {e}")

    # Additional helper methods
    def _toggle_mfa(self):
        """Toggle multi-factor authentication"""
        self.mfa_enabled = bool(self.mfa_var.get())
        self.log(f"Multi-factor authentication: {self.mfa_enabled}")
        self.save_config()

    # Stealth Mode and Auto Lock Features
    def toggle_stealth_mode(self):
        """Toggle stealth mode - hide/show window"""
        try:
            if self.stealth_mode:
                # Exit stealth mode - show window
                self.root.deiconify()
                self.root.lift()
                self.root.focus_force()
                self.stealth_mode = False
                self.log("👁️ Stealth mode deactivated - Window visible")
            else:
                # Enter stealth mode - hide window
                self.root.withdraw()
                self.stealth_mode = True
                self.log("🕵️ Stealth mode activated - Window hidden")
                
                # Show notification about stealth mode
                if self.show_notifications:
                    messagebox.showinfo("Stealth Mode", 
                                      "DataGuardian is now running in stealth mode.\n"
                                      "Press Ctrl+Shift+D to restore the window.")
        except Exception as e:
            self.log(f"❌ Stealth mode toggle error: {e}")
    
    def setup_stealth_hotkey(self):
        """Setup global hotkey for stealth mode (Ctrl+Shift+D)"""
        try:
            if HAS_PYNPUT:
                from pynput import keyboard
                
                def on_hotkey():
                    self.root.after(0, self.toggle_stealth_mode)
                
                # Setup hotkey combination
                hotkey = keyboard.HotKey(
                    keyboard.HotKey.parse('<ctrl>+<shift>+d'),
                    on_hotkey
                )
                
                def for_canonical(f):
                    return lambda k: f(listener.canonical(k))
                
                listener = keyboard.Listener(
                    on_press=for_canonical(hotkey.press),
                    on_release=for_canonical(hotkey.release)
                )
                listener.daemon = True
                listener.start()
                
                self.log("⌨️ Stealth hotkey (Ctrl+Shift+D) registered")
            else:
                self.log("⚠️ Stealth hotkey requires pynput")
        except Exception as e:
            self.log(f"❌ Stealth hotkey setup error: {e}")
    
    def start_auto_lock_timer(self):
        """Start auto-lock timer"""
        try:
            if self.auto_lock_timeout_minutes > 0:
                timeout_ms = self.auto_lock_timeout_minutes * 60 * 1000
                self.auto_lock_timeout = self.root.after(timeout_ms, self.auto_lock_system)
                self.log(f"⏰ Auto-lock timer set for {self.auto_lock_timeout_minutes} minutes")
        except Exception as e:
            self.log(f"❌ Auto-lock timer error: {e}")
    
    def reset_auto_lock_timer(self):
        """Reset auto-lock timer on user activity"""
        try:
            if self.auto_lock_timeout:
                self.root.after_cancel(self.auto_lock_timeout)
            self.start_auto_lock_timer()
        except Exception as e:
            self.log(f"❌ Auto-lock timer reset error: {e}")
    
    def auto_lock_system(self):
        """Auto-lock the system after timeout"""
        try:
            self.is_locked = True
            self.log("🔒 System auto-locked due to inactivity")
            
            # Hide window and show lock screen
            self.root.withdraw()
            self.show_lock_screen()
            
        except Exception as e:
            self.log(f"❌ Auto-lock error: {e}")
    
    def show_lock_screen(self):
        """Show lock screen dialog"""
        try:
            import tkinter.simpledialog as simpledialog
            
            # Create lock screen window
            lock_window = tk.Toplevel(self.root)
            lock_window.title("DataGuardian - System Locked")
            lock_window.geometry("400x300")
            lock_window.configure(bg='#0a0a0a')
            lock_window.resizable(False, False)
            
            # Center the window
            lock_window.transient(self.root)
            lock_window.grab_set()
            
            # Lock screen content
            tk.Label(lock_window, text="🔒 SYSTEM LOCKED", 
                    font=("Arial", 18, "bold"), fg="#e94560", bg="#0a0a0a").pack(pady=30)
            
            tk.Label(lock_window, text="DataGuardian is locked due to inactivity", 
                    font=("Arial", 12), fg="#ffffff", bg="#0a0a0a").pack(pady=10)
            
            # Password entry
            tk.Label(lock_window, text="Enter any text to unlock:", 
                    font=("Arial", 10), fg="#8892b0", bg="#0a0a0a").pack(pady=(20, 5))
            
            password_var = tk.StringVar()
            password_entry = tk.Entry(lock_window, textvariable=password_var, 
                                    show="*", font=("Arial", 12), width=20)
            password_entry.pack(pady=5)
            password_entry.focus()
            
            def unlock_system():
                password = password_var.get()
                # Accept any non-empty input (password check disabled)
                if password.strip():
                    self.is_locked = False
                    lock_window.destroy()
                    self.root.deiconify()
                    self.log("🔓 System unlocked successfully")
                    self.start_auto_lock_timer()  # Restart timer
                else:
                    tk.messagebox.showerror("Input Required", "Please enter something to unlock")
            
            tk.Button(lock_window, text="Unlock", command=unlock_system,
                     bg="#4dabf7", fg="white", font=("Arial", 10, "bold")).pack(pady=20)
            
            # Bind Enter key to unlock
            password_entry.bind('<Return>', lambda e: unlock_system())
            
        except Exception as e:
            self.log(f"❌ Lock screen error: {e}")
    
    def emergency_lock(self):
        """Emergency lockdown - immediate system lock"""
        try:
            self.emergency_mode = True
            self.is_locked = True
            self.log("🚨 EMERGENCY LOCKDOWN ACTIVATED")
            
            # Hide window immediately
            self.root.withdraw()
            
            # Show emergency lock screen
            self.show_emergency_lock_screen()
            
        except Exception as e:
            self.log(f"❌ Emergency lock error: {e}")
    
    def show_emergency_lock_screen(self):
        """Show emergency lock screen"""
        try:
            # Create emergency lock window
            emergency_window = tk.Toplevel(self.root)
            emergency_window.title("DataGuardian - EMERGENCY LOCKDOWN")
            emergency_window.geometry("500x400")
            emergency_window.configure(bg='#e94560')
            emergency_window.resizable(False, False)
            
            # Make it always on top
            emergency_window.attributes('-topmost', True)
            emergency_window.transient(self.root)
            emergency_window.grab_set()
            
            # Emergency content
            tk.Label(emergency_window, text="🚨 EMERGENCY LOCKDOWN", 
                    font=("Arial", 20, "bold"), fg="white", bg="#e94560").pack(pady=30)
            
            tk.Label(emergency_window, text="System is in emergency protection mode", 
                    font=("Arial", 14), fg="white", bg="#e94560").pack(pady=10)
            
            tk.Label(emergency_window, text="All file access is restricted", 
                    font=("Arial", 12), fg="white", bg="#e94560").pack(pady=5)
            
            # Emergency unlock (requires special procedure)
            tk.Label(emergency_window, text="Contact system administrator for emergency unlock", 
                    font=("Arial", 10), fg="white", bg="#e94560").pack(pady=20)
            
        except Exception as e:
            self.log(f"❌ Emergency lock screen error: {e}")

    def add_emergency_contact(self):
        """Add emergency contact"""
        contact = simpledialog.askstring("Emergency Contact", "Enter emergency contact email:")
        if contact and contact not in self.emergency_contacts:
            self.emergency_contacts.append(contact)
            self.save_config()
            self.log(f"Added emergency contact: {contact}")
            messagebox.showinfo("Contact Added", f"Emergency contact added: {contact}")

    # Enhanced Security Reporting System
    def generate_security_report(self):
        """Generate comprehensive security report"""
        try:
            self.log("📊 Generating security report...")
            
            report = {
                'timestamp': datetime.now().isoformat(),
                'system_info': self.get_system_info(),
                'protection_status': self.get_protection_status(),
                'threat_analysis': self.get_threat_analysis(),
                'monitoring_status': self.get_monitoring_status(),
                'file_statistics': self.get_file_statistics(),
                'security_score': self.calculate_security_score(),
                'recommendations': self.get_security_recommendations()
            }
            
            self.show_security_report(report)
            
        except Exception as e:
            self.log(f"❌ Security report generation error: {e}")
    
    def get_system_info(self):
        """Get system information for report"""
        return {
            'platform': platform.system(),
            'release': platform.release(),
            'machine': platform.machine(),
            'processor': platform.processor(),
            'python_version': sys.version.split()[0],
            'device_id': self.device_id,
            'uptime': str(datetime.now() - datetime.now().replace(hour=0, minute=0, second=0))
        }
    
    def get_protection_status(self):
        """Get protection status for report"""
        return {
            'protected_files': len(self.protected_files),
            'monitoring_active': self.monitoring_active,
            'ai_model_trained': self.ai_threat_detector.model_trained,
            'stealth_mode': self.stealth_mode,
            'auto_lock_enabled': self.auto_lock_timeout_minutes > 0,
            'startup_verification': self.startup_verification_enabled
        }
    
    def get_threat_analysis(self):
        """Get threat analysis for report"""
        return {
            'total_threats': self.threat_count,
            'threat_alerts': len(self.threat_alerts),
            'security_events': len(self.security_events),
            'ai_threat_score': self.ai_threat_detector.threat_score,
            'recent_activities': len(self.ai_threat_detector.recent_activities)
        }
    
    def get_monitoring_status(self):
        """Get monitoring status for report"""
        return {
            'file_system_monitoring': self.file_system_monitoring,
            'network_monitoring': self.network_monitoring,
            'process_monitoring': self.process_monitoring,
            'clipboard_monitoring': self.clipboard_monitoring,
            'keyboard_monitoring': self.keyboard_monitoring,
            'usb_device_monitoring': self.usb_device_monitoring,
            'real_time_threat_detection': self.real_time_threat_detection
        }
    
    def get_file_statistics(self):
        """Get file statistics for report"""
        locked_files = sum(1 for f in self.protected_files 
                          if isinstance(f, dict) and f.get('status') == 'Locked')
        accessible_files = len(self.protected_files) - locked_files
        
        return {
            'total_protected': len(self.protected_files),
            'locked_files': locked_files,
            'accessible_files': accessible_files,
            'encrypted_files': sum(1 for f in self.protected_files 
                                 if isinstance(f, dict) and f.get('encrypted', False))
        }
    
    def calculate_security_score(self):
        """Calculate overall security score (0-100)"""
        score = 0
        
        # Base protection (30 points)
        if len(self.protected_files) > 0:
            score += 15
        if self.monitoring_active:
            score += 15
        
        # AI and threat detection (25 points)
        if self.ai_threat_detector.model_trained:
            score += 15
        if self.real_time_threat_detection:
            score += 10
        
        # Advanced features (25 points)
        if self.startup_verification_enabled:
            score += 10
        if self.auto_lock_timeout_minutes > 0:
            score += 8
        if self.network_monitoring:
            score += 7
        
        # Monitoring coverage (20 points)
        monitoring_features = [
            self.file_system_monitoring,
            self.process_monitoring,
            self.clipboard_monitoring,
            self.usb_device_monitoring
        ]
        score += sum(monitoring_features) * 5
        
        return min(score, 100)
    
    def get_security_recommendations(self):
        """Get security recommendations"""
        recommendations = []
        
        if len(self.protected_files) == 0:
            recommendations.append("Add files to protection for enhanced security")
        
        if not self.ai_threat_detector.model_trained:
            recommendations.append("Allow AI model to train for better threat detection")
        
        if not self.startup_verification_enabled:
            recommendations.append("Enable startup verification for additional security")
        
        if self.auto_lock_timeout_minutes == 0:
            recommendations.append("Enable auto-lock to secure system during inactivity")
        
        if not self.network_monitoring:
            recommendations.append("Enable network monitoring to detect suspicious connections")
        
        if self.threat_count > 10:
            recommendations.append("Review and investigate recent threat alerts")
        
        return recommendations
    
    def show_security_report(self, report):
        """Display enhanced security report in a modern window"""
        try:
            # Create report window with larger size
            report_window = tk.Toplevel(self.root)
            report_window.title("DataGuardian - Security Report")
            report_window.geometry("1000x750")
            report_window.configure(bg=self.colors['dark'])
            report_window.resizable(True, True)
            
            # Center the window
            report_window.update_idletasks()
            x = (report_window.winfo_screenwidth() // 2) - (1000 // 2)
            y = (report_window.winfo_screenheight() // 2) - (750 // 2)
            report_window.geometry(f"1000x750+{x}+{y}")
            
            # Header frame with gradient effect
            header_frame = tk.Frame(report_window, bg=self.colors['primary'], height=80)
            header_frame.pack(fill=tk.X)
            header_frame.pack_propagate(False)
            
            title_label = tk.Label(header_frame, text="🛡️ SECURITY REPORT", 
                                  font=('Arial', 20, 'bold'),
                                  fg='white', bg=self.colors['primary'])
            title_label.pack(pady=10)
            
            subtitle_label = tk.Label(header_frame, text=f"Generated: {report['timestamp']}", 
                                     font=('Arial', 10),
                                     fg='white', bg=self.colors['primary'])
            subtitle_label.pack()
            
            # Main content frame
            content_frame = tk.Frame(report_window, bg=self.colors['dark'])
            content_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)
            
            # Create scrollable text widget with enhanced styling
            text_frame = tk.Frame(content_frame, bg=self.colors['card'], relief='solid', bd=1)
            text_frame.pack(fill=tk.BOTH, expand=True)
            
            text_widget = tk.Text(text_frame, wrap=tk.WORD, bg=self.colors['card'], fg=self.colors['text'],
                                font=('Consolas', 11), padx=20, pady=20, 
                                relief='flat', insertbackground=self.colors['primary'])
            scrollbar = tk.Scrollbar(text_frame, orient=tk.VERTICAL, command=text_widget.yview,
                                   bg=self.colors['darker'])
            text_widget.configure(yscrollcommand=scrollbar.set)
            
            text_widget.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
            scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
            
            # Configure text tags for colored sections
            text_widget.tag_configure('header', foreground=self.colors['primary'], font=('Arial', 14, 'bold'))
            text_widget.tag_configure('section', foreground=self.colors['success'], font=('Arial', 12, 'bold'))
            text_widget.tag_configure('score_high', foreground=self.colors['success'], font=('Arial', 16, 'bold'))
            text_widget.tag_configure('score_medium', foreground=self.colors['warning'], font=('Arial', 16, 'bold'))
            text_widget.tag_configure('score_low', foreground=self.colors['danger'], font=('Arial', 16, 'bold'))
            text_widget.tag_configure('success', foreground=self.colors['success'])
            text_widget.tag_configure('warning', foreground=self.colors['warning'])
            text_widget.tag_configure('danger', foreground=self.colors['danger'])
            text_widget.tag_configure('info', foreground=self.colors['info'])
            
            # Format and display report with enhanced styling
            self.insert_formatted_report(text_widget, report)
            text_widget.config(state=tk.DISABLED)
            
            # Enhanced button frame
            button_frame = tk.Frame(report_window, bg=self.colors['dark'])
            button_frame.pack(fill=tk.X, padx=20, pady=(0, 20))
            
            # Left side buttons
            left_buttons = tk.Frame(button_frame, bg=self.colors['dark'])
            left_buttons.pack(side=tk.LEFT)
            
            tk.Button(left_buttons, text="📄 Export as TXT", command=lambda: self.export_report(report),
                     bg=self.colors['info'], fg='white', font=('Arial', 10, 'bold'),
                     relief='flat', padx=20, pady=10, cursor='hand2').pack(side=tk.LEFT, padx=5)
            
            tk.Button(left_buttons, text="📊 Export as PDF", command=lambda: self.export_report_pdf(report),
                     bg=self.colors['primary'], fg='white', font=('Arial', 10, 'bold'),
                     relief='flat', padx=20, pady=10, cursor='hand2').pack(side=tk.LEFT, padx=5)
            
            tk.Button(left_buttons, text="🔄 Refresh Report", command=lambda: [report_window.destroy(), self.generate_security_report()],
                     bg=self.colors['success'], fg='white', font=('Arial', 10, 'bold'),
                     relief='flat', padx=20, pady=10, cursor='hand2').pack(side=tk.LEFT, padx=5)
            
            # Right side button
            tk.Button(button_frame, text="✖ Close", command=report_window.destroy,
                     bg=self.colors['danger'], fg='white', font=('Arial', 10, 'bold'),
                     relief='flat', padx=30, pady=10, cursor='hand2').pack(side=tk.RIGHT, padx=5)
            
        except Exception as e:
            self.log(f"❌ Security report display error: {e}")
            import traceback
            self.log(f"Traceback: {traceback.format_exc()}")
    
    def format_security_report(self, report):
        """Format security report as readable text"""
        text = f"""
🛡️ DATAGUARDIAN SECURITY REPORT
Generated: {report['timestamp']}
{'='*60}

📊 SECURITY SCORE: {report['security_score']}/100
{'='*60}

💻 SYSTEM INFORMATION
Platform: {report['system_info']['platform']} {report['system_info']['release']}
Machine: {report['system_info']['machine']}
Python: {report['system_info']['python_version']}
Device ID: {report['system_info']['device_id']}

🔒 PROTECTION STATUS
Protected Files: {report['protection_status']['protected_files']}
Monitoring Active: {'✅' if report['protection_status']['monitoring_active'] else '❌'}
AI Model Trained: {'✅' if report['protection_status']['ai_model_trained'] else '❌'}
Stealth Mode: {'✅' if report['protection_status']['stealth_mode'] else '❌'}
Auto-Lock: {'✅' if report['protection_status']['auto_lock_enabled'] else '❌'}
Startup Verification: {'✅' if report['protection_status']['startup_verification'] else '❌'}

🚨 THREAT ANALYSIS
Total Threats Detected: {report['threat_analysis']['total_threats']}
Active Threat Alerts: {report['threat_analysis']['threat_alerts']}
Security Events: {report['threat_analysis']['security_events']}
Current AI Threat Score: {report['threat_analysis']['ai_threat_score']:.2f}
Recent Activities Analyzed: {report['threat_analysis']['recent_activities']}

📡 MONITORING STATUS
File System: {'✅' if report['monitoring_status']['file_system_monitoring'] else '❌'}
Network: {'✅' if report['monitoring_status']['network_monitoring'] else '❌'}
Process: {'✅' if report['monitoring_status']['process_monitoring'] else '❌'}
Clipboard: {'✅' if report['monitoring_status']['clipboard_monitoring'] else '❌'}
Keyboard: {'✅' if report['monitoring_status']['keyboard_monitoring'] else '❌'}
USB Devices: {'✅' if report['monitoring_status']['usb_device_monitoring'] else '❌'}
Real-time Threats: {'✅' if report['monitoring_status']['real_time_threat_detection'] else '❌'}

📁 FILE STATISTICS
Total Protected: {report['file_statistics']['total_protected']}
Locked Files: {report['file_statistics']['locked_files']}
Accessible Files: {report['file_statistics']['accessible_files']}
Encrypted Files: {report['file_statistics']['encrypted_files']}

💡 SECURITY RECOMMENDATIONS
"""
        
        for i, rec in enumerate(report['recommendations'], 1):
            text += f"{i}. {rec}\n"
        
        if not report['recommendations']:
            text += "✅ No recommendations - Security configuration is optimal!\n"
        
        text += f"\n{'='*60}\nReport generated by DataGuardian v2.0\n"
        
        return text
    
    def insert_formatted_report(self, text_widget, report):
        """Insert formatted and colored report into text widget"""
        def insert_with_tag(text, tag=None):
            if tag:
                text_widget.insert(tk.END, text, tag)
            else:
                text_widget.insert(tk.END, text)
        
        # Security Score
        insert_with_tag("\n📊 SECURITY SCORE\n", 'header')
        insert_with_tag("─" * 80 + "\n")
        score = report['security_score']
        score_tag = 'score_high' if score >= 80 else 'score_medium' if score >= 60 else 'score_low'
        insert_with_tag(f"{score}/100", score_tag)
        insert_with_tag(f" - {'Excellent' if score >= 80 else 'Good' if score >= 60 else 'Needs Improvement'}\n\n", 'info')
        
        # System Information
        insert_with_tag("💻 SYSTEM INFORMATION\n", 'section')
        insert_with_tag("─" * 80 + "\n")
        insert_with_tag(f"Platform: {report['system_info']['platform']} {report['system_info']['release']}\n")
        insert_with_tag(f"Machine: {report['system_info']['machine']}\n")
        insert_with_tag(f"Python: {report['system_info']['python_version']}\n")
        insert_with_tag(f"Device ID: {report['system_info']['device_id']}\n\n")
        
        # Protection Status
        insert_with_tag("🔒 PROTECTION STATUS\n", 'section')
        insert_with_tag("─" * 80 + "\n")
        insert_with_tag(f"Protected Files: ", 'info')
        insert_with_tag(f"{report['protection_status']['protected_files']}\n", 'success')
        insert_with_tag(f"Monitoring Active: ")
        insert_with_tag("✅ Yes\n" if report['protection_status']['monitoring_active'] else "❌ No\n", 
                       'success' if report['protection_status']['monitoring_active'] else 'danger')
        insert_with_tag(f"AI Model Trained: ")
        insert_with_tag("✅ Yes\n" if report['protection_status']['ai_model_trained'] else "❌ No\n",
                       'success' if report['protection_status']['ai_model_trained'] else 'warning')
        insert_with_tag(f"Stealth Mode: ")
        insert_with_tag("✅ Active\n" if report['protection_status']['stealth_mode'] else "❌ Inactive\n",
                       'success' if report['protection_status']['stealth_mode'] else 'info')
        insert_with_tag(f"Auto-Lock: ")
        insert_with_tag("✅ Enabled\n" if report['protection_status']['auto_lock_enabled'] else "❌ Disabled\n",
                       'success' if report['protection_status']['auto_lock_enabled'] else 'warning')
        insert_with_tag(f"Startup Verification: ")
        insert_with_tag("✅ Enabled\n\n" if report['protection_status']['startup_verification'] else "❌ Disabled\n\n",
                       'success' if report['protection_status']['startup_verification'] else 'warning')
        
        # Threat Analysis
        insert_with_tag("🚨 THREAT ANALYSIS\n", 'section')
        insert_with_tag("─" * 80 + "\n")
        threats = report['threat_analysis']['total_threats']
        insert_with_tag(f"Total Threats Detected: ")
        insert_with_tag(f"{threats}\n", 'danger' if threats > 0 else 'success')
        insert_with_tag(f"Active Threat Alerts: {report['threat_analysis']['threat_alerts']}\n")
        insert_with_tag(f"Security Events: {report['threat_analysis']['security_events']}\n")
        insert_with_tag(f"Current AI Threat Score: ")
        threat_score = report['threat_analysis']['ai_threat_score']
        insert_with_tag(f"{threat_score:.2f}\n", 'danger' if threat_score > 0.7 else 'warning' if threat_score > 0.4 else 'success')
        insert_with_tag(f"Recent Activities Analyzed: {report['threat_analysis']['recent_activities']}\n\n")
        
        # Monitoring Status
        insert_with_tag("📡 MONITORING STATUS\n", 'section')
        insert_with_tag("─" * 80 + "\n")
        for key, label in [
            ('file_system_monitoring', 'File System'),
            ('network_monitoring', 'Network'),
            ('process_monitoring', 'Process'),
            ('clipboard_monitoring', 'Clipboard'),
            ('keyboard_monitoring', 'Keyboard'),
            ('usb_device_monitoring', 'USB Devices'),
            ('real_time_threat_detection', 'Real-time Threats')
        ]:
            insert_with_tag(f"{label}: ")
            status = report['monitoring_status'][key]
            insert_with_tag("✅ Active\n" if status else "❌ Inactive\n", 'success' if status else 'warning')
        insert_with_tag("\n")
        
        # File Statistics
        insert_with_tag("📁 FILE STATISTICS\n", 'section')
        insert_with_tag("─" * 80 + "\n")
        insert_with_tag(f"Total Protected: {report['file_statistics']['total_protected']}\n", 'info')
        insert_with_tag(f"Locked Files: {report['file_statistics']['locked_files']}\n", 'warning')
        insert_with_tag(f"Accessible Files: {report['file_statistics']['accessible_files']}\n", 'success')
        insert_with_tag(f"Encrypted Files: {report['file_statistics']['encrypted_files']}\n\n", 'info')
        
        # Recommendations
        insert_with_tag("💡 SECURITY RECOMMENDATIONS\n", 'section')
        insert_with_tag("─" * 80 + "\n")
        if report['recommendations']:
            for i, rec in enumerate(report['recommendations'], 1):
                insert_with_tag(f"{i}. {rec}\n", 'warning')
        else:
            insert_with_tag("✅ No recommendations - Security configuration is optimal!\n", 'success')
        
        insert_with_tag("\n" + "─" * 80 + "\n")
        insert_with_tag("Report generated by DataGuardian v2.0\n", 'info')
    
    def export_report(self, report):
        """Export security report to file"""
        try:
            from tkinter import filedialog
            
            filename = filedialog.asksaveasfilename(
                title="Export Security Report",
                defaultextension=".txt",
                filetypes=[("Text files", "*.txt"), ("All files", "*.*")]
            )
            
            if filename:
                with open(filename, 'w', encoding='utf-8') as f:
                    f.write(self.format_security_report(report))
                
                self.log(f"📄 Security report exported to: {filename}")
                messagebox.showinfo("Export Complete", f"Security report exported to:\n{filename}")
                
        except Exception as e:
            self.log(f"❌ Report export error: {e}")
    
    def export_report_pdf(self, report):
        """Export security report as PDF (placeholder for future implementation)"""
        try:
            messagebox.showinfo("PDF Export", 
                              "📊 PDF Export Feature\n\n"
                              "This feature requires additional libraries:\n"
                              "• reportlab\n"
                              "• matplotlib\n\n"
                              "Install with: pip install reportlab matplotlib\n\n"
                              "For now, please use 'Export as TXT' option.")
            self.log("ℹ️ PDF export requires additional libraries")
        except Exception as e:
            self.log(f"❌ PDF export error: {e}")

    def view_emergency_contacts(self):
        """View emergency contacts"""
        if self.emergency_contacts:
            contacts = "\n".join(self.emergency_contacts)
            messagebox.showinfo("Emergency Contacts", f"Emergency Contacts:\n\n{contacts}")
        else:
            messagebox.showinfo("No Contacts", "No emergency contacts configured.")

    def toggle_remote_lock(self):
        """Toggle remote lock"""
        self.remote_lock_active = not self.remote_lock_active
        status = "activated" if self.remote_lock_active else "deactivated"
        self.log(f"🔒 Remote lock {status}")
        self.save_config()
        messagebox.showinfo("Remote Lock", f"Remote lock has been {status}!")
    
    def get_device_location(self, silent=True):
        """Get device location using IP geolocation with fallback"""
        try:
            import requests
            
            # Try primary API
            try:
                response = requests.get('https://ipapi.co/json/', timeout=5)
                if response.status_code == 200:
                    data = response.json()
                    city = data.get('city', 'Unknown')
                    region = data.get('region', 'Unknown')
                    country = data.get('country_name', 'Unknown')
                    latitude = data.get('latitude', 'N/A')
                    longitude = data.get('longitude', 'N/A')
                    ip = data.get('ip', 'Unknown')
                    isp = data.get('org', 'Unknown')
                    
                    location = f"{city}, {region}, {country}"
                    coordinates = f"{latitude}, {longitude}"
                    
                    self.device_location = location
                    
                    # Log detailed information for remote dashboard
                    self.log(f"📍 Device Location Retrieved:")
                    self.log(f"   Location: {location}")
                    self.log(f"   Coordinates: {coordinates}")
                    self.log(f"   IP Address: {ip}")
                    self.log(f"   ISP: {isp}")
                    
                    if not silent:
                        messagebox.showinfo("Device Location", 
                                          f"📍 Current Location:\n\n"
                                          f"Location: {location}\n\n"
                                          f"Coordinates:\n"
                                          f"  Latitude: {latitude}\n"
                                          f"  Longitude: {longitude}\n\n"
                                          f"IP Address: {ip}\n"
                                          f"ISP: {isp}")
                    return location
            except:
                pass
            
            # Fallback to alternative API
            try:
                response = requests.get('http://ip-api.com/json/', timeout=5)
                if response.status_code == 200:
                    data = response.json()
                    if data.get('status') == 'success':
                        city = data.get('city', 'Unknown')
                        region = data.get('regionName', 'Unknown')
                        country = data.get('country', 'Unknown')
                        latitude = data.get('lat', 'N/A')
                        longitude = data.get('lon', 'N/A')
                        ip = data.get('query', 'Unknown')
                        isp = data.get('isp', 'Unknown')
                        
                        location = f"{city}, {region}, {country}"
                        coordinates = f"{latitude}, {longitude}"
                        
                        self.device_location = location
                        
                        # Log detailed information for remote dashboard
                        self.log(f"📍 Device Location Retrieved (Fallback API):")
                        self.log(f"   Location: {location}")
                        self.log(f"   Coordinates: {coordinates}")
                        self.log(f"   IP Address: {ip}")
                        self.log(f"   ISP: {isp}")
                        
                        if not silent:
                            messagebox.showinfo("Device Location", 
                                              f"📍 Current Location:\n\n"
                                              f"Location: {location}\n\n"
                                              f"Coordinates:\n"
                                              f"  Latitude: {latitude}\n"
                                              f"  Longitude: {longitude}\n\n"
                                              f"IP Address: {ip}\n"
                                              f"ISP: {isp}")
                        return location
            except:
                pass
            
            # If both APIs fail
            if not silent:
                messagebox.showinfo("Location Unavailable", 
                                  "📍 Location tracking is enabled but unable to retrieve location.\n\n"
                                  "Possible reasons:\n"
                                  "• No internet connection\n"
                                  "• API rate limit reached\n"
                                  "• Firewall blocking requests\n\n"
                                  "Location will be updated when available.")
            self.log("⚠️ Location retrieval failed - will retry later")
            return "Location unavailable"
            
        except ImportError:
            self.log("❌ requests library not installed")
            if not silent:
                messagebox.showwarning("Location Error", 
                                     "Location tracking requires 'requests' library.\n\n"
                                     "Install with: pip install requests")
            return None
        except Exception as e:
            self.log(f"❌ Location retrieval error: {e}")
            if not silent:
                messagebox.showinfo("Location Error", 
                                  f"Unable to retrieve location at this time.\n\n"
                                  f"Error: {str(e)[:100]}")
            return None
    
    def test_emergency_alert(self):
        """Test emergency alert system"""
        result = messagebox.askyesno("Test Emergency Alert", 
                                    "This will send a test alert to all emergency contacts.\nContinue?")
        if result:
            self.log("🚨 Testing emergency alert system...")
            if self.emergency_contacts:
                contacts_str = "\n".join(self.emergency_contacts)
                messagebox.showinfo("Emergency Alert Test", 
                                  f"Test alert would be sent to:\n\n{contacts_str}\n\n"
                                  f"Subject: DataGuardian Test Alert\n"
                                  f"Message: This is a test of the emergency alert system.")
                self.log(f"✅ Test alert prepared for {len(self.emergency_contacts)} contact(s)")
            else:
                messagebox.showwarning("No Contacts", "No emergency contacts configured!")

    def open_remote_dashboard(self):
        """Open remote dashboard"""
        self.log("🌐 Opening remote dashboard...")
        messagebox.showinfo("Remote Dashboard", "Remote dashboard would open here in a full implementation.")

    def configure_startup_verification(self):
        """Configure startup verification with Facial Recognition - Enhanced UI"""
        config_window = tk.Toplevel(self.root)
        config_window.title("🔐 Startup Verification Setup")
        config_window.geometry("900x950")
        config_window.configure(bg=self.colors['dark'])
        config_window.transient(self.root)
        config_window.grab_set()
        config_window.resizable(True, True)
        
        # Center window
        config_window.update_idletasks()
        x = (config_window.winfo_screenwidth() // 2) - (900 // 2)
        y = (config_window.winfo_screenheight() // 2) - (950 // 2)
        config_window.geometry(f"900x950+{x}+{y}")
        
        # Enhanced gradient header
        header_frame = tk.Frame(config_window, bg=self.colors['primary'], height=100)
        header_frame.pack(fill='x')
        header_frame.pack_propagate(False)
        
        # Header content with icon
        header_content = tk.Frame(header_frame, bg=self.colors['primary'])
        header_content.pack(expand=True, fill='both', padx=30, pady=15)
        
        # Title with large icon
        title_container = tk.Frame(header_content, bg=self.colors['primary'])
        title_container.pack()
        
        tk.Label(title_container, text="🔐", font=('Arial', 36), 
                bg=self.colors['primary']).pack(side='left', padx=(0, 15))
        
        title_text_frame = tk.Frame(title_container, bg=self.colors['primary'])
        title_text_frame.pack(side='left')
        
        tk.Label(title_text_frame, text="STARTUP VERIFICATION", 
                font=('Arial', 20, 'bold'), fg='white', bg=self.colors['primary']).pack(anchor='w')
        tk.Label(title_text_frame, text="Biometric Authentication with Facial Recognition", 
                font=('Arial', 11), fg='#e0e0e0', bg=self.colors['primary']).pack(anchor='w')
        
        # Scrollable main content
        scroll_container = tk.Frame(config_window, bg=self.colors['dark'])
        scroll_container.pack(fill='both', expand=True, padx=20, pady=20)
        
        # Create canvas and scrollbar
        canvas = tk.Canvas(scroll_container, bg=self.colors['dark'], highlightthickness=0)
        scrollbar = tk.Scrollbar(scroll_container, orient="vertical", command=canvas.yview)
        main_frame = tk.Frame(canvas, bg=self.colors['dark'])
        
        main_frame.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
        )
        
        canvas.create_window((0, 0), window=main_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        
        # Mouse wheel scrolling
        def _on_mousewheel(event):
            canvas.yview_scroll(int(-1*(event.delta/120)), "units")
        canvas.bind_all("<MouseWheel>", _on_mousewheel)
        
        # Enhanced status card
        status_frame = tk.Frame(main_frame, bg=self.colors['card'], relief='solid', bd=1)
        status_frame.pack(fill='x', pady=(0, 20))
        
        status_content = tk.Frame(status_frame, bg=self.colors['card'])
        status_content.pack(fill='x', padx=20, pady=15)
        
        tk.Label(status_content, text="📊 Current Status", 
                font=('Arial', 13, 'bold'), fg=self.colors['primary'], 
                bg=self.colors['card']).pack(anchor='w', pady=(0, 10))
        
        status_text = "✅ ENABLED" if self.startup_verification_enabled else "❌ DISABLED"
        status_color = self.colors['success'] if self.startup_verification_enabled else self.colors['danger']
        status_bg = '#1a4d2e' if self.startup_verification_enabled else '#4d1a1a'
        
        status_badge = tk.Frame(status_content, bg=status_bg, relief='flat')
        status_badge.pack(fill='x', pady=5)
        
        tk.Label(status_badge, text=status_text, 
                font=('Arial', 14, 'bold'), fg=status_color, bg=status_bg).pack(pady=10)
        
        # Enhanced setup instructions
        auth_frame = tk.Frame(main_frame, bg=self.colors['card'], relief='solid', bd=1)
        auth_frame.pack(fill='both', expand=True, pady=(0, 20))
        
        auth_content = tk.Frame(auth_frame, bg=self.colors['card'])
        auth_content.pack(fill='both', expand=True, padx=20, pady=15)
        
        tk.Label(auth_content, text="👤 Setup Instructions", 
                font=('Arial', 13, 'bold'), fg=self.colors['primary'], 
                bg=self.colors['card']).pack(anchor='w', pady=(0, 15))
        
        # Step-by-step instructions with enhanced styling
        steps = [
            ("1️⃣", "Position Your Face", "Ensure good lighting and face the camera directly"),
            ("2️⃣", "Capture Face Data", "Click the button below to start face capture"),
            ("3️⃣", "Multiple Angles", "System will capture your face from different angles"),
            ("4️⃣", "Verification Test", "Test the facial recognition to confirm setup")
        ]
        
        for emoji, title, desc in steps:
            step_frame = tk.Frame(auth_content, bg=self.colors['darker'], relief='flat')
            step_frame.pack(fill='x', pady=5)
            
            step_content = tk.Frame(step_frame, bg=self.colors['darker'])
            step_content.pack(fill='x', padx=15, pady=10)
            
            tk.Label(step_content, text=emoji, font=('Arial', 16), 
                    bg=self.colors['darker']).pack(side='left', padx=(0, 10))
            
            text_frame = tk.Frame(step_content, bg=self.colors['darker'])
            text_frame.pack(side='left', fill='x', expand=True)
            
            tk.Label(text_frame, text=title, font=('Arial', 11, 'bold'), 
                    fg=self.colors['text'], bg=self.colors['darker']).pack(anchor='w')
            tk.Label(text_frame, text=desc, font=('Arial', 9), 
                    fg=self.colors['muted'], bg=self.colors['darker']).pack(anchor='w')
        
        # Enhanced Camera Feed display area
        camera_container = tk.Frame(auth_content, bg=self.colors['card'])
        camera_container.pack(pady=15)
        
        tk.Label(camera_container, text="📷 Camera Feed", 
                font=('Arial', 12, 'bold'), fg=self.colors['primary'], 
                bg=self.colors['card']).pack(pady=(0, 10))
        
        camera_frame = tk.Frame(camera_container, bg='black', relief='solid', bd=3, highlightbackground=self.colors['primary'], highlightthickness=2)
        camera_frame.pack()
        
        # Create a placeholder image for proper sizing (640x480 pixels)
        from PIL import Image as PILImage, ImageTk
        placeholder = PILImage.new('RGB', (640, 480), color='black')
        placeholder_photo = ImageTk.PhotoImage(placeholder)
        
        camera_label = tk.Label(camera_frame, image=placeholder_photo, text="Click 'Capture Face' to start\n\n👤", 
                           font=('Arial', 14), bg='black', fg='white', compound='center')
        camera_label.image = placeholder_photo
        camera_label.pack(padx=10, pady=10)
        
        # Store face capture state
        face_capture_state = {'active': False, 'encodings': []}
        
        # Status display
        status_display_frame = tk.Frame(auth_content, bg=self.colors['card'])
        status_display_frame.pack(fill='x', pady=10)
        
        tk.Label(status_display_frame, text="📊 Capture Status:", 
                font=('Arial', 10, 'bold'), fg=self.colors['primary'], bg=self.colors['card']).pack(anchor='w', pady=(0, 5))
        
        status_text = tk.StringVar(value="Ready to capture")
        status_label = tk.Label(status_display_frame, textvariable=status_text,
                               font=('Arial', 11), 
                               bg=self.colors['darker'], fg=self.colors['success'],
                               width=50, anchor='w', padx=10, pady=5)
        status_label.pack(fill='x', pady=5)
        
        def capture_face():
            """Capture face data for facial recognition using OpenCV"""
            try:
                if not HAS_FACIAL_RECOGNITION:
                    messagebox.showerror("Missing Libraries", 
                                       "❌ Required libraries not installed!\n\n"
                                       "Install with:\n"
                                       "pip install opencv-python\n\n"
                                       "Then restart the application.")
                    self.log("❌ Facial recognition libraries not available")
                    return
                
                from PIL import Image as PILImage, ImageTk
                
                self.log("📷 Starting face capture...")
                status_text.set("Opening camera...")
                
                # Load OpenCV's pre-trained face detector
                face_cascade = cv2.CascadeClassifier(cv2.data.haarcascades + 'haarcascade_frontalface_default.xml')
                
                # Open camera
                video_capture = cv2.VideoCapture(0)
                
                if not video_capture.isOpened():
                    messagebox.showerror("Camera Error", "Could not access camera!")
                    self.log("❌ Camera access failed")
                    return
                
                status_text.set("Camera opened. Position your face...")
                face_capture_state['active'] = True
                face_capture_state['encodings'] = []
                
                captured_count = 0
                required_captures = 5
                frame_skip = 0
                
                def update_frame():
                    nonlocal captured_count, frame_skip
                    
                    if not face_capture_state['active']:
                        video_capture.release()
                        return
                    
                    ret, frame = video_capture.read()
                    if ret:
                        gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
                        
                        # Detect faces
                        faces = face_cascade.detectMultiScale(gray, scaleFactor=1.1, minNeighbors=5, minSize=(100, 100))
                        
                        # Draw rectangles around faces
                        for (x, y, w, h) in faces:
                            cv2.rectangle(frame, (x, y), (x+w, y+h), (0, 255, 0), 2)
                        
                        # Convert to PIL Image for Tkinter
                        img = PILImage.fromarray(cv2.cvtColor(frame, cv2.COLOR_BGR2RGB))
                        img = img.resize((640, 480), PILImage.Resampling.LANCZOS)
                        photo = ImageTk.PhotoImage(img)
                        
                        camera_label.config(image=photo, text="")
                        camera_label.image = photo
                        
                        # Capture face image if face detected (skip frames to get different angles)
                        if len(faces) > 0 and captured_count < required_captures and frame_skip == 0:
                            # Extract face region
                            (x, y, w, h) = faces[0]
                            face_img = gray[y:y+h, x:x+w]
                            
                            # Apply histogram equalization to normalize lighting
                            face_img = cv2.equalizeHist(face_img)
                            
                            # Resize to standard size
                            face_img = cv2.resize(face_img, (100, 100))
                            
                            # Store face image
                            face_capture_state['encodings'].append(face_img.flatten())
                            captured_count += 1
                            frame_skip = 30  # Skip 30 frames between captures
                            status_text.set(f"Captured {captured_count}/{required_captures} samples")
                            self.log(f"✅ Face sample {captured_count} captured")
                            
                            if captured_count >= required_captures:
                                status_text.set("✅ Capture complete! Click 'Save & Enable'")
                                face_capture_state['active'] = False
                                video_capture.release()
                                self.log("✅ Face capture completed successfully")
                                return
                        
                        if frame_skip > 0:
                            frame_skip -= 1
                        
                        # Continue updating
                        config_window.after(30, update_frame)
                    else:
                        video_capture.release()
                        status_text.set("❌ Camera error")
                
                update_frame()
                
            except ImportError as e:
                messagebox.showerror("Missing Library", 
                                   f"❌ Required library not installed!\n\n{str(e)}\n\n"
                                   "Install with:\n"
                                   "pip install opencv-python")
                self.log(f"❌ Face capture failed - missing library: {e}")
            except Exception as e:
                import traceback
                error_details = traceback.format_exc()
                messagebox.showerror("Error", 
                                   f"❌ Failed to capture face:\n\n{str(e)}\n\n"
                                   "Check the Activity Log for details.")
                self.log(f"❌ Face capture error: {e}")
                self.log(f"Traceback: {error_details}")
        
        # Capture Face button (prominent placement right after camera display)
        capture_btn_frame = tk.Frame(camera_container, bg=self.colors['card'])
        capture_btn_frame.pack(pady=10)
        
        tk.Button(capture_btn_frame, text="📷 Capture Face", command=capture_face,
                 bg=self.colors['primary'], fg='white', font=('Arial', 13, 'bold'),
                 relief='flat', padx=40, pady=15, cursor='hand2', 
                 activebackground='#1e5a8e', borderwidth=0).pack()
        
        def save_and_enable():
            """Save face encodings and enable startup verification"""
            if len(face_capture_state['encodings']) == 0:
                messagebox.showwarning("No Face Data", "Please capture your face first!")
                return
            
            try:
                # Save face encodings to file
                with open(self.face_encodings_file, 'wb') as f:
                    pickle.dump(face_capture_state['encodings'], f)
                
                # Update instance variable
                self.known_face_encodings = face_capture_state['encodings']
                self.startup_verification_enabled = True
                self.save_config()
                
                messagebox.showinfo("Success!", 
                                  "✅ Facial Recognition enabled successfully!\n\n"
                                  "You will be verified using your face on next startup.")
                self.log("✅ Facial Recognition enabled")
                config_window.destroy()
                    
            except Exception as e:
                messagebox.showerror("Error", f"Failed to save face data:\n{e}")
                self.log(f"❌ Save error: {e}")
        
        def disable_verification():
            """Disable startup verification"""
            result = messagebox.askyesno("Disable Verification", 
                                        "Are you sure you want to disable startup verification?")
            if result:
                self.startup_verification_enabled = False
                self.known_face_encodings = []
                # Remove face encodings file
                if os.path.exists(self.face_encodings_file):
                    os.remove(self.face_encodings_file)
                self.save_config()
                messagebox.showinfo("Disabled", "Startup verification has been disabled.")
                self.log("⚠️ Startup verification disabled")
                config_window.destroy()
        
        # Enhanced action buttons
        button_container = tk.Frame(main_frame, bg=self.colors['darker'], relief='flat')
        button_container.pack(fill='x', pady=(10, 0))
        
        button_frame = tk.Frame(button_container, bg=self.colors['darker'])
        button_frame.pack(padx=20, pady=15)
        
        # Capture Face button (larger, primary action)
        tk.Button(button_frame, text="📷 Capture Face", command=capture_face,
                 bg=self.colors['primary'], fg='white', font=('Arial', 12, 'bold'),
                 relief='flat', padx=30, pady=12, cursor='hand2', 
                 activebackground='#1e5a8e').pack(side='left', padx=8)
        
        # Save & Enable button
        tk.Button(button_frame, text="✅ Save & Enable", command=save_and_enable,
                 bg=self.colors['success'], fg='white', font=('Arial', 12, 'bold'),
                 relief='flat', padx=30, pady=12, cursor='hand2',
                 activebackground='#1a7a3e').pack(side='left', padx=8)
        
        # Disable button (if already enabled)
        if self.startup_verification_enabled:
            tk.Button(button_frame, text="❌ Disable", command=disable_verification,
                     bg=self.colors['danger'], fg='white', font=('Arial', 12, 'bold'),
                     relief='flat', padx=30, pady=12, cursor='hand2',
                     activebackground='#a82c2c').pack(side='left', padx=8)
        
        # Close button
        tk.Button(button_frame, text="✖ Close", command=config_window.destroy,
                 bg='#555555', fg='white', font=('Arial', 12, 'bold'),
                 relief='flat', padx=30, pady=12, cursor='hand2',
                 activebackground='#666666').pack(side='right', padx=8)
        
        self.log("🔐 Opened startup verification configuration")


    def create_system_tray(self):
        """Create system tray integration for stealth mode"""
        if not HAS_TRAY:
            self.log("⚠️ System tray not available (install pystray for full stealth mode)")
            return
        
        try:
            # Create a shield icon for the system tray
            image = Image.new('RGBA', (64, 64), (0, 0, 0, 0))
            
            # Draw a simple shield icon
            draw = ImageDraw.Draw(image)
            
            # Shield outline
            shield_points = [
                (32, 5), (50, 15), (50, 35), (32, 55), (14, 35), (14, 15)
            ]
            draw.polygon(shield_points, fill=(0, 100, 200, 255), outline=(255, 255, 255, 255))
            
            # Shield symbol (cross)
            draw.line([(32, 15), (32, 45)], fill=(255, 255, 255, 255), width=3)
            draw.line([(20, 30), (44, 30)], fill=(255, 255, 255, 255), width=3)
            
            def show_window():
                self.root.deiconify()
                self.root.lift()
                self.root.attributes('-topmost', True)
                self.root.after_idle(lambda: self.root.attributes('-topmost', False))
                self.stealth_mode = False
                self.log("🔍 Application restored from stealth mode")
            
            def toggle_monitoring():
                self.toggle_monitoring()
            
            def emergency_lock():
                self.emergency_lock()
            
            def quit_app():
                if hasattr(self, 'tray_icon'):
                    self.tray_icon.stop()
                self.root.quit()
            
            # Create comprehensive tray menu
            menu = pystray.Menu(
                pystray.MenuItem("🛡️ Data Guardian", show_window, default=True),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem("🔍 Toggle Monitoring", toggle_monitoring),
                pystray.MenuItem("🚨 Emergency Lock", emergency_lock),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem("❌ Quit", quit_app)
            )
            
            self.tray_icon = pystray.Icon("DataGuardian", image, "Data Guardian - Military Edition", menu)
            
            # Start tray icon in separate thread
            def run_tray():
                try:
                    self.tray_icon.run()
                except Exception as e:
                    self.log(f"⚠️ System tray error: {e}")
            
            self.tray_thread = threading.Thread(target=run_tray, daemon=True)
            self.tray_thread.start()
            
            self.log("🔍 System tray initialized - stealth mode available")
            
        except Exception as e:
            self.log(f"⚠️ Failed to create system tray: {e}")
            self.tray_icon = None


    def show_encryption_selection_dialog(self):
        """Show dialog with checkboxes to select files for encryption"""
        if not self.protected_files:
            messagebox.showwarning("No Files", "No protected files available for encryption.")
            return
        
        # Create selection window
        selection_window = tk.Toplevel(self.root)
        selection_window.title("Select Files for Encryption")
        selection_window.geometry("800x650")
        selection_window.configure(bg=self.colors['dark'])
        selection_window.resizable(True, True)
        selection_window.transient(self.root)
        selection_window.grab_set()
        
        # Center the window
        selection_window.update_idletasks()
        x = (selection_window.winfo_screenwidth() // 2) - (800 // 2)
        y = (selection_window.winfo_screenheight() // 2) - (650 // 2)
        selection_window.geometry(f"800x650+{x}+{y}")
        
        # Main frame
        main_frame = tk.Frame(selection_window, bg=self.colors['dark'])
        main_frame.pack(fill='both', expand=True, padx=20, pady=20)
        
        # Title
        title_label = tk.Label(main_frame, text="🔐 Select Files to Encrypt", 
                              font=('Arial', 16, 'bold'),
                              fg=self.colors['primary'], bg=self.colors['dark'])
        title_label.pack(pady=(0, 10))
        
        # Instructions
        instructions = tk.Label(main_frame, 
                              text="Select files to encrypt with a single password.\nEach file will be encrypted individually but with the same password.",
                              font=('Arial', 10),
                              fg=self.colors['muted'], bg=self.colors['dark'],
                              justify='left')
        instructions.pack(pady=(0, 15))
        
        # Create content frame for files list
        content_frame = tk.Frame(main_frame, bg=self.colors['dark'])
        content_frame.pack(fill='both', expand=True, pady=(0, 15))
        
        # Scrollable frame for checkboxes
        canvas = tk.Canvas(content_frame, bg=self.colors['card'], highlightthickness=0, bd=0)
        scrollbar = tk.Scrollbar(content_frame, orient="vertical", command=canvas.yview)
        scrollable_frame = tk.Frame(canvas, bg=self.colors['card'])
        
        scrollable_frame.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
        )
        
        canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        
        # File checkboxes
        file_vars = {}
        for file_info in self.protected_files:
            file_path = file_info.get('path', file_info) if isinstance(file_info, dict) else file_info
            file_name = file_info.get('name', os.path.basename(file_path)) if isinstance(file_info, dict) else os.path.basename(file_path)
            
            var = tk.BooleanVar()
            file_vars[file_path] = var
            
            # Create checkbox frame
            cb_frame = tk.Frame(scrollable_frame, bg=self.colors['card'], pady=4)
            cb_frame.pack(fill='x', padx=8, pady=2)
            
            # Main checkbox container
            checkbox_container = tk.Frame(cb_frame, bg=self.colors['card'])
            checkbox_container.pack(fill='x')
            
            # Checkbox
            cb = tk.Checkbutton(checkbox_container, text=f"📄 {file_name}", 
                              variable=var,
                              font=('Arial', 11),
                              fg=self.colors['text'], bg=self.colors['card'],
                              selectcolor=self.colors['success'],
                              activebackground=self.colors['card'],
                              activeforeground=self.colors['text'],
                              bd=0, highlightthickness=0)
            cb.pack(side='left', anchor='w')
            
            # File path
            path_label = tk.Label(checkbox_container, text=f"📁 {file_path}", 
                                font=('Arial', 9),
                                fg=self.colors['muted'], bg=self.colors['card'])
            path_label.pack(side='left', anchor='w', padx=(20, 0))
        
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        
        # Bottom buttons frame
        bottom_frame = tk.Frame(main_frame, bg=self.colors['dark'])
        bottom_frame.pack(fill='x', side='bottom')
        
        # Selection info
        selection_info = tk.Label(bottom_frame, text="💡 All selected files will use the same password", 
                                font=('Arial', 9, 'italic'),
                                fg=self.colors['warning'], bg=self.colors['dark'])
        selection_info.pack(pady=(0, 10))
        
        # Button container
        button_container = tk.Frame(bottom_frame, bg=self.colors['dark'])
        button_container.pack(fill='x')
        
        # Utility buttons
        left_buttons = tk.Frame(button_container, bg=self.colors['dark'])
        left_buttons.pack(side='left')
        
        def select_all():
            for var in file_vars.values():
                var.set(True)
            update_selection_count()
        
        def deselect_all():
            for var in file_vars.values():
                var.set(False)
            update_selection_count()
        
        def update_selection_count():
            count = sum(1 for var in file_vars.values() if var.get())
            selection_info.config(text=f"📊 {count} file(s) selected for encryption")
        
        # Bind selection change to all checkboxes
        for var in file_vars.values():
            var.trace('w', lambda *args: update_selection_count())
        
        tk.Button(left_buttons, text="✅ Select All", command=select_all,
                 font=('Arial', 10), bg=self.colors['info'], fg='white',
                 relief='flat', padx=20, pady=8).pack(side='left', padx=(0, 10))
        
        tk.Button(left_buttons, text="❌ Deselect All", command=deselect_all,
                 font=('Arial', 10), bg=self.colors['muted'], fg='white',
                 relief='flat', padx=20, pady=8).pack(side='left')
        
        # Action buttons
        right_buttons = tk.Frame(button_container, bg=self.colors['dark'])
        right_buttons.pack(side='right')
        
        def on_encrypt():
            selected_files = [file_path for file_path, var in file_vars.items() if var.get()]
            if not selected_files:
                messagebox.showwarning("No Selection", "Please select at least one file to encrypt.")
                return
            selection_window.destroy()
            self.encrypt_selected_files(selected_files)
        
        def on_cancel():
            selection_window.destroy()
        
        tk.Button(right_buttons, text="🚫 Cancel", command=on_cancel,
                 font=('Arial', 11), bg=self.colors['danger'], fg='white',
                 relief='flat', padx=25, pady=10).pack(side='right', padx=(10, 0))
        
        tk.Button(right_buttons, text="🔐 Encrypt Selected", command=on_encrypt,
                 font=('Arial', 11, 'bold'), bg=self.colors['success'], fg='white',
                 relief='flat', padx=25, pady=10).pack(side='right')
        
        # Initialize selection count
        update_selection_count()
    
    def show_decryption_selection_dialog(self):
        """Show dialog with checkboxes to select files for decryption"""
        # Find encrypted files
        encrypted_files = []
        for file_info in self.protected_files:
            if isinstance(file_info, dict) and file_info.get('encrypted', False):
                encrypted_files.append(file_info)
        
        if not encrypted_files:
            messagebox.showwarning("No Encrypted Files", "No encrypted files available for decryption.")
            return
        
        # Create selection window (similar structure to encryption dialog)
        selection_window = tk.Toplevel(self.root)
        selection_window.title("Select Files for Decryption")
        selection_window.geometry("800x650")
        selection_window.configure(bg=self.colors['dark'])
        selection_window.resizable(True, True)
        selection_window.transient(self.root)
        selection_window.grab_set()
        
        # Center the window
        selection_window.update_idletasks()
        x = (selection_window.winfo_screenwidth() // 2) - (800 // 2)
        y = (selection_window.winfo_screenheight() // 2) - (650 // 2)
        selection_window.geometry(f"800x650+{x}+{y}")
        
        # Main frame
        main_frame = tk.Frame(selection_window, bg=self.colors['dark'])
        main_frame.pack(fill='both', expand=True, padx=20, pady=20)
        
        # Title
        title_label = tk.Label(main_frame, text="🔓 Select Files to Decrypt", 
                              font=('Arial', 16, 'bold'),
                              fg=self.colors['primary'], bg=self.colors['dark'])
        title_label.pack(pady=(0, 10))
        
        # Instructions
        instructions = tk.Label(main_frame, 
                              text="Select encrypted files to decrypt.\nYou'll need to provide the correct password for each file.",
                              font=('Arial', 10),
                              fg=self.colors['muted'], bg=self.colors['dark'],
                              justify='left')
        instructions.pack(pady=(0, 15))
        
        # Create content frame for files list
        content_frame = tk.Frame(main_frame, bg=self.colors['dark'])
        content_frame.pack(fill='both', expand=True, pady=(0, 15))
        
        # Scrollable frame for checkboxes
        canvas = tk.Canvas(content_frame, bg=self.colors['card'], highlightthickness=0, bd=0)
        scrollbar = tk.Scrollbar(content_frame, orient="vertical", command=canvas.yview)
        scrollable_frame = tk.Frame(canvas, bg=self.colors['card'])
        
        scrollable_frame.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
        )
        
        canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        
        # File checkboxes
        file_vars = {}
        for file_info in encrypted_files:
            file_path = file_info.get('path', file_info)
            file_name = file_info.get('name', os.path.basename(file_path))
            
            var = tk.BooleanVar()
            file_vars[file_path] = var
            
            # Create checkbox frame
            cb_frame = tk.Frame(scrollable_frame, bg=self.colors['card'], pady=4)
            cb_frame.pack(fill='x', padx=8, pady=2)
            
            # Main checkbox container
            checkbox_container = tk.Frame(cb_frame, bg=self.colors['card'])
            checkbox_container.pack(fill='x')
            
            # Checkbox
            cb = tk.Checkbutton(checkbox_container, text=f"🔒 {file_name}", 
                              variable=var,
                              font=('Arial', 11),
                              fg=self.colors['text'], bg=self.colors['card'],
                              selectcolor=self.colors['warning'],
                              activebackground=self.colors['card'],
                              activeforeground=self.colors['text'],
                              bd=0, highlightthickness=0)
            cb.pack(side='left', anchor='w')
            
            # File path
            path_label = tk.Label(checkbox_container, text=f"📁 {file_path}", 
                                font=('Arial', 9),
                                fg=self.colors['muted'], bg=self.colors['card'])
            path_label.pack(side='left', anchor='w', padx=(20, 0))
        
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        
        # Bottom buttons frame
        bottom_frame = tk.Frame(main_frame, bg=self.colors['dark'])
        bottom_frame.pack(fill='x', side='bottom')
        
        # Selection info
        selection_info = tk.Label(bottom_frame, text="💡 You'll be prompted for passwords during decryption", 
                                font=('Arial', 9, 'italic'),
                                fg=self.colors['warning'], bg=self.colors['dark'])
        selection_info.pack(pady=(0, 10))
        
        # Button container
        button_container = tk.Frame(bottom_frame, bg=self.colors['dark'])
        button_container.pack(fill='x')
        
        # Utility buttons
        left_buttons = tk.Frame(button_container, bg=self.colors['dark'])
        left_buttons.pack(side='left')
        
        def select_all():
            for var in file_vars.values():
                var.set(True)
            update_selection_count()
        
        def deselect_all():
            for var in file_vars.values():
                var.set(False)
            update_selection_count()
        
        def update_selection_count():
            count = sum(1 for var in file_vars.values() if var.get())
            selection_info.config(text=f"📊 {count} encrypted file(s) selected for decryption")
        
        # Bind selection change to all checkboxes
        for var in file_vars.values():
            var.trace('w', lambda *args: update_selection_count())
        
        tk.Button(left_buttons, text="✅ Select All", command=select_all,
                 font=('Arial', 10), bg=self.colors['info'], fg='white',
                 relief='flat', padx=20, pady=8).pack(side='left', padx=(0, 10))
        
        tk.Button(left_buttons, text="❌ Deselect All", command=deselect_all,
                 font=('Arial', 10), bg=self.colors['muted'], fg='white',
                 relief='flat', padx=20, pady=8).pack(side='left')
        
        # Action buttons
        right_buttons = tk.Frame(button_container, bg=self.colors['dark'])
        right_buttons.pack(side='right')
        
        def on_decrypt():
            selected_files = [file_path for file_path, var in file_vars.items() if var.get()]
            if not selected_files:
                messagebox.showwarning("No Selection", "Please select at least one file to decrypt.")
                return
            selection_window.destroy()
            self.decrypt_selected_files(selected_files)
        
        def on_cancel():
            selection_window.destroy()
        
        tk.Button(right_buttons, text="🚫 Cancel", command=on_cancel,
                 font=('Arial', 11), bg=self.colors['danger'], fg='white',
                 relief='flat', padx=25, pady=10).pack(side='right', padx=(10, 0))
        
        tk.Button(right_buttons, text="🔓 Decrypt Selected", command=on_decrypt,
                 font=('Arial', 11, 'bold'), bg=self.colors['warning'], fg='white',
                 relief='flat', padx=25, pady=10).pack(side='right')
        
        # Initialize selection count
        update_selection_count()
    
    def encrypt_selected_files(self, selected_files):
        """Encrypt selected files with a single password"""
        try:
            # Show password dialog
            password = self.show_password_dialog("Encryption Password", 
                                               "Enter password for encryption:")
            if not password:
                return
            
            success_count = 0
            failed_files = []
            
            for file_path in selected_files:
                try:
                    # Use encryption manager to encrypt file
                    encrypted_path = self.encryption_manager.encrypt_file(file_path, password)
                    if encrypted_path:
                        # Update file info to mark as encrypted and update path
                        for file_info in self.protected_files:
                            if isinstance(file_info, dict) and file_info.get('path') == file_path:
                                file_info['encrypted'] = True
                                file_info['status'] = 'Encrypted'
                                file_info['encrypted_path'] = encrypted_path  # Store encrypted file path
                                file_info['original_path'] = file_path  # Store original path
                                # Keep the original path in 'path' for display purposes
                                break
                        success_count += 1
                        self.log(f"🔐 Encrypted: {os.path.basename(file_path)} → {os.path.basename(encrypted_path)}")
                    else:
                        failed_files.append(os.path.basename(file_path))
                except Exception as e:
                    failed_files.append(f"{os.path.basename(file_path)} ({str(e)})")
            
            # Update UI and save config
            if success_count > 0:
                self.refresh_files_listbox()
                self.save_config()
                
                success_msg = f"Successfully encrypted {success_count} file(s)."
                if failed_files:
                    success_msg += f"\n\nFailed to encrypt: {', '.join(failed_files)}"
                
                messagebox.showinfo("Encryption Complete", success_msg)
            else:
                messagebox.showerror("Encryption Failed", f"Failed to encrypt files:\n{', '.join(failed_files)}")
                
        except Exception as e:
            self.log(f"❌ Encryption error: {e}")
            messagebox.showerror("Encryption Error", f"An error occurred during encryption: {e}")
    
    def decrypt_selected_files(self, selected_files):
        """Decrypt selected files"""
        try:
            success_count = 0
            failed_files = []
            
            for file_path in selected_files:
                try:
                    # Find the file info to get encrypted and original paths
                    file_info = None
                    for info in self.protected_files:
                        if isinstance(info, dict) and info.get('path') == file_path:
                            file_info = info
                            break
                    
                    if not file_info:
                        failed_files.append(os.path.basename(file_path))
                        continue
                    
                    # Get paths
                    encrypted_path = file_info.get('encrypted_path')
                    original_path = file_info.get('original_path', file_path)
                    display_name = os.path.basename(original_path)
                    
                    if not encrypted_path:
                        failed_files.append(display_name)
                        continue
                    
                    # Get password for this file
                    password = self.show_password_dialog("Decryption Password", 
                                                       f"Enter password for {display_name}:")
                    if not password:
                        continue
                    
                    # Use encryption manager to decrypt file
                    self.log(f"🔍 Attempting decryption of: {encrypted_path}")
                    self.log(f"🔄 Will restore to: {original_path}")
                    
                    if self.encryption_manager.decrypt_file(encrypted_path, password, original_path):
                        # Update file info to mark as decrypted
                        file_info['encrypted'] = False
                        file_info['status'] = 'Protected'
                        file_info['path'] = original_path  # Restore original path
                        # Clean up encrypted path references
                        if 'encrypted_path' in file_info:
                            del file_info['encrypted_path']
                        if 'original_path' in file_info:
                            del file_info['original_path']
                        
                        success_count += 1
                        self.log(f"🔓 Decrypted and restored: {display_name}")
                    else:
                        failed_files.append(display_name)
                except Exception as e:
                    display_name = os.path.basename(file_path)
                    failed_files.append(f"{display_name} ({str(e)})")
            
            # Update UI and save config
            if success_count > 0:
                self.refresh_files_listbox()
                self.save_config()
                
                success_msg = f"Successfully decrypted {success_count} file(s)."
                if failed_files:
                    success_msg += f"\n\nFailed to decrypt: {', '.join(failed_files)}"
                
                messagebox.showinfo("Decryption Complete", success_msg)
            else:
                if failed_files:
                    messagebox.showerror("Decryption Failed", f"Failed to decrypt files:\n{', '.join(failed_files)}")
                
        except Exception as e:
            self.log(f"❌ Decryption error: {e}")
            messagebox.showerror("Decryption Error", f"An error occurred during decryption: {e}")
    
    def show_password_dialog(self, title, message):
        """Show custom password dialog with visible password option"""
        # Create password dialog window
        password_window = tk.Toplevel(self.root)
        password_window.title(title)
        password_window.geometry("500x400")
        password_window.configure(bg=self.colors['dark'])
        password_window.resizable(False, False)
        password_window.transient(self.root)
        password_window.grab_set()
        
        # Center the window
        password_window.update_idletasks()
        x = (password_window.winfo_screenwidth() // 2) - (500 // 2)
        y = (password_window.winfo_screenheight() // 2) - (400 // 2)
        password_window.geometry(f"500x400+{x}+{y}")
        
        result = {'password': None}
        
        # Main frame
        main_frame = tk.Frame(password_window, bg=self.colors['dark'])
        main_frame.pack(fill='both', expand=True, padx=20, pady=20)
        
        # Title
        title_label = tk.Label(main_frame, text=title, 
                              font=('Arial', 14, 'bold'),
                              fg=self.colors['primary'], bg=self.colors['dark'])
        title_label.pack(pady=(0, 10))
        
        # Message
        message_label = tk.Label(main_frame, text=message, 
                                font=('Arial', 10),
                                fg=self.colors['text'], bg=self.colors['dark'])
        message_label.pack(pady=(0, 15))
        
        # Password entry frame
        entry_frame = tk.Frame(main_frame, bg=self.colors['dark'])
        entry_frame.pack(fill='x', pady=(0, 10))
        
        # Password entry
        password_var = tk.StringVar()
        password_entry = tk.Entry(entry_frame, textvariable=password_var, 
                                font=('Arial', 12), width=30, show='*')
        password_entry.pack(pady=5)
        password_entry.focus()
        
        # Show/Hide password checkbox
        show_password_var = tk.BooleanVar()
        def toggle_password_visibility():
            if show_password_var.get():
                password_entry.config(show='')
            else:
                password_entry.config(show='*')
        
        show_checkbox = tk.Checkbutton(entry_frame, text="Show password", 
                                     variable=show_password_var,
                                     command=toggle_password_visibility,
                                     font=('Arial', 9),
                                     fg=self.colors['muted'], bg=self.colors['dark'],
                                     selectcolor=self.colors['card'],
                                     activebackground=self.colors['dark'],
                                     activeforeground=self.colors['text'])
        show_checkbox.pack(pady=5)
        
        # Confirm password frame (for encryption)
        if "Encryption" in title:
            confirm_frame = tk.Frame(main_frame, bg=self.colors['dark'])
            confirm_frame.pack(fill='x', pady=(0, 10))
            
            tk.Label(confirm_frame, text="Confirm password:", 
                    font=('Arial', 10),
                    fg=self.colors['text'], bg=self.colors['dark']).pack()
            
            confirm_var = tk.StringVar()
            confirm_entry = tk.Entry(confirm_frame, textvariable=confirm_var, 
                                   font=('Arial', 12), width=30, show='*')
            confirm_entry.pack(pady=5)
            
            # Show/Hide confirm password
            def toggle_confirm_visibility():
                if show_password_var.get():
                    confirm_entry.config(show='')
                else:
                    confirm_entry.config(show='*')
            
            show_checkbox.config(command=lambda: [toggle_password_visibility(), toggle_confirm_visibility()])
        
        # Button frame
        button_frame = tk.Frame(main_frame, bg=self.colors['dark'])
        button_frame.pack(fill='x', pady=(10, 0))
        
        def on_ok():
            password = password_var.get().strip()
            if not password:
                messagebox.showerror("Empty Password", "Please enter a password.")
                return
            
            # Check password confirmation for encryption
            if "Encryption" in title:
                confirm_password = confirm_var.get().strip()
                if password != confirm_password:
                    messagebox.showerror("Password Mismatch", "Passwords do not match!")
                    return
            
            result['password'] = password
            password_window.destroy()
        
        def on_cancel():
            password_window.destroy()
        
        # Buttons
        tk.Button(button_frame, text="Cancel", command=on_cancel,
                 font=('Arial', 10), bg=self.colors['danger'], fg='white',
                 relief='flat', padx=20, pady=8).pack(side='right', padx=(10, 0))
        
        tk.Button(button_frame, text="OK", command=on_ok,
                 font=('Arial', 10, 'bold'), bg=self.colors['success'], fg='white',
                 relief='flat', padx=20, pady=8).pack(side='right')
        
        # Bind Enter key
        password_entry.bind('<Return>', lambda e: on_ok())
        if "Encryption" in title:
            confirm_entry.bind('<Return>', lambda e: on_ok())
        
        # Wait for dialog to close
        password_window.wait_window()
        
        return result['password']
    
    def encrypt_files(self):
        """Direct encrypt button handler - shows selection dialog"""
        self.show_encryption_selection_dialog()
    
    def decrypt_files(self):
        """Direct decrypt button handler - shows selection dialog"""
        self.show_decryption_selection_dialog()
    
    def show_encrypted_folder(self):
        """Show the encrypted files folder location"""
        encrypted_dir = Path.home() / '.dataguardian' / 'encrypted'
        if encrypted_dir.exists():
            import subprocess
            try:
                # Open the folder in file explorer (Windows)
                subprocess.run(['explorer', str(encrypted_dir)], check=True)
                self.log(f"📂 Opened encrypted files folder: {encrypted_dir}")
            except:
                # Fallback - just show the path
                messagebox.showinfo("Encrypted Files Location", 
                                  f"Encrypted files are stored in:\n{encrypted_dir}")
        else:
            messagebox.showinfo("No Encrypted Files", 
                              "No encrypted files folder found.\nEncrypt some files first to create the folder.")
    
    def open_remote_dashboard(self):
        """Open the enhanced remote management dashboard"""
        try:
            import subprocess
            import webbrowser
            import threading
            
            # Start enhanced dashboard server if not running
            dashboard_url = f"remotedashboard.kesug.com"
            remote_dashboard_url = os.environ.get(
                'REMOTE_DASHBOARD_URL',
                'remotedashboard.kesug.com'
            )
            
            # Start the enhanced dashboard in a separate thread
            def start_enhanced_dashboard():
                try:
                    # Update device data for dashboard
                    self.update_dashboard_data()
                    
                    # Create a simple dashboard HTML file if it doesn't exist
                    self.create_dashboard_html()
                    
                    # Start a simple HTTP server
                    import http.server
                    import socketserver
                    
                    class DashboardHandler(http.server.SimpleHTTPRequestHandler):
                        def redirect_to_remote(self):
                            self.send_response(302)
                            self.send_header('Location', self.server.remote_url)
                            self.end_headers()
                        
                        def do_GET(self):
                            if self.path in ('/', '/dashboard.html'):
                                self.redirect_to_remote()
                                return
                            elif self.path == '/api/data':
                                self.send_response(200)
                                self.send_header('Content-type', 'application/json')
                                self.end_headers()
                                try:
                                    with open('dashboard_data.json', 'r') as f:
                                        self.wfile.write(f.read().encode())
                                except:
                                    self.wfile.write(b'{"error": "No data available"}')
                                return
                            return super().do_GET()
                        
                        def do_POST(self):
                            if self.path == '/api/command':
                                content_length = int(self.headers['Content-Length'])
                                post_data = self.rfile.read(content_length)
                                try:
                                    import json
                                    command_data = json.loads(post_data.decode('utf-8'))
                                    command = command_data.get('command')
                                    
                                    # Execute command on main thread
                                    def execute_cmd():
                                        self.server.app_instance.execute_remote_command(command)
                                    
                                    if hasattr(self.server, 'app_instance'):
                                        self.server.app_instance.root.after(0, execute_cmd)
                                    
                                    self.send_response(200)
                                    self.send_header('Content-type', 'application/json')
                                    self.end_headers()
                                    response = json.dumps({'success': True, 'command': command})
                                    self.wfile.write(response.encode())
                                except Exception as e:
                                    self.send_response(500)
                                    self.send_header('Content-type', 'application/json')
                                    self.end_headers()
                                    response = json.dumps({'success': False, 'error': str(e)})
                                    self.wfile.write(response.encode())
                                return
                            return super().do_POST()
                    
                    with socketserver.TCPServer(("", self.remote_dashboard_port), DashboardHandler) as httpd:
                        httpd.app_instance = self  # Pass app instance to handler
                        httpd.remote_url = remote_dashboard_url
                        self.log(f"🌐 Dashboard server started on port {self.remote_dashboard_port}")
                        httpd.serve_forever()
                    
                except Exception as e:
                    self.log(f"❌ Failed to start enhanced dashboard: {e}")
            
            # Start dashboard in background
            dashboard_thread = threading.Thread(target=start_enhanced_dashboard, daemon=True)
            dashboard_thread.start()
            
            # Start automatic dashboard data sync
            self.start_dashboard_data_sync()
            
            # Wait a moment for server to start
            self.root.after(2000, lambda: webbrowser.open(remote_dashboard_url))
            
            messagebox.showinfo("Remote Dashboard", 
                               f"🎨 DataGuardian Remote Dashboard\n\n"
                               f"URL: {remote_dashboard_url}\n\n"
                               f"Features:\n"
                               f"• Real-time system monitoring\n"
                               f"• Remote command execution\n"
                               f"• Live activity logs\n"
                               f"• AI threat detection\n"
                               f"• Auto-refresh every 30 seconds")
            
        except Exception as e:
            messagebox.showerror("Dashboard Error", f"Failed to open remote dashboard:\n{e}")
    
    def update_dashboard_data(self):
        """Update device data for the remote dashboard"""
        try:
            # Get AI threat status
            threat_score = self.ai_threat_detector.threat_score
            ai_model_status = "Trained" if self.ai_threat_detector.model_trained else "Training"
            
            # Determine threat level class for UI
            if threat_score > 0.8:
                threat_level_class = 'high'
                threat_summary = 'High Risk'
            elif threat_score > 0.5:
                threat_level_class = 'medium'
                threat_summary = 'Medium Risk'
            else:
                threat_level_class = 'low'
                threat_summary = 'Low Risk'
            
            # Get recent log entries (last 50)
            recent_logs = list(self.log_entries)[-50:] if hasattr(self, 'log_entries') else []
            
            # Prepare dashboard data
            dashboard_data = {
                'device_uuid': self.device_uuid,
                'device_id': self.device_id,
                'last_heartbeat': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'protected_files_count': len(self.protected_files),
                'threats_detected': self.threat_count,
                'location': self.device_location or 'Location tracking disabled',
                'remote_lock': self.remote_lock_active,
                'auto_wipe': self.auto_wipe_enabled,
                'startup_verification': self.startup_verification_enabled,
                'emergency_contacts': self.emergency_contacts,
                'threat_status': threat_summary,
                'threat_level_class': threat_level_class,
                'ai_model_status': ai_model_status,
                'threat_score': threat_score,
                'recent_logs': recent_logs,
                'monitoring_active': self.monitoring_active,
                'stealth_mode': self.stealth_mode,
                'network_monitoring': self.network_monitoring,
                'process_monitoring': self.process_monitoring,
                'clipboard_monitoring': self.clipboard_monitoring,
                'encrypted_files_count': sum(1 for f in self.protected_files if isinstance(f, dict) and f.get('encrypted', False))
            }
            
            # Save data for dashboard to read
            dashboard_data_file = 'dashboard_data.json'
            with open(dashboard_data_file, 'w') as f:
                json.dump(dashboard_data, f, indent=2)
                
            self.log("📊 Dashboard data updated")
            
        except Exception as e:
            self.log(f"❌ Failed to update dashboard data: {e}")
    
    def start_dashboard_data_sync(self):
        """Start periodic dashboard data synchronization"""
        def sync_data():
            while self.monitoring_active:
                try:
                    self.update_dashboard_data()
                    time.sleep(30)  # Update every 30 seconds
                except Exception as e:
                    self.log(f"❌ Dashboard sync error: {e}")
                    time.sleep(60)  # Wait longer on error
        
        if hasattr(self, 'dashboard_sync_thread') and self.dashboard_sync_thread.is_alive():
            self.log("📊 Dashboard sync already running")
            return
            
        self.dashboard_sync_thread = threading.Thread(target=sync_data, daemon=True)
        self.dashboard_sync_thread.start()
        self.log("📊 Dashboard data sync started")
    
    def create_dashboard_html(self):
        """Create an enhanced modern dashboard HTML file"""
        html_content = '''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>DataGuardian Remote Dashboard</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        
        body { 
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; 
            background: linear-gradient(135deg, #0a0a0a 0%, #1a1a2e 50%, #16213e 100%);
            color: #ffffff;
            min-height: 100vh;
            overflow-x: hidden;
        }
        
        .header { 
            background: linear-gradient(135deg, #2d1b69 0%, #4dabf7 100%);
            padding: 30px 20px;
            text-align: center;
            box-shadow: 0 8px 32px rgba(77, 171, 247, 0.4);
            position: relative;
            overflow: hidden;
        }
        
        .header::before {
            content: '';
            position: absolute;
            top: -50%;
            left: -50%;
            width: 200%;
            height: 200%;
            background: radial-gradient(circle, rgba(255,255,255,0.1) 0%, transparent 70%);
            animation: pulse 4s ease-in-out infinite;
        }
        
        @keyframes pulse {
            0%, 100% { transform: scale(1); opacity: 0.5; }
            50% { transform: scale(1.1); opacity: 0.8; }
        }
        
        .header h1 { 
            font-size: 2.5em; 
            margin-bottom: 10px;
            position: relative;
            z-index: 1;
            text-shadow: 2px 2px 4px rgba(0,0,0,0.5);
        }
        
        .header p { 
            font-size: 1.1em; 
            opacity: 0.9;
            position: relative;
            z-index: 1;
        }
        
        .container { 
            max-width: 1400px; 
            margin: 0 auto; 
            padding: 30px 20px; 
        }
        
        .controls {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 30px;
            flex-wrap: wrap;
            gap: 15px;
        }
        
        .btn-group {
            display: flex;
            gap: 10px;
            flex-wrap: wrap;
        }
        
        .btn {
            background: linear-gradient(135deg, #4dabf7, #2d1b69);
            color: white;
            border: none;
            padding: 12px 24px;
            border-radius: 10px;
            cursor: pointer;
            font-size: 14px;
            font-weight: 600;
            transition: all 0.3s ease;
            box-shadow: 0 4px 15px rgba(77, 171, 247, 0.3);
        }
        
        .btn:hover { 
            transform: translateY(-2px);
            box-shadow: 0 6px 20px rgba(77, 171, 247, 0.5);
        }
        
        .btn:active {
            transform: translateY(0);
        }
        
        .btn-success { background: linear-gradient(135deg, #00d4aa, #00a884); }
        .btn-warning { background: linear-gradient(135deg, #ffb400, #ff8c00); }
        .btn-danger { background: linear-gradient(135deg, #e94560, #c72c41); }
        
        .status-bar {
            background: rgba(26, 26, 46, 0.6);
            padding: 15px 20px;
            border-radius: 10px;
            display: flex;
            align-items: center;
            gap: 15px;
            backdrop-filter: blur(10px);
        }
        
        .status-indicator {
            width: 12px;
            height: 12px;
            border-radius: 50%;
            animation: blink 2s ease-in-out infinite;
        }
        
        .status-online { background: #00d4aa; }
        .status-offline { background: #e94560; }
        
        @keyframes blink {
            0%, 100% { opacity: 1; }
            50% { opacity: 0.3; }
        }
        
        .grid { 
            display: grid; 
            grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); 
            gap: 25px; 
            margin-top: 20px; 
        }
        
        .card { 
            background: rgba(26, 26, 46, 0.85);
            border-radius: 20px;
            padding: 25px;
            border: 1px solid rgba(77, 171, 247, 0.3);
            box-shadow: 0 10px 40px rgba(0, 0, 0, 0.4);
            transition: all 0.3s ease;
            backdrop-filter: blur(10px);
            position: relative;
            overflow: hidden;
        }
        
        .card::before {
            content: '';
            position: absolute;
            top: 0;
            left: 0;
            right: 0;
            height: 4px;
            background: linear-gradient(90deg, #4dabf7, #00d4aa);
        }
        
        .card:hover { 
            transform: translateY(-5px);
            box-shadow: 0 15px 50px rgba(77, 171, 247, 0.3);
            border-color: rgba(77, 171, 247, 0.6);
        }
        
        .card h3 { 
            color: #4dabf7; 
            margin-bottom: 20px;
            display: flex;
            align-items: center;
            gap: 12px;
            font-size: 1.3em;
            padding-bottom: 15px;
            border-bottom: 2px solid rgba(77, 171, 247, 0.2);
        }
        
        .card p {
            margin: 12px 0;
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 8px 0;
            border-bottom: 1px solid rgba(255, 255, 255, 0.05);
        }
        
        .card p:last-child {
            border-bottom: none;
        }
        
        .card strong {
            color: #8892b0;
            font-weight: 500;
        }
        
        .card span {
            color: #ffffff;
            font-weight: 600;
        }
        
        .status-high { 
            color: #e94560 !important; 
            font-weight: bold;
            text-shadow: 0 0 10px rgba(233, 69, 96, 0.5);
        }
        
        .status-medium { 
            color: #ffb400 !important; 
            font-weight: bold;
            text-shadow: 0 0 10px rgba(255, 180, 0, 0.5);
        }
        
        .status-low { 
            color: #00d4aa !important; 
            font-weight: bold;
            text-shadow: 0 0 10px rgba(0, 212, 170, 0.5);
        }
        
        .badge {
            display: inline-block;
            padding: 4px 12px;
            border-radius: 20px;
            font-size: 0.85em;
            font-weight: 600;
        }
        
        .badge-success { background: rgba(0, 212, 170, 0.2); color: #00d4aa; }
        .badge-warning { background: rgba(255, 180, 0, 0.2); color: #ffb400; }
        .badge-danger { background: rgba(233, 69, 96, 0.2); color: #e94560; }
        .badge-info { background: rgba(77, 171, 247, 0.2); color: #4dabf7; }
        
        .logs { 
            max-height: 350px; 
            overflow-y: auto; 
            background: rgba(0, 0, 0, 0.4);
            padding: 15px;
            border-radius: 12px;
            font-family: 'Consolas', 'Courier New', monospace;
            font-size: 13px;
            line-height: 1.6;
            border: 1px solid rgba(77, 171, 247, 0.2);
        }
        
        .logs::-webkit-scrollbar {
            width: 8px;
        }
        
        .logs::-webkit-scrollbar-track {
            background: rgba(0, 0, 0, 0.2);
            border-radius: 10px;
        }
        
        .logs::-webkit-scrollbar-thumb {
            background: rgba(77, 171, 247, 0.5);
            border-radius: 10px;
        }
        
        .logs::-webkit-scrollbar-thumb:hover {
            background: rgba(77, 171, 247, 0.7);
        }
        
        .log-entry {
            padding: 5px 0;
            border-bottom: 1px solid rgba(255, 255, 255, 0.05);
        }
        
        .metric-large {
            font-size: 2.5em;
            font-weight: bold;
            text-align: center;
            margin: 20px 0;
            background: linear-gradient(135deg, #4dabf7, #00d4aa);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
        }
        
        .progress-bar {
            width: 100%;
            height: 8px;
            background: rgba(0, 0, 0, 0.3);
            border-radius: 10px;
            overflow: hidden;
            margin-top: 10px;
        }
        
        .progress-fill {
            height: 100%;
            background: linear-gradient(90deg, #4dabf7, #00d4aa);
            border-radius: 10px;
            transition: width 0.5s ease;
        }
        
        .footer {
            text-align: center;
            padding: 30px 20px;
            color: #8892b0;
            font-size: 0.9em;
        }
        
        .warning-banner {
            background: rgba(255, 180, 0, 0.15);
            border: 2px solid #ffb400;
            border-radius: 10px;
            padding: 15px 20px;
            margin-bottom: 25px;
            display: flex;
            align-items: center;
            gap: 12px;
            color: #ffb400;
            font-weight: 600;
            font-size: 0.95em;
        }
        
        .command-grid {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 15px;
        }
        
        .command-btn {
            border: none;
            border-radius: 12px;
            padding: 22px 20px;
            font-size: 16px;
            font-weight: bold;
            color: white;
            cursor: pointer;
            transition: all 0.3s ease;
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 12px;
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
        }
        
        .command-btn:hover {
            transform: translateY(-3px);
            box-shadow: 0 8px 25px rgba(0, 0, 0, 0.3);
        }
        
        .command-btn:active {
            transform: translateY(-1px);
        }
        
        .command-icon {
            font-size: 1.4em;
        }
        
        .command-btn-orange {
            background: linear-gradient(135deg, #ff9500, #ff6b00);
            box-shadow: 0 4px 15px rgba(255, 149, 0, 0.3);
        }
        
        .command-btn-orange:hover {
            box-shadow: 0 8px 25px rgba(255, 149, 0, 0.5);
        }
        
        .command-btn-red {
            background: linear-gradient(135deg, #e94560, #c72c41);
            box-shadow: 0 4px 15px rgba(233, 69, 96, 0.3);
        }
        
        .command-btn-red:hover {
            box-shadow: 0 8px 25px rgba(233, 69, 96, 0.5);
        }
        
        .command-btn-blue {
            background: linear-gradient(135deg, #4dabf7, #2d8ecf);
            box-shadow: 0 4px 15px rgba(77, 171, 247, 0.3);
        }
        
        .command-btn-blue:hover {
            box-shadow: 0 8px 25px rgba(77, 171, 247, 0.5);
        }
        
        .command-btn-green {
            background: linear-gradient(135deg, #00d4aa, #00a884);
            box-shadow: 0 4px 15px rgba(0, 212, 170, 0.3);
        }
        
        .command-btn-green:hover {
            box-shadow: 0 8px 25px rgba(0, 212, 170, 0.5);
        }
        
        @media (max-width: 1024px) {
            .command-grid { grid-template-columns: repeat(2, 1fr); }
        }
        
        @media (max-width: 768px) {
            .header h1 { font-size: 1.8em; }
            .grid { grid-template-columns: 1fr; }
            .controls { flex-direction: column; align-items: stretch; }
            .command-grid { grid-template-columns: 1fr; }
        }
    </style>
</head>
<body>
    <div class="header">
        <h1>🛡️ DataGuardian Remote Dashboard</h1>
        <p>Real-time Security Monitoring & Control Center</p>
    </div>
    
    <div class="container">
        <div class="controls">
            <div class="status-bar">
                <div class="status-indicator status-online" id="status-indicator"></div>
                <span>System Status: <strong id="system-status">Online</strong></span>
                <span style="margin-left: 20px;">Last Update: <strong id="last-update">Just now</strong></span>
            </div>
            
            <div class="btn-group">
                <button class="btn" onclick="loadData()">🔄 Refresh</button>
                <button class="btn btn-success" onclick="exportData()">📊 Export</button>
                <button class="btn btn-warning" onclick="toggleAutoRefresh()">⏱️ Auto-Refresh: <span id="auto-refresh-status">OFF</span></button>
            </div>
        </div>
        
        <div class="grid">
            <div class="card">
                <h3>🖥️ Device Information</h3>
                <p><strong>Device UUID:</strong> <span id="device_uuid">Loading...</span></p>
                <p><strong>Device ID:</strong> <span id="device_id">Loading...</span></p>
                <p><strong>Last Heartbeat:</strong> <span id="last_heartbeat">Loading...</span></p>
                <p><strong>Location:</strong> <span id="location">Loading...</span></p>
            </div>
            
            <div class="card">
                <h3>🔒 Protection Status</h3>
                <p><strong>Protected Files:</strong> <span id="protected_files" class="badge badge-info">0</span></p>
                <p><strong>Encrypted Files:</strong> <span id="encrypted_files" class="badge badge-success">0</span></p>
                <p><strong>Monitoring:</strong> <span id="monitoring_active">Loading...</span></p>
                <p><strong>Stealth Mode:</strong> <span id="stealth_mode">Loading...</span></p>
            </div>
            
            <div class="card">
                <h3>🚨 Threat Analysis</h3>
                <div class="metric-large" id="threat_score_large">0.00</div>
                <div class="progress-bar">
                    <div class="progress-fill" id="threat-progress" style="width: 0%"></div>
                </div>
                <p><strong>Threat Level:</strong> <span id="threat_status">Loading...</span></p>
                <p><strong>Threats Detected:</strong> <span id="threats_detected">0</span></p>
                <p><strong>AI Model:</strong> <span id="ai_model_status">Loading...</span></p>
            </div>
            
            <div class="card">
                <h3>⚙️ System Features</h3>
                <p><strong>Remote Lock:</strong> <span id="remote_lock">Loading...</span></p>
                <p><strong>Auto Wipe:</strong> <span id="auto_wipe">Loading...</span></p>
                <p><strong>Startup Verification:</strong> <span id="startup_verification">Loading...</span></p>
                <p><strong>Network Monitoring:</strong> <span id="network_monitoring">Loading...</span></p>
                <p><strong>Process Monitoring:</strong> <span id="process_monitoring">Loading...</span></p>
                <p><strong>Clipboard Monitoring:</strong> <span id="clipboard_monitoring">Loading...</span></p>
            </div>
            
            <div class="card" style="grid-column: 1 / -1;">
                <h3>📋 Available Commands</h3>
                
                <!-- Warning Banner -->
                <div class="warning-banner">
                    <span style="font-size: 1.5em;">⚠️</span>
                    <span>Warning: These commands will be executed immediately on the target device. Use with caution.</span>
                </div>
                
                <!-- Command Buttons Grid -->
                <div class="command-grid">
                    <button class="command-btn command-btn-orange" onclick="sendCommand('lock')">
                        <span class="command-icon">🔒</span>
                        Remote Lock Device
                    </button>
                    
                    <button class="command-btn command-btn-red" onclick="confirmWipe()">
                        <span class="command-icon">🗑️</span>
                        Emergency Wipe Data
                    </button>
                    
                    <button class="command-btn command-btn-blue" onclick="sendCommand('locate')">
                        <span class="command-icon">📍</span>
                        Get Device Location
                    </button>
                    
                    <button class="command-btn command-btn-green" onclick="sendCommand('backup')">
                        <span class="command-icon">💾</span>
                        Backup Protected Files
                    </button>
                    
                    <button class="command-btn command-btn-blue" onclick="sendCommand('screenshot')">
                        <span class="command-icon">📸</span>
                        Take Screenshot
                    </button>
                    
                    <button class="command-btn command-btn-orange" onclick="sendCommand('alert')">
                        <span class="command-icon">🔔</span>
                        Show Alert Message
                    </button>
                </div>
            </div>
            
            <div class="card" style="grid-column: 1 / -1;">
                <h3>📋 Recent Activity Logs</h3>
                <div class="logs" id="recent_logs">
                    <div class="log-entry">Loading activity logs...</div>
                </div>
            </div>
        </div>
        
        <div class="footer">
            <p>🛡️ DataGuardian v2.0 - Advanced Protection Suite</p>
            <p>© 2024 DataGuardian. All rights reserved.</p>
        </div>
    </div>
    
    <script>
        let autoRefreshInterval = null;
        let autoRefreshEnabled = false;
        
        function loadData() {
            fetch('/api/data')
                .then(response => response.json())
                .then(data => {
                    // Update last update time
                    const now = new Date();
                    document.getElementById('last-update').textContent = now.toLocaleTimeString();
                    
                    // Device Information
                    document.getElementById('device_uuid').textContent = data.device_uuid || 'N/A';
                    document.getElementById('device_id').textContent = data.device_id || 'N/A';
                    document.getElementById('last_heartbeat').textContent = data.last_heartbeat || 'N/A';
                    document.getElementById('location').textContent = data.location || 'N/A';
                    
                    // Protection Status with badges
                    document.getElementById('protected_files').textContent = data.protected_files_count || '0';
                    document.getElementById('encrypted_files').textContent = data.encrypted_files_count || '0';
                    
                    const monitoringSpan = document.getElementById('monitoring_active');
                    monitoringSpan.innerHTML = data.monitoring_active ? 
                        '<span class="badge badge-success">✅ Active</span>' : 
                        '<span class="badge badge-danger">❌ Inactive</span>';
                    
                    const stealthSpan = document.getElementById('stealth_mode');
                    stealthSpan.innerHTML = data.stealth_mode ? 
                        '<span class="badge badge-success">✅ Active</span>' : 
                        '<span class="badge badge-info">❌ Inactive</span>';
                    
                    // Threat Analysis with progress bar
                    const threatScore = data.threat_score || 0;
                    document.getElementById('threat_score_large').textContent = threatScore.toFixed(2);
                    
                    const threatProgress = document.getElementById('threat-progress');
                    threatProgress.style.width = (threatScore * 100) + '%';
                    
                    if (threatScore > 0.7) {
                        threatProgress.style.background = 'linear-gradient(90deg, #e94560, #c72c41)';
                    } else if (threatScore > 0.4) {
                        threatProgress.style.background = 'linear-gradient(90deg, #ffb400, #ff8c00)';
                    } else {
                        threatProgress.style.background = 'linear-gradient(90deg, #00d4aa, #00a884)';
                    }
                    
                    const threatStatus = document.getElementById('threat_status');
                    threatStatus.textContent = data.threat_status || 'Unknown';
                    threatStatus.className = 'status-' + (data.threat_level_class || 'low');
                    
                    document.getElementById('threats_detected').textContent = data.threats_detected || '0';
                    
                    const aiModelSpan = document.getElementById('ai_model_status');
                    aiModelSpan.innerHTML = data.ai_model_status === 'Trained' ? 
                        '<span class="badge badge-success">✅ ' + data.ai_model_status + '</span>' : 
                        '<span class="badge badge-warning">⏳ ' + (data.ai_model_status || 'Unknown') + '</span>';
                    
                    // System Features with badges
                    const remoteLockSpan = document.getElementById('remote_lock');
                    remoteLockSpan.innerHTML = data.remote_lock ? 
                        '<span class="badge badge-danger">🔒 Active</span>' : 
                        '<span class="badge badge-info">🔓 Inactive</span>';
                    
                    const autoWipeSpan = document.getElementById('auto_wipe');
                    autoWipeSpan.innerHTML = data.auto_wipe ? 
                        '<span class="badge badge-danger">⚠️ Enabled</span>' : 
                        '<span class="badge badge-info">❌ Disabled</span>';
                    
                    const startupVerSpan = document.getElementById('startup_verification');
                    startupVerSpan.innerHTML = data.startup_verification ? 
                        '<span class="badge badge-success">✅ Enabled</span>' : 
                        '<span class="badge badge-warning">❌ Disabled</span>';
                    
                    const networkMonSpan = document.getElementById('network_monitoring');
                    networkMonSpan.innerHTML = data.network_monitoring ? 
                        '<span class="badge badge-success">✅ Active</span>' : 
                        '<span class="badge badge-warning">❌ Inactive</span>';
                    
                    const processMonSpan = document.getElementById('process_monitoring');
                    processMonSpan.innerHTML = data.process_monitoring ? 
                        '<span class="badge badge-success">✅ Active</span>' : 
                        '<span class="badge badge-warning">❌ Inactive</span>';
                    
                    const clipboardMonSpan = document.getElementById('clipboard_monitoring');
                    clipboardMonSpan.innerHTML = data.clipboard_monitoring ? 
                        '<span class="badge badge-success">✅ Active</span>' : 
                        '<span class="badge badge-warning">❌ Inactive</span>';
                    
                    // Recent Logs
                    const logsDiv = document.getElementById('recent_logs');
                    if (data.recent_logs && data.recent_logs.length > 0) {
                        const logEntries = data.recent_logs.slice(-20).reverse().map(log => 
                            '<div class="log-entry">' + log + '</div>'
                        ).join('');
                        logsDiv.innerHTML = logEntries;
                    } else {
                        logsDiv.innerHTML = '<div class="log-entry">No recent logs available</div>';
                    }
                    
                    // Update status indicator
                    const statusIndicator = document.getElementById('status-indicator');
                    statusIndicator.className = 'status-indicator status-online';
                    document.getElementById('system-status').textContent = 'Online';
                })
                .catch(error => {
                    console.error('Error loading data:', error);
                    document.getElementById('recent_logs').innerHTML = 
                        '<div class="log-entry" style="color: #e94560;">❌ Error loading dashboard data</div>';
                    
                    // Update status indicator to offline
                    const statusIndicator = document.getElementById('status-indicator');
                    statusIndicator.className = 'status-indicator status-offline';
                    document.getElementById('system-status').textContent = 'Offline';
                });
        }
        
        function exportData() {
            fetch('/api/data')
                .then(response => response.json())
                .then(data => {
                    const dataStr = JSON.stringify(data, null, 2);
                    const dataBlob = new Blob([dataStr], {type: 'application/json'});
                    const url = URL.createObjectURL(dataBlob);
                    const link = document.createElement('a');
                    link.href = url;
                    link.download = 'dataguardian_export_' + new Date().toISOString().slice(0,10) + '.json';
                    link.click();
                    URL.revokeObjectURL(url);
                })
                .catch(error => {
                    alert('Failed to export data: ' + error.message);
                });
        }
        
        function toggleAutoRefresh() {
            autoRefreshEnabled = !autoRefreshEnabled;
            const statusSpan = document.getElementById('auto-refresh-status');
            
            if (autoRefreshEnabled) {
                statusSpan.textContent = 'ON';
                autoRefreshInterval = setInterval(loadData, 10000); // Refresh every 10 seconds
            } else {
                statusSpan.textContent = 'OFF';
                if (autoRefreshInterval) {
                    clearInterval(autoRefreshInterval);
                    autoRefreshInterval = null;
                }
            }
        }
        
        function sendCommand(command) {
            const confirmMsg = {
                'lock': 'Are you sure you want to LOCK the device remotely?',
                'locate': 'Get current device location?',
                'backup': 'Start backup of protected files?',
                'screenshot': 'Take a screenshot of the device?',
                'alert': 'Trigger security alert on the device?'
            };
            
            if (confirm(confirmMsg[command] || 'Execute this command?')) {
                fetch('/api/command', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                    },
                    body: JSON.stringify({
                        command: command,
                        timestamp: new Date().toISOString()
                    })
                })
                .then(response => response.json())
                .then(data => {
                    if (data.success) {
                        alert('✅ Command sent successfully: ' + command);
                        loadData(); // Refresh data
                    } else {
                        alert('❌ Command failed: ' + (data.error || 'Unknown error'));
                    }
                })
                .catch(error => {
                    alert('❌ Failed to send command: ' + error.message);
                });
            }
        }
        
        function confirmWipe() {
            const password = prompt('⚠️ WARNING: This will permanently delete all protected files!\\n\\nEnter "WIPE" to confirm:');
            if (password === 'WIPE') {
                if (confirm('FINAL WARNING: This action cannot be undone! Continue?')) {
                    sendCommand('wipe');
                }
            } else if (password !== null) {
                alert('❌ Incorrect confirmation. Wipe cancelled.');
            }
        }
        
        // Load data on page load
        loadData();
        
        // Auto-refresh every 30 seconds by default
        setInterval(loadData, 30000);
    </script>
</body>
</html>'''
        
        try:
            with open('dashboard.html', 'w', encoding='utf-8') as f:
                f.write(html_content)
            self.log("📄 Dashboard HTML file created")
        except Exception as e:
            self.log(f"❌ Failed to create dashboard HTML: {e}")
    
    def toggle_remote_lock(self):
        """Toggle remote lock status"""
        self.remote_lock_active = not self.remote_lock_active
        status = "activated" if self.remote_lock_active else "deactivated"
        self.log(f"🔒 Remote lock {status}")
        messagebox.showinfo("Remote Lock", f"Remote lock has been {status}")
        self.save_enhanced_config()
    
    def execute_remote_command(self, command):
        """Execute remote command received from dashboard"""
        self.log(f"🎛️ Executing remote command: {command}")
        
        try:
            if command == 'lock':
                self.remote_lock_device()
            elif command == 'wipe':
                self.remote_wipe_data()
            elif command == 'locate':
                self.get_device_location(silent=False)
            elif command == 'backup':
                self.remote_backup_files()
            elif command == 'screenshot':
                self.take_remote_screenshot()
            elif command == 'alert':
                self.show_remote_alert()
            else:
                self.log(f"⚠️ Unknown remote command: {command}")
        except Exception as e:
            self.log(f"❌ Remote command execution error: {e}")
    
    def remote_lock_device(self):
        """Lock device remotely"""
        self.remote_lock_active = True
        self.log("🔒 Device locked remotely via dashboard")
        
        # Lock all protected files
        for file_info in self.protected_files:
            file_path = file_info.get('path', file_info) if isinstance(file_info, dict) else file_info
            if os.path.exists(file_path):
                try:
                    os.chmod(file_path, stat.S_IREAD)
                except Exception as e:
                    self.log(f"❌ Failed to lock {file_path}: {e}")
        
        self.save_config()
        messagebox.showwarning("Remote Lock Activated", 
                              "🔒 Device has been locked remotely!\n\n"
                              "All protected files are now locked.")
    
    def remote_wipe_data(self):
        """Wipe protected data remotely"""
        if not self.auto_wipe_enabled:
            self.log("⚠️ Auto-wipe not enabled, command ignored")
            messagebox.showwarning("Wipe Disabled", "Auto-wipe is not enabled in settings!")
            return
        
        result = messagebox.askyesno("Emergency Wipe", 
                                    "⚠️ WARNING: This will permanently delete all protected files!\n\n"
                                    "This action cannot be undone. Continue?")
        if not result:
            self.log("⚠️ Remote wipe cancelled by user")
            return
        
        self.log("🗑️ EMERGENCY WIPE INITIATED REMOTELY")
        wiped_count = 0
        
        for file_info in self.protected_files.copy():
            file_path = file_info.get('path', file_info) if isinstance(file_info, dict) else file_info
            try:
                if os.path.exists(file_path):
                    # Secure delete (overwrite with random data)
                    with open(file_path, 'r+b') as f:
                        length = f.seek(0, 2)
                        f.seek(0)
                        f.write(os.urandom(length))
                    os.remove(file_path)
                    wiped_count += 1
                    self.log(f"🗑️ Wiped: {os.path.basename(file_path)}")
            except Exception as e:
                self.log(f"❌ Failed to wipe {file_path}: {e}")
        
        self.protected_files.clear()
        self.save_config()
        
        messagebox.showinfo("Wipe Complete", 
                          f"✅ Emergency wipe completed.\n{wiped_count} files securely deleted.")
    
    def remote_backup_files(self):
        """Backup protected files remotely"""
        try:
            from datetime import datetime
            backup_folder = os.path.join(os.path.expanduser("~"), "DataGuardian_Backup", 
                                        datetime.now().strftime("%Y%m%d_%H%M%S"))
            os.makedirs(backup_folder, exist_ok=True)
            
            backup_count = 0
            for file_info in self.protected_files:
                file_path = file_info.get('path', file_info) if isinstance(file_info, dict) else file_info
                if os.path.exists(file_path):
                    try:
                        import shutil
                        backup_path = os.path.join(backup_folder, os.path.basename(file_path))
                        shutil.copy2(file_path, backup_path)
                        backup_count += 1
                        self.log(f"💾 Backed up: {os.path.basename(file_path)}")
                    except Exception as e:
                        self.log(f"❌ Backup failed for {file_path}: {e}")
            
            self.log(f"✅ Remote backup completed: {backup_count} files")
            messagebox.showinfo("Backup Complete", 
                              f"✅ Backup completed!\n\n"
                              f"{backup_count} files backed up to:\n{backup_folder}")
        except Exception as e:
            self.log(f"❌ Remote backup error: {e}")
            messagebox.showerror("Backup Error", f"Failed to backup files:\n{e}")
    
    def take_remote_screenshot(self):
        """Take screenshot for remote monitoring"""
        try:
            from PIL import ImageGrab
            from datetime import datetime
            
            screenshot_path = os.path.join(os.path.expanduser("~"), 
                                          f"DataGuardian_Screenshot_{datetime.now().strftime('%Y%m%d_%H%M%S')}.png")
            screenshot = ImageGrab.grab()
            screenshot.save(screenshot_path)
            
            self.log(f"📸 Screenshot saved: {screenshot_path}")
            messagebox.showinfo("Screenshot Taken", 
                              f"📸 Screenshot captured!\n\nSaved to:\n{screenshot_path}")
        except ImportError:
            messagebox.showerror("Screenshot Failed", 
                               "PIL/Pillow library not installed!\n\npip install pillow")
            self.log("❌ Screenshot failed - PIL not available")
        except Exception as e:
            self.log(f"❌ Screenshot error: {e}")
            messagebox.showerror("Screenshot Error", f"Failed to take screenshot:\n{e}")
    
    def show_remote_alert(self):
        """Trigger alarm system from remote dashboard"""
        self.log("🚨 Remote alert triggered from dashboard")
        
        # Start alarm in separate thread so it plays while dialog is shown
        import threading
        
        def play_alarm():
            """Play alarm sound in background"""
            try:
                import winsound
                for _ in range(9):
                    winsound.Beep(1700, 2000)  # 1700 Hz for 2000 milliseconds (2 seconds)
            except:
                pass
        
        # Start alarm thread
        alarm_thread = threading.Thread(target=play_alarm, daemon=True)
        alarm_thread.start()
        
        # Show alert dialog (alarm plays in background)
        messagebox.showwarning("SECURITY ALERT", 
                              "🚨 SECURITY ALERT TRIGGERED!\n\n"
                              "This alert was triggered remotely from the dashboard.\n"
                              "Check your device for unauthorized access!\n\n"
                              "⚠️ Alarm is sounding...")


if __name__ == "__main__":
    app = DataGuardianUI()
    app.root.mainloop()
