# DataGuardian Cross-Platform Support

## ✅ Platform Compatibility

DataGuardian is now **cross-platform compatible** and runs on:
- 🪟 **Windows** (Full feature support)
- 🐧 **Linux** (Core features + cross-platform mode)
- 🍎 **macOS** (Core features + cross-platform mode)

---

## 🔧 Cross-Platform Features Implemented

### 1. **Smart Dependency Management**
- ✅ `pywin32` is now **optional** and only required on Windows
- ✅ All other core dependencies work across all platforms
- ✅ Platform detection during dependency check

**Before:**
```python
required_packages = {
    'win32api': 'pywin32>=306',  # ❌ Failed on Linux/macOS
    ...
}
```

**After:**
```python
if platform.system() == 'Windows':
    required_packages['win32api'] = 'pywin32>=306'  # ✅ Windows-only
```

### 2. **Cross-Platform File Permissions**
- ✅ New `set_file_permissions()` helper function
- ✅ Uses `chmod` on Linux/macOS
- ✅ Uses `attrib` on Windows
- ✅ Graceful fallback if operations fail

**Implementation:**
```python
def set_file_permissions(self, file_path, readable=True, writable=True):
    """Cross-platform file permission setter"""
    if platform.system() in ['Linux', 'Darwin']:
        # Unix chmod
        mode = stat.S_IRUSR | stat.S_IRGRP if readable else 0
        mode |= stat.S_IWUSR | stat.S_IWGRP if writable else 0
        file_path.chmod(mode)
    elif platform.system() == 'Windows':
        # Windows attrib
        subprocess.run(['attrib', '-R' if writable else '+R', str(file_path)])
```

### 3. **Platform-Aware Clipboard Monitoring**
- ✅ Full clipboard monitoring on **Windows** (with pywin32)
- ✅ Basic monitoring fallback on **Linux/macOS**
- ✅ Graceful degradation with user notification

**Windows:** Uses `win32clipboard` API for advanced file detection
**Linux/macOS:** Shows warning and activates basic file monitoring

### 4. **Platform-Aware Keyboard Monitoring**
- ✅ Enhanced monitoring on **Windows** (with win32api)
- ✅ Disabled on **Linux/macOS** with clear logging
- ✅ No crashes or errors on non-Windows platforms

### 5. **SMS/2FA System** (Already Cross-Platform ✅)
- ✅ **Twilio API** works on all platforms
- ✅ **SMTP email** works on all platforms
- ✅ **TOTP/QR codes** work on all platforms
- ✅ No platform-specific dependencies

### 6. **Platform Status Logging**
At startup, DataGuardian now shows:
```
🛡️ Data Guardian v2.0 - Military Edition initialized
💻 System: Windows 10
🐍 Python: 3.11.0
🪟 Platform: Windows (Full feature support)
✅ System monitoring: Available
✅ Military-grade encryption: Available
✅ Windows integration: Available
✅ SMS verification: Available
✅ All security systems ready
```

On Linux:
```
🐧 Platform: Linux (Cross-platform mode)
⚠️ Advanced clipboard monitoring only available on Windows
💡 Basic file monitoring is active
```

---

## 📦 Installation by Platform

### Windows
```bash
pip install cryptography twilio psutil pillow requests qrcode pyotp pystray plyer watchdog flask flask-cors geopy scikit-learn numpy joblib keyring schedule pywin32
```

### Linux/macOS
```bash
pip install cryptography twilio psutil pillow requests qrcode pyotp pystray plyer watchdog flask flask-cors geopy scikit-learn numpy joblib keyring schedule
```
**Note:** `pywin32` is automatically skipped on non-Windows platforms

---

## 🎯 Feature Availability Matrix

| Feature | Windows | Linux | macOS | Notes |
|---------|---------|-------|-------|-------|
| **Core Encryption** | ✅ | ✅ | ✅ | AES-256-GCM |
| **File Protection** | ✅ | ✅ | ✅ | All platforms |
| **2FA/TOTP** | ✅ | ✅ | ✅ | Authenticator apps |
| **Email OTP** | ✅ | ✅ | ✅ | SMTP |
| **SMS OTP (Twilio)** | ✅ | ✅ | ✅ | Twilio API |
| **QR Code Generation** | ✅ | ✅ | ✅ | All platforms |
| **Advanced Clipboard** | ✅ | ⚠️ | ⚠️ | Windows-only (pywin32) |
| **Enhanced Keyboard** | ✅ | ⚠️ | ⚠️ | Windows-only (pywin32) |
| **File Permissions** | ✅ | ✅ | ✅ | Cross-platform helper |
| **System Tray** | ✅ | ✅ | ✅ | pystray |
| **Remote Management** | ✅ | ✅ | ✅ | Flask API |
| **Location Tracking** | ✅ | ✅ | ✅ | IP geolocation |
| **AI Threat Detection** | ✅ | ✅ | ✅ | scikit-learn |

✅ = Full support | ⚠️ = Limited/Basic mode

---

## 🔐 Security Features Status

### ✅ Works on All Platforms
- Military-grade AES-256-GCM encryption
- Two-Factor Authentication (TOTP)
- SMS verification via Twilio
- Email verification via SMTP
- QR code generation for authenticator apps
- Backup codes
- File encryption/decryption
- Password protection
- Session management
- Remote wipe capability
- IP geolocation
- AI-based threat detection

### ⚠️ Windows Advanced Features
- Advanced clipboard monitoring (file copy detection)
- Enhanced keyboard monitoring (process detection)
- Windows-specific process termination
- Registry operations (if implemented)

### 🔄 Fallback Behavior
When Windows-specific features aren't available:
1. **Logs clear warning message**
2. **Continues with basic file monitoring**
3. **No crashes or errors**
4. **Core security remains intact**

---

## 🚀 Running DataGuardian

### On Windows
```bash
python DataGuardian.py
```

### On Linux
```bash
python3 DataGuardian.py
```

### On macOS
```bash
python3 DataGuardian.py
```

---

## 🐛 Platform-Specific Notes

### Windows
- Install pywin32 for full feature set
- Run as Administrator for enhanced file anchoring
- All features available

### Linux
- May need `sudo` for file permission operations
- Advanced clipboard monitoring disabled (uses basic mode)
- All core security features work

### macOS
- May need to grant accessibility permissions
- Advanced clipboard monitoring disabled (uses basic mode)
- All core security features work

---

## 📝 Code Changes Summary

1. ✅ **Dependencies** - Made pywin32 Windows-only (Line 642)
2. ✅ **File Permissions** - Added cross-platform helper (Line 1078)
3. ✅ **Clipboard Monitoring** - Platform detection (Line 9725)
4. ✅ **Keyboard Monitoring** - Platform detection (Line 9797)
5. ✅ **System Logs** - Platform status display (Line 6147)
6. ✅ **SMS/Twilio** - Already cross-platform ✅

---

## ✅ Testing Checklist

- [x] Code compiles without errors
- [x] Platform detection works correctly
- [x] Windows-specific imports are optional
- [x] File operations use cross-platform helpers
- [x] SMS/2FA system is platform-independent
- [x] Graceful degradation on unsupported features
- [x] Clear logging for platform-specific features

---

## 📞 Support

For platform-specific issues:
- **Windows:** All features supported
- **Linux:** Report issues with file permissions
- **macOS:** Report issues with accessibility permissions

---

**Last Updated:** 2024
**Version:** 2.0 - Cross-Platform Edition
