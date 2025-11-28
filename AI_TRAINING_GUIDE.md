# 🤖 AI Model Training Guide - DataGuardian

## ✅ **ISSUE FIXED!**

---

## 🔍 **What Was Wrong?**

### **Root Cause:**
The AI model requires **100 file access events** before training, which was too high for normal usage.

### **Why It Wasn't Training:**
1. **High threshold** - 100 samples is hard to reach during normal file operations
2. **No visibility** - No UI to check training progress
3. **No manual control** - Couldn't force training even with sufficient data

---

## ✅ **What Was Fixed**

### **1. Reduced Learning Period** ⬇️
```python
# OLD: self.learning_period = 100
# NEW: self.learning_period = 20  # 80% reduction!
```
**Result:** Model now trains 5x faster

### **2. Enhanced Training Function** 🔧
- Added `force` parameter for manual training
- Better error messages and logging
- Detailed training status output
- Minimum 2 samples instead of 20/100

### **3. Added Training Status UI** 🎨
**New Window: Tools → 🤖 AI Training Status**

Shows:
- ✅ scikit-learn installation status
- 📊 Training progress bar
- 📈 Samples collected (X / 20 required)
- 🚀 **Force Train Now** button
- ℹ️ How training works

### **4. Added Menu Access** 📋
**File → Tools → 🤖 AI Training Status**

---

## 🚀 **How to Use AI Training**

### **Option 1: Automatic Training (Recommended)**
1. ✅ Ensure scikit-learn is installed (already verified)
2. 🔵 Enable **File Monitoring** in DataGuardian
3. 📁 Add files to protection
4. 📝 Access/modify those files **20 times**
5. 🎯 Model auto-trains after 20 events!

### **Option 2: Force Manual Training**
1. Open DataGuardian
2. Go to **Tools → 🤖 AI Training Status**
3. Wait until you have at least **2 samples**
4. Click **🚀 Force Train Now**
5. ✅ Model trains immediately!

### **Option 3: Quick Test (Developer)**
```python
# In Python console after DataGuardian loads:
dg = app  # Your DataGuardianFinal instance

# Check current status
print(dg.ai_threat_detector.get_model_status())

# Force train with whatever data we have
if len(dg.ai_threat_detector.feature_history) >= 2:
    dg.ai_threat_detector.train_model(force=True)
```

---

## 📊 **Training Requirements**

| Item | Before Fix | After Fix |
|------|-----------|-----------|
| **Minimum Samples** | 100 | **20** ✅ |
| **Force Train Minimum** | N/A | **2** ✅ |
| **Status Visibility** | Console only | **UI Window** ✅ |
| **Manual Control** | None | **Button** ✅ |

---

## 🎯 **How AI Model Works**

### **Data Collection**
Every file access/modification creates a feature vector with:
- File path hash
- Process name hash  
- Access type (read/write/delete)
- Time of day (hour)
- Day of week
- File size
- Extension type
- Access frequency
- ~10 total features

### **Training Algorithm**
- **Model:** Isolation Forest (unsupervised anomaly detection)
- **Trees:** 100 decision trees
- **Contamination:** 10% (expects 10% of events to be anomalies)
- **Features:** Normalized using StandardScaler

### **Threat Detection**
After training:
1. New file access → Extract features
2. Normalize with StandardScaler
3. Predict with Isolation Forest
4. Score: -1 (anomaly) or 1 (normal)
5. Convert to threat score (0.0 - 1.0)
   - **0.0-0.3** → Normal behavior
   - **0.5-1.0** → Suspicious/Anomaly

---

## 🛠️ **Checking Training Status**

### **From UI:**
1. **Tools → 🤖 AI Training Status**
2. View:
   - Library status
   - Samples collected
   - Progress bar
   - Training info

### **From Console:**
```python
# Check if model is trained
dg.ai_threat_detector.model_trained  # True/False

# Get status message
print(dg.ai_threat_detector.get_model_status())

# Check sample count
len(dg.ai_threat_detector.feature_history)
```

### **From Logs:**
Look for these messages:
```
✅ scikit-learn libraries loaded successfully
⏳ Training requires 20 samples, currently have 5
✅ AI Threat Detection Model Trained Successfully!
📊 Training data: 20 samples
🎯 Model ready for threat prediction
```

---

## 🎨 **New UI Features**

### **Training Status Window**
- 📊 Real-time progress bar
- ✅/❌ Library installation status
- 🔢 Sample count display
- 📈 Training progress percentage
- ℹ️ Detailed training information
- 🚀 **Force Train Now** button

### **Menu Integration**
```
DataGuardian
├── File
│   ├── Add Files
│   └── Exit
├── Tools  ← NEW!
│   ├── 🤖 AI Training Status  ← NEW!
│   ├── ────────────
│   └── ⚙️ Settings
└── Help
    └── About
```

---

## 🐛 **Troubleshooting**

### **Model Won't Train**

#### **Problem 1: scikit-learn not installed**
```bash
# Check installation
python -m pip list | grep scikit-learn

# Install if missing
pip install scikit-learn numpy
```

#### **Problem 2: Not enough samples**
- **Current:** Check Tools → AI Training Status
- **Fix:** Enable monitoring and access files
- **Quick fix:** Use "Force Train Now" with 2+ samples

#### **Problem 3: Training fails with error**
- **Check:** Console for error traceback
- **Common:** Incompatible scikit-learn version
- **Fix:** Update scikit-learn
```bash
pip install --upgrade scikit-learn
```

### **Model Trained but Not Detecting**

#### **Check 1: Is monitoring active?**
- File monitoring must be ON
- Protected files must be added

#### **Check 2: Check threat scores**
```python
# View current threat scores
print(dg.ai_threat_detector.threat_scores)

# Check if model is being used
print(f"Model trained: {dg.ai_threat_detector.model_trained}")
```

---

## 📈 **Training Progress Examples**

### **Just Started (0 samples)**
```
Training Progress: 0.0%
Samples Collected: 0 / 20 required
Status: ⏳ Not Trained
```

### **Half Way (10 samples)**
```
Training Progress: 50.0%
Samples Collected: 10 / 20 required  
Status: ⏳ Not Trained
```

### **Ready to Train (20 samples)**
```
Training Progress: 100.0%
Samples Collected: 20 / 20 required
Status: ✅ Training automatically...
```

### **Trained (50 samples)**
```
Training Progress: 100.0%
Samples Collected: 50 / 20 required
Status: ✅ Trained
Model: Active and detecting threats
```

---

## 🎯 **Best Practices**

### **For Quick Testing:**
1. Add 3-5 test files to protection
2. Access them multiple times (copy, edit, save)
3. After ~20 accesses, check Tools → AI Training Status
4. Use "Force Train Now" if at 20+ samples

### **For Production:**
1. Enable all monitoring features
2. Add important files to protection
3. Let it run for a day
4. Model will auto-train after 20 events
5. Check status periodically via Tools menu

### **For Development:**
1. Use force=True parameter for immediate training
2. Monitor console logs for training messages
3. Save trained model with `save_model()`
4. Load on next startup with `load_model()`

---

## 💡 **Quick Reference**

### **Key Numbers**
- **Automatic training:** 20 samples
- **Manual training:** 2 samples minimum
- **Detection trees:** 100
- **Contamination rate:** 10%

### **Key Files**
- **Training:** AIThreatDetector class (lines 121-600)
- **Model file:** `ai_threat_model.pkl` (saved after training)
- **Status UI:** `show_ai_training_status()` method

### **Key Methods**
```python
# Training
ai_threat_detector.train_model(force=True/False)

# Status
ai_threat_detector.get_model_status()

# Analysis
ai_threat_detector.analyze_file_access(path, process, type, time)

# Prediction
ai_threat_detector.predict_threat(features)
```

---

## ✅ **Summary**

**Before:**
- ❌ Needed 100 samples (too high)
- ❌ No UI visibility
- ❌ No manual control
- ❌ Confusing for users

**After:**
- ✅ Only needs 20 samples
- ✅ Beautiful status UI with progress bar
- ✅ "Force Train Now" button
- ✅ Menu integration (Tools → AI Training Status)
- ✅ Better logging and error messages

**Result:** AI model will train much faster and users can track/control it! 🎉

---

**Updated:** October 18, 2025
**Version:** DataGuardian v2.1 - AI Enhanced Edition
**Status:** ✅ FULLY FUNCTIONAL
