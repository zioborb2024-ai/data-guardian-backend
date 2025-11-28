"""
AI Model Training Diagnostic Tool
This will show why the AI model isn't training
"""

import sys
import importlib

print("="*70)
print("🔍 AI MODEL TRAINING DIAGNOSTIC")
print("="*70)

# Check 1: scikit-learn availability
print("\n1️⃣ Checking scikit-learn installation...")
try:
    import sklearn
    print(f"   ✅ scikit-learn version: {sklearn.__version__}")
    sklearn_available = True
except ImportError:
    print("   ❌ scikit-learn NOT INSTALLED")
    print("   Run: pip install scikit-learn")
    sklearn_available = False

# Check 2: numpy availability
print("\n2️⃣ Checking numpy installation...")
try:
    import numpy as np
    print(f"   ✅ numpy version: {np.__version__}")
except ImportError:
    print("   ❌ numpy NOT INSTALLED")
    print("   Run: pip install numpy")

# Check 3: Required sklearn modules
if sklearn_available:
    print("\n3️⃣ Checking sklearn modules...")
    modules_to_check = [
        ('sklearn.ensemble', 'IsolationForest'),
        ('sklearn.preprocessing', 'StandardScaler'),
        ('sklearn.cluster', 'DBSCAN')
    ]
    
    for module_name, class_name in modules_to_check:
        try:
            module = importlib.import_module(module_name)
            cls = getattr(module, class_name)
            print(f"   ✅ {module_name}.{class_name}")
        except Exception as e:
            print(f"   ❌ {module_name}.{class_name} - {e}")

# Check 4: Training requirements
print("\n4️⃣ Training Requirements:")
print("   📊 Required samples for training: 100 file access events")
print("   ⏱️ Samples are collected when:")
print("      - File monitoring is ACTIVE")
print("      - Protected files are accessed/modified")
print("      - Network/process activities occur")

print("\n" + "="*70)
print("📋 SUMMARY")
print("="*70)

if not sklearn_available:
    print("\n❌ ISSUE FOUND: scikit-learn is NOT installed")
    print("\n🔧 FIX:")
    print("   Run this command:")
    print("   pip install scikit-learn numpy")
    print("\n   Then restart DataGuardian")
else:
    print("\n✅ All libraries are installed")
    print("\n⚠️ LIKELY ISSUE: Not enough training data")
    print("\n🔧 HOW TO FIX:")
    print("   1. Make sure file monitoring is ACTIVE")
    print("   2. Add some files to protection")
    print("   3. Access/modify those files 100+ times")
    print("   4. The model will auto-train after 100 events")
    print("\n   OR: Reduce learning_period to 20 samples (see fix below)")

print("\n" + "="*70)
