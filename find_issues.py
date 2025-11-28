"""
Comprehensive issue finder for DataGuardian.py
"""
import re
from pathlib import Path

code = Path('DataGuardian.py').read_text(encoding='utf-8')

issues = []

# 1. Check for undefined variables in f-strings
fstring_pattern = r'f["\'].*?\{([^}]+)\}'
for match in re.finditer(fstring_pattern, code):
    var = match.group(1).strip()
    if 'self.' not in var and not any(op in var for op in ['+', '-', '*', '/', '(', ')', '[', ']']):
        issues.append(f"Potential undefined variable in f-string: {var}")

# 2. Check for .discard() on lists (should be .remove())
if '.discard(' in code:
    for i, line in enumerate(code.split('\n'), 1):
        if '.discard(' in line and 'protected_files' in line:
            issues.append(f"Line {i}: Using .discard() on list (should use .remove())")

# 3. Check for missing imports
common_libs = {
    'os.': 'import os',
    'sys.': 'import sys',
    'Path(': 'from pathlib import Path',
    'datetime.': 'from datetime import datetime',
    'json.': 'import json',
    'hashlib.': 'import hashlib',
    'threading.': 'import threading',
    'shutil.': 'import shutil',
    'stat.': 'import stat',
}

imports_section = code[:5000]  # Check first 5000 chars for imports
for usage, required_import in common_libs.items():
    if usage in code and required_import not in imports_section:
        issues.append(f"Missing import: {required_import}")

# 4. Check for self.variable usage without initialization
class_code = code[code.find('class DataGuardianFinal:'):]
used_vars = set(re.findall(r'self\.([a-zA-Z_][a-zA-Z0-9_]*)', class_code))
init_code = class_code[class_code.find('def __init__'):class_code.find('\n    def ', class_code.find('def __init__') + 1)]
init_vars = set(re.findall(r'self\.([a-zA-Z_][a-zA-Z0-9_]*)\s*=', init_code))

undefined_vars = used_vars - init_vars
common_dynamic = {'move_observers', 'file_stats', 'observers', 'watcher_thread'}
undefined_vars = undefined_vars - common_dynamic

# 5. Check for try/except without exception handling
try_blocks = re.findall(r'try:.*?except\s*:', code, re.DOTALL)
for i, block in enumerate(try_blocks[:5]):  # Check first 5
    if 'pass' in block.split('except')[1][:50]:
        issues.append(f"Try/except block {i+1} silently ignores errors")

# 6. Check for potential None errors
if '.root.' in code and 'if self.root' not in code:
    issues.append("Potential None error: self.root used without null check")

print("="*80)
print("COMPREHENSIVE ISSUE ANALYSIS")
print("="*80)

if issues:
    print(f"\nFound {len(issues)} potential issues:\n")
    for i, issue in enumerate(issues[:20], 1):  # Show first 20
        print(f"{i}. {issue}")
    
    if len(issues) > 20:
        print(f"\n... and {len(issues) - 20} more issues")
else:
    print("\n✅ No obvious issues found!")

print("\n" + "="*80)
