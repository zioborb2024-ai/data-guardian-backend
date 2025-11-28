import re
from pathlib import Path

# Read the DataGuardian file
code = Path('DataGuardian.py').read_text(encoding='utf-8')

# Find all method definitions in DataGuardianFinal class
class_start = code.find('class DataGuardianFinal:')
if class_start == -1:
    print("Class not found")
    exit()

# Extract just the DataGuardianFinal class content
next_class = code.find('\nclass ', class_start + 1)
if next_class == -1:
    class_code = code[class_start:]
else:
    class_code = code[class_start:next_class]

# Find all method definitions
method_pattern = r'    def ([a-zA-Z_][a-zA-Z0-9_]*)\(self'
methods = re.findall(method_pattern, class_code)

print(f"\n{'='*80}")
print(f"TOTAL METHODS FOUND: {len(methods)}")
print(f"{'='*80}\n")

# Check which methods are called (used)
used_methods = set()
for method in methods:
    # Skip __init__ and private methods
    if method == '__init__' or method.startswith('_'):
        continue
    
    # Check if method is called anywhere in the code
    # Use simple string search instead of complex regex
    if f'self.{method}(' in class_code or f'command=self.{method}' in class_code:
        used_methods.add(method)

unused_methods = set(methods) - used_methods - {'__init__'}

print(f"USED METHODS ({len(used_methods)}):")
print("="*80)
for method in sorted(used_methods):
    print(f"  ✓ {method}")

print(f"\n\nUNUSED/POSSIBLY UNUSED METHODS ({len(unused_methods)}):")
print("="*80)
for method in sorted(unused_methods):
    print(f"  ✗ {method}")

print(f"\n\n{'='*80}")
print(f"SUMMARY:")
print(f"  Total Methods: {len(methods)}")
print(f"  Used Methods: {len(used_methods)}")
print(f"  Unused Methods: {len(unused_methods)}")
print(f"{'='*80}\n")
