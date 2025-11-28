import re

# Read the file
with open(r'c:\Users\HP\OneDrive\Desktop\DataGuardian.py', 'r', encoding='utf-8') as f:
    content = f.read()

# Find all method definitions
methods = set(re.findall(r'def ([a-zA-Z_][a-zA-Z0-9_]*)\(', content))

# Find all self.attribute references (assignments - these are actual attributes)
attrs_assigned = set(re.findall(r'self\.([a-zA-Z_][a-zA-Z0-9_]*)\s*=', content))

# Find attributes initialized in __init__ for DataGuardianFinal class
# Look for class DataGuardianFinal, then its __init__, then capture until next method at same indent
class_match = re.search(r'class DataGuardianFinal:.*?def __init__\(self\):(.*?)(?=\n    def [a-z])', content, re.DOTALL)
if class_match:
    init_content = class_match.group(1)
    init_attrs = set(re.findall(r'self\.([a-zA-Z_][a-zA-Z0-9_]*)\s*=', init_content))
else:
    init_attrs = set()

# Find actual data attributes (assigned outside __init__, excluding methods)
data_attrs = attrs_assigned - methods
missing = data_attrs - init_attrs

print(f"Total methods defined: {len(methods)}")
print(f"Total data attributes assigned: {len(data_attrs)}")
print(f"Attributes initialized in __init__: {len(init_attrs)}")
print(f"Data attributes NOT in __init__: {len(missing)}")

# Debug: Show some init_attrs
print("\nFirst 10 attributes in __init__:")
for attr in sorted(list(init_attrs))[:10]:
    print(f"  {attr}")

print("\n" + "="*70)
print("DATA ATTRIBUTES ASSIGNED OUTSIDE __init__ (Potential Issues):")
print("="*70)

# Filter to only show attributes that are definitely not in init
true_missing = []
for attr in sorted(missing):
    # Skip if it's in init_attrs
    if attr in init_attrs:
        continue
    # Find first usage
    pattern = rf'self\.{attr}\s*='
    matches = list(re.finditer(pattern, content))
    if matches:
        line_num = content[:matches[0].start()].count('\n') + 1
        # Skip if line is in __init__ range (approximately lines 707-910)
        if 707 <= line_num <= 910:
            continue
        true_missing.append((attr, line_num))
        print(f"  - self.{attr:<40} (first assignment: line {line_num})")
        
print("\n" + "="*70)
print(f"SUMMARY: {len(true_missing)} data attributes genuinely missing from __init__")
print("="*70)
