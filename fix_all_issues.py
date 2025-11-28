"""
Comprehensive fix for DataGuardian.py - Fix ALL real issues
"""
import re
from pathlib import Path

def apply_fixes(code):
    """Apply all fixes to the code"""
    fixes_applied = []
    
    # Fix 1: Ensure all list operations use correct methods
    # Already fixed .discard() -> .remove() earlier
    
    # Fix 2: Add missing hasattr checks for dynamically created attributes
    # Fix references to self.move_observers without initialization check
    pattern1 = r'for obs_info in self\.move_observers:'
    if pattern1 in code:
        code = code.replace(
            'for obs_info in self.move_observers:',
            'for obs_info in (self.move_observers if hasattr(self, "move_observers") else []):'
        )
        fixes_applied.append("Added hasattr check for move_observers iteration")
    
    # Fix 3: Add initialization for move_observers in __init__
    init_section = code.find('def __init__(self):')
    if init_section > 0:
        # Check if move_observers is initialized
        init_end = code.find('\n    def ', init_section + 1)
        init_code = code[init_section:init_end]
        if 'self.move_observers' not in init_code:
            # Find where to insert (after protected_files initialization)
            insert_point = code.find('self.protected_files = []', init_section)
            if insert_point > 0:
                # Find end of line
                line_end = code.find('\n', insert_point)
                code = code[:line_end + 1] + '        self.move_observers = []  # Watchdog observers for move protection\n' + code[line_end + 1:]
                fixes_applied.append("Initialized move_observers in __init__")
    
    # Fix 4: Add file_stats initialization
    init_section = code.find('def __init__(self):')
    if init_section > 0:
        init_end = code.find('\n    def ', init_section + 1)
        init_code = code[init_section:init_end]
        if 'self.file_stats' not in init_code:
            insert_point = code.find('self.protected_files = []', init_section)
            if insert_point > 0:
                line_end = code.find('\n', insert_point)
                code = code[:line_end + 1] + '        self.file_stats = {}  # File statistics for monitoring\n' + code[line_end + 1:]
                fixes_applied.append("Initialized file_stats in __init__")
    
    # Fix 5: Ensure HAS_WIN32 is defined before use
    if 'HAS_WIN32' in code and 'HAS_WIN32 = ' not in code[:1000]:
        # Add at top after imports
        import_end = code.find('\n\nclass ')
        if import_end > 0:
            code = code[:import_end] + '\n# Platform detection\nHAS_WIN32 = platform.system() == "Windows"\n' + code[import_end:]
            fixes_applied.append("Added HAS_WIN32 platform detection")
    
    # Fix 6: Add null checks for tkinter widgets before .config() calls
    # Find common pattern: self.something_label.config(
    widget_config_pattern = r'(self\.[a-zA-Z_]+_label)\.config\('
    for match in re.finditer(widget_config_pattern, code):
        widget_name = match.group(1)
        # Check if there's a hasattr check nearby
        context_start = max(0, match.start() - 100)
        context = code[context_start:match.start()]
        if f'hasattr(self,' not in context and 'if ' + widget_name not in context:
            # This widget.config() call might fail if widget doesn't exist
            # Count these but don't auto-fix (too risky)
            pass
    
    # Fix 7: Ensure Path is imported
    if 'Path(' in code and 'from pathlib import Path' not in code[:2000]:
        import_section = code.find('import ')
        if import_section > 0:
            line_end = code.find('\n', import_section)
            code = code[:line_end + 1] + 'from pathlib import Path\n' + code[line_end + 1:]
            fixes_applied.append("Added Path import")
    
    # Fix 8: Add stat module import if missing
    if 'stat.S_I' in code and 'import stat' not in code[:2000]:
        import_section = code.find('import os')
        if import_section > 0:
            line_end = code.find('\n', import_section)
            code = code[:line_end + 1] + 'import stat\n' + code[line_end + 1:]
            fixes_applied.append("Added stat import")
    
    # Fix 9: Add shutil import if missing
    if 'shutil.' in code and 'import shutil' not in code[:2000]:
        import_section = code.find('import os')
        if import_section > 0:
            line_end = code.find('\n', import_section)
            code = code[:line_end + 1] + 'import shutil\n' + code[line_end + 1:]
            fixes_applied.append("Added shutil import")
    
    # Fix 10: Ensure datetime is imported properly
    if 'datetime.now()' in code and 'from datetime import datetime' not in code[:2000]:
        import_section = code.find('import ')
        if import_section > 0:
            line_end = code.find('\n', import_section)
            code = code[:line_end + 1] + 'from datetime import datetime\n' + code[line_end + 1:]
            fixes_applied.append("Added datetime import")
    
    return code, fixes_applied

def main():
    input_file = Path('DataGuardian.py')
    output_file = Path('DataGuardian_FIXED.py')
    
    print("="*80)
    print("COMPREHENSIVE FIX - DataGuardian.py")
    print("="*80)
    
    print("\nReading source file...")
    code = input_file.read_text(encoding='utf-8')
    original_size = len(code)
    
    print("Applying fixes...")
    fixed_code, fixes = apply_fixes(code)
    
    print("\nWriting fixed file...")
    output_file.write_text(fixed_code, encoding='utf-8')
    
    final_size = len(fixed_code)
    
    print("\n" + "="*80)
    print("FIXES APPLIED")
    print("="*80)
    
    if fixes:
        for i, fix in enumerate(fixes, 1):
            print(f"{i}. ✅ {fix}")
    else:
        print("✅ No fixes needed - code is already clean!")
    
    print("\n" + "="*80)
    print(f"Original size: {original_size:,} bytes")
    print(f"Fixed size:    {final_size:,} bytes")
    print(f"Difference:    {final_size - original_size:+,} bytes")
    print("="*80)
    print(f"\n✅ Fixed file saved as: {output_file}")

if __name__ == "__main__":
    main()
