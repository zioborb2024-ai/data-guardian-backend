"""
Script to remove unused functions from DataGuardian.py
This will create a cleaned version: DataGuardian_CLEAN.py
"""

import re
from pathlib import Path

# List of unused functions to remove
UNUSED_FUNCTIONS = [
    '_decrypt_aes_file',
    '_decrypt_fernet_file',
    'add_particle_effects',
    'add_security_event',
    'animate_button_hover_effects',
    'animate_data_flow',
    'animate_header_glow',
    'animate_status_indicators',
    'apply_filesystem_protection',
    'apply_read_only_permissions',
    'check_remote_commands',
    'create_anchor_markers',
    'create_animated_progress_bar',
    'create_content_area',
    'create_monitoring_graphs',
    'create_original_controls',
    'create_overview_report',
    'decrypt_disk',
    'decrypt_drive',
    'decrypt_files',
    'decrypt_folder',
    'decrypt_single_file_legacy',
    'detect_external_storage',
    'encrypt_disk',
    'encrypt_drive',
    'encrypt_files',
    'encrypt_folder',
    'encrypt_single_file_legacy',
    'export_security_report',
    'handle_failed_password',
    'initialize_system_logs',
    'load_config',
    'monitor_cloud_sync_attempts',
    'monitor_cloud_upload_attempts',
    'monitor_file_access_patterns',
    'monitor_file_integrity',
    'monitor_files',
    'monitor_network',
    'monitor_processes',
    'monitor_protection_markers',
    'on_closing',
    'on_moved',
    'on_window_focus',
    'periodic_dimension_check',
    'refresh_graphs',
    'refresh_security_report',
    'register_file_access',
    'restore_file_from_backup',
    'run',
    'scan_network_interfaces',
    'scan_usb_devices',
    'send_heartbeat',
    'setup_remote_management',
    'show_files',
    'show_files_tab_old',
    'show_logs_tab',
    'show_monitor_tab',
    'show_report',
    'start_core_services',
    'start_file_anchoring',
    'start_network_discovery',
    'stop_anchoring',
    'switch_tab',
    'test_file_readability',
    'test_permission_management',
    'test_protection_permission_management',
    'toggle_mfa',
    'toggle_monitor',
    'toggle_network_monitor',
    'toggle_process_monitor',
    'toggle_stealth_mode',
    'update_file_access_graph',
    'verify_2fa_on_startup',
    'verify_session_token',
]

def find_function_range(lines, func_name, start_idx):
    """Find the start and end line of a function"""
    # Find function definition
    func_pattern = rf'^\s+def {re.escape(func_name)}\(self'
    
    func_start = None
    for i in range(start_idx, len(lines)):
        if re.match(func_pattern, lines[i]):
            func_start = i
            break
    
    if func_start is None:
        return None, None
    
    # Find end of function (next def at same indentation or class end)
    indent = len(lines[func_start]) - len(lines[func_start].lstrip())
    func_end = func_start + 1
    
    for i in range(func_start + 1, len(lines)):
        line = lines[i]
        
        # Skip empty lines
        if line.strip() == '':
            func_end = i + 1
            continue
        
        # Check if we hit another function or class at same/lower indentation
        current_indent = len(line) - len(line.lstrip())
        if current_indent <= indent and (line.strip().startswith('def ') or line.strip().startswith('class ')):
            break
        
        func_end = i + 1
    
    return func_start, func_end

def remove_unused_functions(input_file, output_file):
    """Remove unused functions from the file"""
    print(f"Reading {input_file}...")
    with open(input_file, 'r', encoding='utf-8') as f:
        lines = f.readlines()
    
    original_count = len(lines)
    removed_functions = []
    
    # Find DataGuardianFinal class
    class_start = None
    for i, line in enumerate(lines):
        if 'class DataGuardianFinal:' in line:
            class_start = i
            break
    
    if class_start is None:
        print("ERROR: Could not find DataGuardianFinal class")
        return
    
    print(f"Found DataGuardianFinal class at line {class_start + 1}")
    
    # Mark lines to keep
    lines_to_keep = [True] * len(lines)
    
    # Process each unused function
    for func_name in UNUSED_FUNCTIONS:
        func_start, func_end = find_function_range(lines, func_name, class_start)
        
        if func_start is not None:
            # Mark lines for removal
            for i in range(func_start, func_end):
                lines_to_keep[i] = False
            
            removed_functions.append(func_name)
            print(f"  ✗ Removing {func_name} (lines {func_start + 1}-{func_end})")
        else:
            print(f"  ⚠ Could not find function: {func_name}")
    
    # Write cleaned file
    print(f"\nWriting cleaned code to {output_file}...")
    with open(output_file, 'w', encoding='utf-8') as f:
        for i, line in enumerate(lines):
            if lines_to_keep[i]:
                f.write(line)
    
    final_count = sum(lines_to_keep)
    removed_count = original_count - final_count
    
    print(f"\n{'='*70}")
    print(f"CLEANUP COMPLETE!")
    print(f"{'='*70}")
    print(f"Original lines:      {original_count:,}")
    print(f"Final lines:         {final_count:,}")
    print(f"Lines removed:       {removed_count:,}")
    print(f"Functions removed:   {len(removed_functions)}/{len(UNUSED_FUNCTIONS)}")
    print(f"Size reduction:      {(removed_count/original_count)*100:.1f}%")
    print(f"{'='*70}")
    
    return removed_functions

if __name__ == "__main__":
    input_file = "DataGuardian.py"
    output_file = "DataGuardian_CLEAN.py"
    
    removed = remove_unused_functions(input_file, output_file)
    
    print(f"\n✅ Cleaned file saved as: {output_file}")
    print(f"\nRemoved functions ({len(removed)}):")
    for func in sorted(removed):
        print(f"  • {func}")
