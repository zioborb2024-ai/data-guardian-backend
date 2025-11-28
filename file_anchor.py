#!/usr/bin/env python3
"""
Advanced File Anchoring System
Prevents file moves with instant restoration and duplicate detection
"""

import hashlib
import os
import shutil
import threading
import time
from pathlib import Path
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler


class MoveWatcher(FileSystemEventHandler):
    """Watches for file move events in the same directory"""
    
    def __init__(self, file_path, file_hash):
        self.file_path = Path(file_path)
        self.dir_path = self.file_path.parent
        self.filename = self.file_path.name
        self.file_hash = file_hash

    def on_moved(self, event):
        """Detect if our protected file was moved within same folder"""
        if os.path.basename(event.src_path) == self.filename:
            try:
                shutil.move(event.dest_path, self.file_path)
                print(f"⚓ Restored moved file: {event.dest_path} → {self.file_path}")
            except Exception as e:
                print(f"⚠️ Could not restore {event.dest_path}: {e}")


def anchor_file(file_path):
    """
    Keep the file readable/editable but auto-restore instantly if moved.
    Scans the home directory every 1 second for identical copies.
    
    Args:
        file_path: Path to the file to anchor
        
    Features:
        - Real-time watchdog monitoring for same-folder moves
        - Background hash-based scanning for moved copies anywhere in home directory
        - File remains fully readable and editable
        - Automatic restoration from any location
    """
    file_path = Path(file_path)

    # Ensure file exists
    if not file_path.exists():
        print(f"❌ File not found: {file_path}")
        return

    # Make sure file is readable/editable (optional - may fail on Windows)
    try:
        os.chmod(file_path, 0o666)
        print(f"✓ Set file permissions")
    except PermissionError:
        print(f"⚠️ Could not set permissions (file may be protected)")
    except Exception as e:
        print(f"⚠️ Permission warning: {e}")

    # Compute file hash (used to find copies)
    try:
        with open(file_path, "rb") as f:
            file_hash = hashlib.sha256(f.read()).hexdigest()
        print(f"✓ Computed file hash: {file_hash[:16]}...")
    except PermissionError:
        print(f"❌ Permission denied reading file: {file_path}")
        return
    except Exception as e:
        print(f"❌ Error reading file: {e}")
        return

    # Watch the original directory for quick same-folder renames/moves
    observer = Observer()
    handler = MoveWatcher(file_path, file_hash)
    observer.schedule(handler, file_path.parent, recursive=False)
    observer.daemon = True
    observer.start()

    # Directories to skip (common protected Windows directories)
    skip_dirs = {
        'AppData\\Local\\Temp',
        'AppData\\LocalLow',
        'Application Data',
        '$Recycle.Bin',
        'System Volume Information',
        'Windows',
        'Program Files',
        'Program Files (x86)',
        'ProgramData'
    }
    
    # Background scanner to locate and restore identical copies
    def scanner():
        """Continuously scans home directory for moved copies of the anchored file"""
        scan_count = 0
        while True:
            try:
                scan_count += 1
                if scan_count % 10 == 0:  # Log every 10 scans
                    print(f"🔍 Scan #{scan_count} in progress...")
                
                for root, dirs, files in os.walk(Path.home()):
                    # Filter out protected directories
                    dirs[:] = [d for d in dirs if not any(skip in str(Path(root) / d) for skip in skip_dirs)]
                    for f in files:
                        try:
                            fp = Path(root) / f
                            if fp == file_path:
                                continue
                            
                            # Skip files that are obviously different size
                            try:
                                original_size = file_path.stat().st_size
                                if fp.stat().st_size != original_size:
                                    continue
                            except (PermissionError, OSError):
                                continue
                                
                            # Compare hash
                            with open(fp, "rb") as data:
                                h = hashlib.sha256(data.read()).hexdigest()
                            
                            if h == file_hash:
                                # Found identical moved copy – bring it back
                                try:
                                    shutil.move(str(fp), str(file_path))
                                    print(f"🔁 Found & restored moved file: {fp} → {file_path}")
                                except PermissionError as pe:
                                    print(f"⚠️ Permission denied moving {fp}: {pe}")
                                except Exception as move_err:
                                    print(f"⚠️ Could not move {fp}: {move_err}")
                        except (PermissionError, OSError):
                            # Skip files we can't access
                            continue
                        except Exception as e:
                            # Skip any other errors silently
                            continue
            except Exception as e:
                print(f"⚠️ Scanner error: {e}")
            
            time.sleep(1)  # Scan every second

    threading.Thread(target=scanner, daemon=True).start()

    print(f"✅ Move protection active for: {file_path}")
    print(f"   📊 File hash: {file_hash[:16]}...")
    print(f"   👁️ Monitoring: {file_path.parent}")
    print(f"   🔍 Scanning: {Path.home()}")
    
    return {
        'observer': observer,
        'file_path': file_path,
        'file_hash': file_hash
    }


def main():
    """Example usage"""
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python file_anchor.py <file_path>")
        print("\nExample:")
        print("  python file_anchor.py C:\\Users\\HP\\Desktop\\important.txt")
        sys.exit(1)
    
    file_path = sys.argv[1]
    
    print("=" * 70)
    print("🛡️  Advanced File Anchoring System")
    print("=" * 70)
    
    anchor_info = anchor_file(file_path)
    
    if anchor_info:
        print("\n" + "=" * 70)
        print("⚡ File is now anchored! Press Ctrl+C to stop monitoring...")
        print("=" * 70)
        
        try:
            # Keep the main thread alive
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\n\n🛑 Stopping file anchor...")
            anchor_info['observer'].stop()
            anchor_info['observer'].join()
            print("✅ Monitoring stopped.")


if __name__ == "__main__":
    main()
