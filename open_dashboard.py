#!/usr/bin/env python3
"""
Helper script to open the correct DataGuardian Remote Dashboard
"""

import webbrowser
import requests
import time

def check_and_open_dashboard():
    """Check if dashboard is running and open it"""
    
    # Check different possible ports
    ports_to_check = [8080, 8081, 5000]
    
    print("[SEARCH] Checking for DataGuardian Remote Dashboard...")
    
    for port in ports_to_check:
        url = f"http://localhost:{port}"
        try:
            print(f"   Checking port {port}...")
            response = requests.get(url, timeout=3)
            
            if response.status_code == 200:
                # Check if it's the DataGuardian dashboard by looking for specific content
                if "DataGuardian" in response.text or "Remote Dashboard" in response.text:
                    print(f"[SUCCESS] Found DataGuardian Dashboard at {url}")
                    print(f"[OPENING] Opening dashboard in browser...")
                    webbrowser.open(url)
                    return True
                else:
                    print(f"   Port {port} has a different application (not DataGuardian)")
                    
        except requests.exceptions.RequestException:
            print(f"   Port {port} is not accessible")
            continue
    
    print("[ERROR] DataGuardian Dashboard not found!")
    print("\n[HELP] Troubleshooting steps:")
    print("1. Make sure DataGuardian is running")
    print("2. Enable Remote Management in DataGuardian settings")
    print("3. Check if the dashboard server started successfully")
    print("4. Try running: python integrated_website_dashboard.py")
    
    return False

if __name__ == "__main__":
    print("DataGuardian Dashboard Launcher")
    print("=" * 40)
    
    if not check_and_open_dashboard():
        input("\nPress Enter to exit...")
