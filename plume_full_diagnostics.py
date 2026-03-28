#!/usr/bin/env python3
"""
Plume Complete Diagnostics Suite
Runs all diagnostic scripts and generates a comprehensive report
"""

import sys
import subprocess
from pathlib import Path
from datetime import datetime

def run_script(script_name, log_dir, extra_args=None):
    """Run a diagnostic script and capture output"""
    
    script_path = Path(__file__).parent / script_name
    
    if not script_path.exists():
        return f"ERROR: Script {script_name} not found\n"
    
    try:
        cmd = ['python3', str(script_path), log_dir]
        if extra_args:
            cmd.extend(extra_args)
        
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding='utf-8',
            errors='replace',
            timeout=30
        )
        
        return result.stdout if result.returncode == 0 else result.stderr
    except Exception as e:
        return f"ERROR running {script_name}: {str(e)}\n"

def main():
    if len(sys.argv) < 2:
        print("Usage: plume_full_diagnostics.py <log_directory>")
        print("\nOptional: Add client MAC for detailed client analysis")
        print("Example: plume_full_diagnostics.py /path/to/logs AA:BB:CC:DD:EE:FF")
        sys.exit(1)
    
    log_dir = sys.argv[1]
    client_mac = sys.argv[2] if len(sys.argv) > 2 else None
    
    # Verify log directory exists
    if not Path(log_dir).exists():
        print(f"ERROR: Log directory '{log_dir}' not found")
        sys.exit(1)
    
    print("=" * 80)
    print("PLUME COMPLETE DIAGNOSTICS REPORT")
    print(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"Log Directory: {log_dir}")
    print("=" * 80)
    print()
    
    # Run all diagnostic scripts
    scripts = [
        ('plume_device_overview.py', None),
        ('plume_system_health.py', None),
        ('plume_wifi_stats.py', None),
        ('plume_cloud_connectivity.py', None),
        ('plume_client_diagnostics.py', [client_mac] if client_mac else None),
        ('plume_traffic_analyzer.py', None),
        ('plume_traffic_deep_dive.py', None)
    ]
    
    for script_name, extra_args in scripts:
        print(f"\n{'='*80}")
        print(f"Running: {script_name}")
        print('='*80)
        
        output = run_script(script_name, log_dir, extra_args)
        print(output)
    
    print("\n" + "=" * 80)
    print("DIAGNOSTIC REPORT COMPLETE")
    print("=" * 80)

if __name__ == "__main__":
    main()
