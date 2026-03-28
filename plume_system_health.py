#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Plume System Health Monitor
Checks system resources, processes, and overall device health
"""

import re
import sys
import io
from pathlib import Path
from collections import defaultdict

# Fix encoding for Windows
if sys.platform == 'win32':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

def parse_system_health(log_dir):
    """Parse system health metrics"""
    
    health = {
        'cpu_load': [],
        'memory_usage': [],
        'process_crashes': [],
        'kernel_errors': [],
        'filesystem_errors': [],
        'temperature': [],
        'reboots': [],
        'oom_events': []
    }
    
    log_dir = Path(log_dir)
    
    # Check /proc files
    meminfo_path = log_dir / '_proc_meminfo'
    if meminfo_path.exists():
        with open(meminfo_path, 'r') as f:
            meminfo = f.read()
            mem_total = re.search(r'MemTotal:\s+(\d+)', meminfo)
            mem_free = re.search(r'MemFree:\s+(\d+)', meminfo)
            mem_avail = re.search(r'MemAvailable:\s+(\d+)', meminfo)
            
            if mem_total:
                total = int(mem_total.group(1))
                free = int(mem_free.group(1)) if mem_free else 0
                avail = int(mem_avail.group(1)) if mem_avail else free
                used = total - avail
                usage_pct = (used / total) * 100 if total > 0 else 0
                
                health['memory_usage'].append({
                    'total_kb': total,
                    'used_kb': used,
                    'available_kb': avail,
                    'usage_percent': usage_pct
                })
    
    # Check load average
    loadavg_path = log_dir / '_proc_loadavg'
    if loadavg_path.exists():
        with open(loadavg_path, 'r') as f:
            loadavg = f.read().strip().split()
            if len(loadavg) >= 3:
                health['cpu_load'].append({
                    'timestamp': 'snapshot',
                    '1min': float(loadavg[0]),
                    '5min': float(loadavg[1]),
                    '15min': float(loadavg[2])
                })
    
    # Parse messages files for system events
    for messages_file in sorted(log_dir.glob('messages_*')):
        try:
            with open(messages_file, 'r', errors='ignore') as f:
                for line in f:
                    timestamp = line[:15] if len(line) > 15 else ''
                    
                    # Process crashes/segfaults
                    if any(x in line.lower() for x in ['segfault', 'crash', 'killed by signal']):
                        health['process_crashes'].append({
                            'timestamp': timestamp,
                            'line': line.strip()
                        })
                    
                    # Kernel errors
                    if 'kernel:' in line:
                        if any(x in line.lower() for x in ['error', 'critical', 'panic', 'oops']):
                            health['kernel_errors'].append({
                                'timestamp': timestamp,
                                'line': line.strip()
                            })
                    
                    # Filesystem errors
                    if any(x in line.lower() for x in ['filesystem', 'ext4', 'ubifs', 'jffs2']):
                        if any(x in line.lower() for x in ['error', 'corruption', 'fail']):
                            health['filesystem_errors'].append({
                                'timestamp': timestamp,
                                'line': line.strip()
                            })
                    
                    # OOM (Out of Memory) events
                    if 'out of memory' in line.lower() or 'oom' in line.lower():
                        health['oom_events'].append({
                            'timestamp': timestamp,
                            'line': line.strip()
                        })
        except:
            pass
    
    # Get temperature from wl commands
    for temp_file in log_dir.glob('wl_-i_*_phy_tempsense'):
        try:
            with open(temp_file, 'r') as f:
                temp = f.read().strip()
                temp_match = re.search(r'(\d+)', temp)
                if temp_match:
                    health['temperature'].append({
                        'timestamp': 'snapshot',
                        'temp_c': int(temp_match.group(1)),
                        'line': f"Radio temperature: {temp}°C"
                    })
        except:
            pass
    
    # Check dmesg for reboots
    dmesg_file = log_dir / 'dmesg'
    if dmesg_file.exists():
        try:
            with open(dmesg_file, 'r', errors='ignore') as f:
                content = f.read()
                if 'Linux version' in content:
                    health['reboots'].append({
                        'timestamp': 'boot',
                        'line': 'System boot detected in dmesg'
                    })
        except:
            pass
    
    return health

def print_health_summary(health):
    """Print system health summary"""
    
    print("=" * 70)
    print("PLUME SYSTEM HEALTH REPORT")
    print("=" * 70)
    
    # Memory
    if health['memory_usage']:
        mem = health['memory_usage'][0]
        print(f"\n--- MEMORY STATUS ---")
        print(f"Total Memory:      {mem['total_kb'] / 1024:.1f} MB")
        print(f"Used Memory:       {mem['used_kb'] / 1024:.1f} MB")
        print(f"Available Memory:  {mem['available_kb'] / 1024:.1f} MB")
        print(f"Usage:             {mem['usage_percent']:.1f}%")
        
        if mem['usage_percent'] > 90:
            print("WARNING: WARNING: High memory usage!")
    
    # CPU Load
    if health['cpu_load']:
        latest_load = health['cpu_load'][-1]
        print(f"\n--- CPU LOAD AVERAGE ---")
        print(f"1 minute:    {latest_load['1min']:.2f}")
        print(f"5 minutes:   {latest_load['5min']:.2f}")
        print(f"15 minutes:  {latest_load['15min']:.2f}")
        
        if latest_load['1min'] > 4:
            print("WARNING: WARNING: High CPU load!")
    
    # Temperature
    if health['temperature']:
        temps = [t['temp_c'] for t in health['temperature']]
        avg_temp = sum(temps) / len(temps)
        max_temp = max(temps)
        print(f"\n--- TEMPERATURE ---")
        print(f"Average: {avg_temp:.1f}°C")
        print(f"Maximum: {max_temp}°C")
        
        if max_temp > 85:
            print("WARNING: WARNING: High temperature detected!")
    
    # Critical Events
    print(f"\n--- CRITICAL EVENTS ---")
    print(f"Process Crashes:       {len(health['process_crashes'])}")
    print(f"Kernel Errors:         {len(health['kernel_errors'])}")
    print(f"Filesystem Errors:     {len(health['filesystem_errors'])}")
    print(f"Reboots Detected:      {len(health['reboots'])}")
    print(f"OOM Events:            {len(health['oom_events'])}")
    
    # Recent crashes
    if health['process_crashes']:
        print(f"\n--- RECENT PROCESS CRASHES ---")
        for crash in health['process_crashes'][-5:]:
            print(f"  {crash['timestamp']}: {crash['line'][:100]}")
    
    # Recent kernel errors
    if health['kernel_errors']:
        print(f"\n--- RECENT KERNEL ERRORS ---")
        for error in health['kernel_errors'][-30:]:
            print(f"  {error['timestamp']}: {error['line'][:100]}")
    
    # OOM events
    if health['oom_events']:
        print(f"\n--- OUT OF MEMORY EVENTS ---")
        for oom in health['oom_events'][-30:]:
            print(f"  {oom['timestamp']}: {oom['line'][:100]}")
    
    # Reboots
    if health['reboots']:
        print(f"\n--- REBOOT EVENTS ---")
        for reboot in health['reboots'][-5:]:
            print(f"  {reboot['timestamp']}: {reboot['line'][:100]}")
    
    # Action Recommendations
    print(f"\n--- RECOMMENDED ACTIONS ---")
    issues_found = False
    
    # Memory issues
    if health['memory_usage']:
        mem = health['memory_usage'][0]
        if mem['usage_percent'] > 95:
            issues_found = True
            print(f"  WARNING: CRITICAL: Memory usage at {mem['usage_percent']:.1f}%")
            print("    - System may crash or experience OOM kills")
            print("    - Reduce client load or add additional pods")
            print("    - Check for memory leaks - may need firmware update")
        elif mem['usage_percent'] > 85:
            issues_found = True
            print(f"  WARNING: High memory usage: {mem['usage_percent']:.1f}%")
            print("    - Monitor closely for OOM events")
            print("    - Consider reducing client load")
    
    # CPU load
    if health['cpu_load']:
        latest_load = health['cpu_load'][-1]
        if latest_load['1min'] > 6.0:
            issues_found = True
            print(f"  WARNING: CRITICAL: CPU load at {latest_load['1min']:.2f}")
            print("    - System is severely overloaded")
            print("    - Check for runaway processes")
            print("    - Reduce client load or add pods")
        elif latest_load['1min'] > 4.0:
            issues_found = True
            print(f"  WARNING: High CPU load: {latest_load['1min']:.2f}")
            print("    - System under heavy load")
            print("    - Monitor for performance issues")
    
    # Temperature
    if health['temperature']:
        max_temp = max([t['temp_c'] for t in health['temperature']])
        if max_temp > 90:
            issues_found = True
            print(f"  WARNING: CRITICAL: Temperature at {max_temp}°C")
            print("    - Immediate action required - thermal shutdown risk")
            print("    - Improve ventilation immediately")
            print("    - Move device away from heat sources")
            print("    - Do not place in enclosed spaces")
        elif max_temp > 85:
            issues_found = True
            print(f"  WARNING: High temperature: {max_temp}°C")
            print("    - Thermal throttling likely occurring")
            print("    - Check device placement and ventilation")
    
    # Process crashes
    if health['process_crashes']:
        issues_found = True
        print(f"  WARNING: Process crashes detected: {len(health['process_crashes'])} events")
        print("    - Review crash logs above")
        print("    - May indicate firmware bugs or hardware issues")
        print("    - Escalate if crashes are frequent")
    
    # OOM events
    if health['oom_events']:
        issues_found = True
        print(f"  WARNING: Out of Memory events: {len(health['oom_events'])}")
        print("    - System is running out of memory")
        print("    - Reduce client load")
        print("    - May indicate memory leak - check firmware version")
        print("    - Escalate if OOM events are frequent")
    
    # Kernel errors
    if len(health['kernel_errors']) > 100:
        issues_found = True
        print(f"  WARNING: High kernel error count: {len(health['kernel_errors'])}")
        print("    - Review error patterns in kernel errors section")
        print("    - Some errors like CFG80211 may be debug noise")
        print("    - Look for critical errors, panics, or oops")
    
    # Reboots
    if health['reboots']:
        issues_found = True
        print(f"  WARNING: Unexpected reboots detected: {len(health['reboots'])}")
        print("    - Review reboot events above")
        print("    - May indicate kernel panics, watchdog, or power issues")
        print("    - Check for patterns (time of day, specific triggers)")
    
    if not issues_found:
        print("  OK: No major system health issues detected")
        print("    Device is operating within normal parameters")
    
    print("\n" + "=" * 70)

def main():
    if len(sys.argv) < 2:
        print("Usage: plume_system_health.py <log_directory>")
        sys.exit(1)
    
    log_dir = sys.argv[1]
    health = parse_system_health(log_dir)
    print_health_summary(health)

if __name__ == "__main__":
    main()
