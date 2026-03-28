#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Plume Traffic Deep Dive
Detailed connection-by-connection analysis with security threat detection
"""

import re
import sys
import io
import json
from pathlib import Path
from collections import defaultdict, Counter
from datetime import datetime

# Fix encoding for Windows
if sys.platform == 'win32':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

def load_port_config(config_file=None):
    """Load suspicious and known ports from JSON config file"""
    
    if config_file is None:
        # Try to find config in same directory as script
        script_dir = Path(__file__).parent
        config_file = script_dir / 'suspicious_ports.json'
    
    suspicious_ports = {}
    known_ports = {}
    
    if Path(config_file).exists():
        try:
            with open(config_file, 'r') as f:
                config = json.load(f)
                
                # Load suspicious ports
                for port_str, info in config.get('suspicious_ports', {}).items():
                    port = int(port_str)
                    suspicious_ports[port] = (info['service'], info['severity'])
                
                # Load known ports
                for port_str, service in config.get('known_ports', {}).items():
                    port = int(port_str)
                    known_ports[port] = service
                
                print(f"Loaded port config from: {config_file}")
                print(f"  Suspicious ports: {len(suspicious_ports)}")
                print(f"  Known ports: {len(known_ports)}\n")
        except Exception as e:
            print(f"Warning: Could not load config file {config_file}: {e}")
            print("Using built-in port definitions\n")
            return get_builtin_ports()
    else:
        print(f"Config file not found: {config_file}")
        print("Using built-in port definitions\n")
        return get_builtin_ports()
    
    return suspicious_ports, known_ports

def get_builtin_ports():
    """Fallback built-in port definitions"""
    suspicious_ports = {
        4444: ('Metasploit/Malware C2', 'CRITICAL'),
        23: ('Telnet (Insecure)', 'CRITICAL'),
        6881: ('BitTorrent', 'WARNING'),
        6882: ('BitTorrent', 'WARNING'),
        6883: ('BitTorrent', 'WARNING'),
    }
    
    known_ports = {
        80: 'HTTP (Web)',
        443: 'HTTPS (Secure Web)',
        53: 'DNS',
        22: 'SSH',
    }
    
    return suspicious_ports, known_ports

# Load port configurations at module level
SUSPICIOUS_PORTS, KNOWN_PORTS = load_port_config()

def get_hostnames(log_dir):
    """Extract hostname mapping from DHCP leases"""
    hostnames = {}
    dhcp_leases = log_dir / '_tmp_dhcp.leases'
    if dhcp_leases.exists():
        try:
            with open(dhcp_leases, 'r') as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 4:
                        mac = parts[1].upper()
                        hostname = parts[3] if parts[3] != '*' else None
                        if hostname:
                            hostnames[mac] = hostname
        except:
            pass
    return hostnames

def format_bytes(bytes_count):
    """Format bytes into human-readable format"""
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if bytes_count < 1024.0:
            return f"{bytes_count:.2f} {unit}"
        bytes_count /= 1024.0
    return f"{bytes_count:.2f} PB"

def format_duration(seconds):
    """Format seconds into human-readable duration"""
    if seconds < 60:
        return f"{seconds}s"
    elif seconds < 3600:
        minutes = seconds // 60
        secs = seconds % 60
        return f"{minutes}m {secs}s"
    elif seconds < 86400:
        hours = seconds // 3600
        minutes = (seconds % 3600) // 60
        return f"{hours}h {minutes}m"
    else:
        days = seconds // 86400
        hours = (seconds % 86400) // 3600
        return f"{days}d {hours}h"

def identify_service(port, is_suspicious=False):
    """Identify service by port number"""
    if port in SUSPICIOUS_PORTS:
        service, severity = SUSPICIOUS_PORTS[port]
        return service, severity
    elif port in KNOWN_PORTS:
        return KNOWN_PORTS[port], None
    elif port < 1024:
        return f"Port {port} (System/Reserved)", None
    elif 1024 <= port < 49152:
        return f"Port {port} (Registered)", None
    else:
        return f"Port {port} (Dynamic/Private)", None

def is_private_ip(ip):
    """Check if IP is private/internal"""
    parts = ip.split('.')
    if len(parts) != 4:
        return False
    try:
        first = int(parts[0])
        second = int(parts[1])
        if first == 10:
            return True
        if first == 172 and 16 <= second <= 31:
            return True
        if first == 192 and second == 168:
            return True
        if first == 127:
            return True
    except:
        pass
    return False

def is_multicast(ip):
    """Check if IP is multicast"""
    parts = ip.split('.')
    if len(parts) != 4:
        return False
    try:
        first = int(parts[0])
        return 224 <= first <= 239
    except:
        return False

def parse_connections(log_dir):
    """Parse conntrack for detailed connection info"""
    
    connections_by_device = defaultdict(list)
    ip_to_mac = {}
    hostnames = get_hostnames(log_dir)
    
    # Build IP to MAC mapping from DHCP
    dhcp_leases = log_dir / '_tmp_dhcp.leases'
    if dhcp_leases.exists():
        try:
            with open(dhcp_leases, 'r') as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 3:
                        ip = parts[2]
                        mac = parts[1].upper()
                        ip_to_mac[ip] = mac
        except:
            pass
    
    # Parse conntrack
    conntrack_file = log_dir / 'conntrack_-L'
    if conntrack_file.exists():
        try:
            with open(conntrack_file, 'r') as f:
                for line in f:
                    # Parse connection details
                    proto_match = re.match(r'(\w+)\s+', line)
                    protocol = proto_match.group(1).upper() if proto_match else 'UNKNOWN'
                    
                    # Extract IPs and ports
                    src_matches = re.findall(r'src=(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', line)
                    dst_matches = re.findall(r'dst=(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', line)
                    sport_matches = re.findall(r'sport=(\d+)', line)
                    dport_matches = re.findall(r'dport=(\d+)', line)
                    
                    # Get state, bytes, packets
                    state_match = re.search(r'(ESTABLISHED|SYN_SENT|SYN_RECV|TIME_WAIT|CLOSE_WAIT|CLOSE|LAST_ACK)', line)
                    state = state_match.group(1) if state_match else 'UNKNOWN'
                    
                    # Extract metrics (first occurrence is outbound)
                    packets_matches = re.findall(r'packets=(\d+)', line)
                    bytes_matches = re.findall(r'bytes=(\d+)', line)
                    
                    # Duration
                    duration_match = re.search(r'^\w+\s+\d+\s+(\d+)', line)
                    duration = int(duration_match.group(1)) if duration_match else 0
                    
                    if len(src_matches) >= 1 and len(dst_matches) >= 1:
                        src_ip = src_matches[0]
                        dst_ip = dst_matches[0]
                        src_port = int(sport_matches[0]) if sport_matches else 0
                        dst_port = int(dport_matches[0]) if dport_matches else 0
                        
                        packets_sent = int(packets_matches[0]) if len(packets_matches) > 0 else 0
                        packets_recv = int(packets_matches[1]) if len(packets_matches) > 1 else 0
                        bytes_sent = int(bytes_matches[0]) if len(bytes_matches) > 0 else 0
                        bytes_recv = int(bytes_matches[1]) if len(bytes_matches) > 1 else 0
                        
                        # Only track outbound connections from local devices
                        if src_ip in ip_to_mac and is_private_ip(src_ip):
                            mac = ip_to_mac[src_ip]
                            
                            connection = {
                                'protocol': protocol,
                                'state': state,
                                'local_ip': src_ip,
                                'local_port': src_port,
                                'remote_ip': dst_ip,
                                'remote_port': dst_port,
                                'packets_sent': packets_sent,
                                'packets_recv': packets_recv,
                                'bytes_sent': bytes_sent,
                                'bytes_recv': bytes_recv,
                                'duration': duration,
                                'raw_line': line.strip()
                            }
                            
                            connections_by_device[mac].append(connection)
        except Exception as e:
            print(f"Error parsing conntrack: {e}")
    
    # Enrich with hostnames and IPs
    device_info = {}
    for mac in connections_by_device.keys():
        device_info[mac] = {
            'mac': mac,
            'hostname': hostnames.get(mac, 'Hostname Unknown'),
            'ip': None,
            'connections': connections_by_device[mac]
        }
        
        # Get IP from first connection
        if connections_by_device[mac]:
            device_info[mac]['ip'] = connections_by_device[mac][0]['local_ip']
    
    return device_info

def analyze_security_threats(connections):
    """Analyze connections for security threats"""
    threats = {
        'critical': [],
        'warnings': [],
        'info': []
    }
    
    suspicious_ports_used = Counter()
    port_scan_attempts = 0
    high_dns_volume = False
    p2p_connections = 0
    malware_ports = 0
    insecure_protocols = 0
    
    dns_count = 0
    
    for conn in connections:
        dst_port = conn['remote_port']
        state = conn['state']
        protocol = conn['protocol']
        
        # Check for suspicious ports
        if dst_port in SUSPICIOUS_PORTS:
            service, severity = SUSPICIOUS_PORTS[dst_port]
            suspicious_ports_used[dst_port] += 1
            
            if severity == 'CRITICAL':
                malware_ports += 1
                threats['critical'].append({
                    'type': 'malware_port',
                    'port': dst_port,
                    'service': service,
                    'connection': conn
                })
            elif severity == 'WARNING':
                if 'BitTorrent' in service or 'Mining' in service:
                    p2p_connections += 1
                if 'Telnet' in service or 'FTP' in service:
                    insecure_protocols += 1
                threats['warnings'].append({
                    'type': 'suspicious_port',
                    'port': dst_port,
                    'service': service,
                    'connection': conn
                })
        
        # Port scanning detection (SYN_SENT without replies)
        if state == 'SYN_SENT' and conn['packets_recv'] == 0:
            port_scan_attempts += 1
            if is_private_ip(conn['remote_ip']):
                threats['warnings'].append({
                    'type': 'port_scan',
                    'port': dst_port,
                    'target': conn['remote_ip'],
                    'connection': conn
                })
        
        # DNS volume check
        if dst_port == 53:
            dns_count += conn['packets_sent']
    
    if dns_count > 500:
        high_dns_volume = True
        threats['warnings'].append({
            'type': 'high_dns_volume',
            'count': dns_count
        })
    
    # Outbound RDP to external IPs
    for conn in connections:
        if conn['remote_port'] == 3389 and not is_private_ip(conn['remote_ip']):
            threats['warnings'].append({
                'type': 'outbound_rdp',
                'connection': conn
            })
    
    # Outbound SMB to unexpected hosts
    for conn in connections:
        if conn['remote_port'] == 445 and state == 'SYN_SENT':
            threats['warnings'].append({
                'type': 'smb_scan',
                'connection': conn
            })
    
    return {
        'threats': threats,
        'suspicious_ports_used': suspicious_ports_used,
        'port_scan_attempts': port_scan_attempts,
        'high_dns_volume': high_dns_volume,
        'p2p_connections': p2p_connections,
        'malware_ports': malware_ports,
        'insecure_protocols': insecure_protocols
    }

def print_deep_dive(devices):
    """Print detailed connection analysis"""
    
    print("=" * 70)
    print("PLUME NETWORK TRAFFIC DEEP DIVE")
    print("=" * 70)
    
    # Sort devices by connection count
    sorted_devices = sorted(devices.items(), key=lambda x: len(x[1]['connections']), reverse=True)
    
    network_stats = {
        'total_devices': len(devices),
        'total_connections': 0,
        'critical_devices': [],
        'warning_devices': [],
        'protocol_dist': Counter(),
        'suspicious_ports_network': Counter()
    }
    
    for mac, device in sorted_devices:
        hostname = device['hostname']
        ip = device['ip'] or 'Unknown'
        connections = device['connections']
        
        if not connections:
            continue
        
        network_stats['total_connections'] += len(connections)
        
        print(f"\n--- DEVICE: {mac} ({hostname}) ---")
        print(f"IP Address: {ip}")
        print(f"\nACTIVE CONNECTIONS ({len(connections)} total)")
        print("━" * 70)
        
        # Analyze security for this device
        security = analyze_security_threats(connections)
        
        # Track protocols
        for conn in connections:
            network_stats['protocol_dist'][conn['protocol']] += 1
        
        # Print each connection
        for idx, conn in enumerate(connections[:20], 1):  # Limit to 20 per device
            protocol = conn['protocol']
            state = conn['state']
            local = f"{conn['local_ip']}:{conn['local_port']}"
            remote = f"{conn['remote_ip']}:{conn['remote_port']}"
            dst_port = conn['remote_port']
            
            service, severity = identify_service(dst_port)
            
            print(f"\n#{idx}  {protocol} Connection", end='')
            if state != 'UNKNOWN':
                print(f" - {state}", end='')
            print()
            
            print(f"    Local:  {local} → Remote: {remote} ({service})")
            
            if conn['packets_sent'] > 0 or conn['packets_recv'] > 0:
                print(f"    Packets: {conn['packets_sent']:,} sent, {conn['packets_recv']:,} received")
            
            if conn['bytes_sent'] > 0 or conn['bytes_recv'] > 0:
                print(f"    Bytes:   {format_bytes(conn['bytes_sent'])} sent, {format_bytes(conn['bytes_recv'])} received")
            
            if conn['duration'] > 0:
                print(f"    Duration: {format_duration(conn['duration'])} ({conn['duration']}s)")
            
            print(f"    Service: {service}")
            
            # Add notes
            notes = []
            if is_multicast(conn['remote_ip']):
                notes.append("Multicast/Broadcast")
            elif is_private_ip(conn['remote_ip']):
                notes.append("Internal network")
            
            # Check for long-lived connections
            if conn['duration'] > 86400:  # > 24 hours
                notes.append("Long-lived connection")
            
            # High packet count
            if conn['packets_sent'] > 1000 or conn['packets_recv'] > 1000:
                notes.append("High packet count")
            
            if notes:
                print(f"    Notes:   {', '.join(notes)}")
            
            # Security warnings
            if severity:
                if severity == 'CRITICAL':
                    print(f"    CRITICAL: {service}")
                    network_stats['suspicious_ports_network'][dst_port] += 1
                elif severity == 'WARNING':
                    print(f"    WARNING: {service}")
                    network_stats['suspicious_ports_network'][dst_port] += 1
        
        if len(connections) > 20:
            print(f"\n    ... and {len(connections) - 20} more connections")
        
        # Protocol breakdown
        proto_count = Counter()
        for conn in connections:
            proto_count[conn['protocol']] += 1
        
        print(f"\nPROTOCOL BREAKDOWN")
        total = len(connections)
        for proto, count in proto_count.most_common():
            pct = (count / total * 100)
            print(f"  {proto:10} {count:4} connections ({pct:.0f}%)")
        
        # Top destinations
        dest_ips = Counter()
        dest_ports = Counter()
        for conn in connections:
            dest_ips[conn['remote_ip']] += 1
            if conn['remote_port'] > 0:
                dest_ports[conn['remote_port']] += 1
        
        print(f"\nTOP DESTINATION IPs")
        for ip, count in dest_ips.most_common(5):
            location = ""
            if is_private_ip(ip):
                location = " (Local)"
            elif is_multicast(ip):
                location = " (Multicast)"
            print(f"  {ip:20} {count:3} connections{location}")
        
        print(f"\nTOP DESTINATION PORTS")
        for port, count in dest_ports.most_common(5):
            service, _ = identify_service(port)
            print(f"  {port:5} ({service:30}) {count:3} connections")
        
        # Bandwidth summary
        total_sent = sum(c['bytes_sent'] for c in connections)
        total_recv = sum(c['bytes_recv'] for c in connections)
        print(f"\nBANDWIDTH SUMMARY")
        print(f"  Total Sent:       {format_bytes(total_sent)}")
        print(f"  Total Received:   {format_bytes(total_recv)}")
        print(f"  Total Traffic:    {format_bytes(total_sent + total_recv)}")
        
        print("\n" + "━" * 70)
        
        # Security flags for this device
        if security['threats']['critical']:
            print(f"\nCRITICAL SECURITY FLAGS: IMMEDIATE ACTION REQUIRED")
            network_stats['critical_devices'].append((mac, hostname, security))
            
            for threat in security['threats']['critical']:
                if threat['type'] == 'malware_port':
                    print(f"  CRITICAL: Malware C2 Port {threat['port']} ({threat['service']})")
            
            if security['insecure_protocols'] > 0:
                print(f"  CRITICAL: Using insecure protocols (Telnet/FTP)")
            
            print(f"\n  RECOMMENDED ACTIONS:")
            print(f"    1. ISOLATE this device immediately")
            print(f"    2. Disconnect from network")
            print(f"    3. Scan for malware/rootkits")
            print(f"    4. Review all activity from this device")
            print(f"    5. Reset all passwords")
            
        elif security['threats']['warnings']:
            print(f"\nSECURITY FLAGS: REVIEW REQUIRED")
            network_stats['warning_devices'].append((mac, hostname, security))
            
            if security['p2p_connections'] > 0:
                print(f"  WARNING: P2P/BitTorrent: {security['p2p_connections']} connections")
            
            if security['port_scan_attempts'] > 0:
                print(f"  WARNING: Port scanning: {security['port_scan_attempts']} attempts")
            
            if security['high_dns_volume']:
                print(f"  WARNING: High DNS query volume (possible tunneling)")
            
            for threat in security['threats']['warnings']:
                if threat['type'] == 'outbound_rdp':
                    print(f"  WARNING: Outbound RDP to {threat['connection']['remote_ip']}")
                elif threat['type'] == 'smb_scan':
                    print(f"  WARNING: SMB scanning attempt")
            
            print(f"\n  RECOMMENDED ACTIONS:")
            print(f"    1. Review device activity")
            print(f"    2. Check authorized software")
            if security['p2p_connections'] > 0:
                print(f"    3. Review P2P usage policy")
            if security['port_scan_attempts'] > 0:
                print(f"    4. Investigate scanning activity")
        else:
            print(f"\nSECURITY FLAGS: None")
    
    # Network-wide summary
    print(f"\n\n{'=' * 70}")
    print("NETWORK-WIDE SECURITY SUMMARY")
    print("=" * 70)
    
    if network_stats['critical_devices']:
        print(f"\nCRITICAL ISSUES (Immediate Action Required)")
        for mac, hostname, security in network_stats['critical_devices']:
            print(f"  • {mac} ({hostname})")
            if security['malware_ports'] > 0:
                print(f"    - Malware C2 communication detected")
            if security['insecure_protocols'] > 0:
                print(f"    - Using insecure protocols")
    
    if network_stats['warning_devices']:
        print(f"\nWARNINGS (Review Required)")
        for mac, hostname, security in network_stats['warning_devices']:
            print(f"  • {mac} ({hostname})")
            if security['p2p_connections'] > 0:
                print(f"    - P2P/BitTorrent traffic")
            if security['port_scan_attempts'] > 0:
                print(f"    - Port scanning activity")
    
    if network_stats['suspicious_ports_network']:
        print(f"\nSUSPICIOUS PORT ACTIVITY DETECTED")
        for port, count in network_stats['suspicious_ports_network'].most_common(10):
            service, severity = SUSPICIOUS_PORTS.get(port, (f"Port {port}", None))
            icon = "CRITICAL" if severity == 'CRITICAL' else "WARNING"
            print(f"  Port {port:5}  {count:3} connections  {icon} {service}")
    
    # Protocol distribution
    print(f"\nNETWORK-WIDE PROTOCOL DISTRIBUTION")
    total_conns = sum(network_stats['protocol_dist'].values())
    for proto, count in network_stats['protocol_dist'].most_common():
        pct = (count / total_conns * 100) if total_conns > 0 else 0
        print(f"  {proto:10} {count:5} connections ({pct:.1f}%)")
    
    print(f"\nTOTAL STATISTICS")
    print(f"  Devices Analyzed:     {network_stats['total_devices']}")
    print(f"  Active Connections:   {network_stats['total_connections']}")
    print(f"  Critical Issues:      {len(network_stats['critical_devices'])}")
    print(f"  Warnings:             {len(network_stats['warning_devices'])}")
    
    print("\n" + "=" * 70)

def main():
    if len(sys.argv) < 2:
        print("Usage: plume_traffic_deep_dive.py <log_directory>")
        print("\nProvides detailed connection-by-connection analysis with security threat detection")
        sys.exit(1)
    
    log_dir = Path(sys.argv[1])
    
    if not log_dir.exists():
        print(f"ERROR: Directory {log_dir} not found")
        sys.exit(1)
    
    devices = parse_connections(log_dir)
    
    if not devices:
        print("No connection data found in logs")
        sys.exit(1)
    
    print_deep_dive(devices)

if __name__ == "__main__":
    main()
