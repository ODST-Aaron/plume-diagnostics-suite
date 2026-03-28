#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Plume Traffic Analyzer
Analyzes network traffic patterns, bandwidth usage, and application behavior
for OpenSync/Plume gateways
"""

import re
import sys
import io
from pathlib import Path
from collections import defaultdict, Counter
from datetime import datetime

# Fix encoding for Windows
if sys.platform == 'win32':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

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

def parse_traffic_data(log_dir):
    """Parse network traffic and usage data from Plume logs"""
    
    traffic = {
        'devices': defaultdict(lambda: {
            'mac': '',
            'hostname': None,
            'ip_addresses': set(),
            'destination_ips': Counter(),
            'destination_ports': Counter(),
            'source_ports': Counter(),
            'total_bytes_tx': 0,
            'total_bytes_rx': 0,
            'total_packets_tx': 0,
            'total_packets_rx': 0,
            'dns_queries': [],
            'http_requests': [],
            'protocols': Counter(),
            'ports': Counter(),
            'destinations': Counter(),
            'flow_records': [],
            'dhcp_leases': [],
            'upnp_devices': [],
            'connection_times': []
        }),
        'network_totals': {
            'total_bytes': 0,
            'total_packets': 0,
            'unique_destinations': set(),
            'protocols_used': Counter(),
            'top_ports': Counter()
        },
        'time_analysis': {
            'peak_hours': Counter(),
            'daily_totals': defaultdict(int),
            'timezone': 'CT'  # Central Time - can be configured
        },
        'security_events': [],
        'qos_events': []
    }
    
    log_dir = Path(log_dir)
    hostnames = get_hostnames(log_dir)
    
    # Parse messages files for traffic events
    for messages_file in sorted(log_dir.glob('messages_*')):
        try:
            with open(messages_file, 'r', errors='ignore') as f:
                for line in f:
                    timestamp = line[:15] if len(line) > 15 else ''
                    
                    # Extract hour for peak analysis
                    if timestamp:
                        hour_match = re.search(r'\s(\d{2}):', timestamp)
                        if hour_match:
                            hour = int(hour_match.group(1))
                            traffic['time_analysis']['peak_hours'][hour] += 1
                    
                    # DNS Queries - indicate device activity and destinations
                    if 'DNS' in line and 'Query' in line:
                        # Extract MAC, domain, query type
                        dns_match = re.search(r'([0-9A-Fa-f:]{17}).*?query[:\s]+(\S+)', line, re.IGNORECASE)
                        if dns_match:
                            mac = dns_match.group(1).upper()
                            domain = dns_match.group(2)
                            
                            traffic['devices'][mac]['hostname'] = hostnames.get(mac, 'Unknown')
                            traffic['devices'][mac]['dns_queries'].append({
                                'timestamp': timestamp,
                                'domain': domain,
                                'line': line.strip()
                            })
                            traffic['network_totals']['unique_destinations'].add(domain)
                    
                    # HTTP Requests - web traffic tracking
                    if 'HTTP' in line and 'Request' in line:
                        http_match = re.search(r'([0-9A-Fa-f:]{17}).*?(http[s]?://\S+|Host:\s*\S+)', line, re.IGNORECASE)
                        if http_match:
                            mac = http_match.group(1).upper()
                            url = http_match.group(2)
                            
                            traffic['devices'][mac]['http_requests'].append({
                                'timestamp': timestamp,
                                'url': url,
                                'line': line.strip()
                            })
                    
                    # IP Flow data - bandwidth and protocol info
                    if 'IP/Flows' in line or 'flow' in line.lower():
                        # Extract any MAC addresses
                        macs = re.findall(r'([0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2})', line)
                        
                        # Extract destination IPs and ports
                        dest_ips = re.findall(r'dst[:\s]+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', line, re.IGNORECASE)
                        src_ips = re.findall(r'src[:\s]+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', line, re.IGNORECASE)
                        dest_ports = re.findall(r'dport[:\s]+(\d+)', line, re.IGNORECASE)
                        src_ports = re.findall(r'sport[:\s]+(\d+)', line, re.IGNORECASE)
                        
                        # Extract bytes if present
                        bytes_match = re.search(r'(\d+)\s*bytes', line, re.IGNORECASE)
                        if bytes_match:
                            bytes_count = int(bytes_match.group(1))
                            traffic['network_totals']['total_bytes'] += bytes_count
                            
                            for mac in macs:
                                mac = mac.upper()
                                traffic['devices'][mac]['total_bytes_tx'] += bytes_count
                                
                                # Track destination IPs and ports
                                for ip in dest_ips:
                                    traffic['devices'][mac]['destination_ips'][ip] += 1
                                for port in dest_ports:
                                    traffic['devices'][mac]['destination_ports'][int(port)] += 1
                                    traffic['network_totals']['top_ports'][int(port)] += 1
                                for port in src_ports:
                                    traffic['devices'][mac]['source_ports'][int(port)] += 1
                        
                        # Extract protocol info
                        protocol_match = re.search(r'protocol[:\s]+(\w+)', line, re.IGNORECASE)
                        if protocol_match:
                            protocol = protocol_match.group(1).upper()
                            traffic['network_totals']['protocols_used'][protocol] += 1
                            for mac in macs:
                                mac = mac.upper()
                                traffic['devices'][mac]['protocols'][protocol] += 1
                        
                        # Store flow record
                        for mac in macs:
                            mac = mac.upper()
                            traffic['devices'][mac]['flow_records'].append({
                                'timestamp': timestamp,
                                'line': line.strip()
                            })
                    
                    # DHCP assignments - track IP addresses
                    if 'DHCP' in line and ('ACK' in line or 'OFFER' in line):
                        dhcp_match = re.search(r'([0-9A-Fa-f:]{17}).*?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', line)
                        if dhcp_match:
                            mac = dhcp_match.group(1).upper()
                            ip = dhcp_match.group(2)
                            
                            traffic['devices'][mac]['ip_addresses'].add(ip)
                            traffic['devices'][mac]['dhcp_leases'].append({
                                'timestamp': timestamp,
                                'ip': ip,
                                'line': line.strip()
                            })
                    
                    # UPnP Device discovery - identify smart devices
                    if 'UPnP' in line or 'SSDP' in line:
                        upnp_match = re.search(r'([0-9A-Fa-f:]{17})', line)
                        if upnp_match:
                            mac = upnp_match.group(1).upper()
                            traffic['devices'][mac]['upnp_devices'].append({
                                'timestamp': timestamp,
                                'line': line.strip()
                            })
                    
                    # QoS events - bandwidth shaping
                    if 'QoS' in line or 'bandwidth' in line.lower():
                        traffic['qos_events'].append({
                            'timestamp': timestamp,
                            'line': line.strip()
                        })
                    
                    # Security events - blocked traffic, intrusions
                    if any(x in line for x in ['BLOCK', 'DROP', 'REJECT', 'intrusion', 'malicious']):
                        traffic['security_events'].append({
                            'timestamp': timestamp,
                            'line': line.strip()
                        })
        except:
            pass
    
    # Parse conntrack for active connections with IP/port data
    conntrack_file = log_dir / 'conntrack_-L'
    dhcp_leases_file = log_dir / '_tmp_dhcp.leases'
    ip_to_mac = {}  # Map IPs to MACs via DHCP
    
    # First build IP to MAC mapping from DHCP leases
    if dhcp_leases_file.exists():
        try:
            with open(dhcp_leases_file, 'r') as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 3:
                        ip = parts[2]
                        mac = parts[1].upper()
                        ip_to_mac[ip] = mac
        except:
            pass
    
    # Parse conntrack connections
    if conntrack_file.exists():
        try:
            with open(conntrack_file, 'r') as f:
                for line in f:
                    # Parse: protocol, src IP, dst IP, sport, dport, bytes, packets
                    # Example: tcp src=192.168.40.188 dst=3.17.233.126 sport=38956 dport=443 packets=3998 bytes=4719864
                    
                    proto_match = re.match(r'(\w+)\s+', line)
                    protocol = proto_match.group(1).upper() if proto_match else 'UNKNOWN'
                    
                    src_ip_match = re.search(r'src=(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', line)
                    dst_ip_match = re.search(r'dst=(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', line)
                    sport_match = re.search(r'sport=(\d+)', line)
                    dport_match = re.search(r'dport=(\d+)', line)
                    bytes_match = re.search(r'bytes=(\d+)', line)
                    packets_match = re.search(r'packets=(\d+)', line)
                    
                    if src_ip_match and dst_ip_match:
                        src_ip = src_ip_match.group(1)
                        dst_ip = dst_ip_match.group(1)
                        sport = int(sport_match.group(1)) if sport_match else 0
                        dport = int(dport_match.group(1)) if dport_match else 0
                        bytes_count = int(bytes_match.group(1)) if bytes_match else 0
                        packets_count = int(packets_match.group(1)) if packets_match else 0
                        
                        # Find MAC for source IP (local client)
                        if src_ip in ip_to_mac and src_ip.startswith('192.168.'):
                            mac = ip_to_mac[src_ip]
                            traffic['devices'][mac]['destination_ips'][dst_ip] += 1
                            if dport:
                                traffic['devices'][mac]['destination_ports'][dport] += 1
                                traffic['network_totals']['top_ports'][dport] += 1
                            if sport:
                                traffic['devices'][mac]['source_ports'][sport] += 1
                            traffic['devices'][mac]['protocols'][protocol] += 1
                            traffic['devices'][mac]['total_bytes_tx'] += bytes_count
                            traffic['devices'][mac]['total_packets_tx'] += packets_count
        except Exception as e:
            pass
    
    # Parse netstat for listening ports/services
    for stats_file in log_dir.glob('_proc_net_dev'):
        try:
            with open(stats_file, 'r') as f:
                for line in f:
                    # Parse interface stats (format: interface: rx_bytes rx_packets ... tx_bytes tx_packets)
                    if ':' in line and not line.startswith('Inter'):
                        parts = line.split()
                        if len(parts) >= 10:
                            interface = parts[0].rstrip(':')
                            rx_bytes = int(parts[1])
                            rx_packets = int(parts[2])
                            tx_bytes = int(parts[9])
                            tx_packets = int(parts[10])
                            
                            traffic['network_totals']['total_bytes'] += rx_bytes + tx_bytes
                            traffic['network_totals']['total_packets'] += rx_packets + tx_packets
        except:
            pass
    
    # Enrich with hostnames
    for mac, data in traffic['devices'].items():
        if not data['hostname']:
            data['hostname'] = hostnames.get(mac, 'Hostname Unknown')
        data['mac'] = mac
    
    return traffic

def format_bytes(bytes_count):
    """Format bytes into human-readable format"""
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if bytes_count < 1024.0:
            return f"{bytes_count:.2f} {unit}"
        bytes_count /= 1024.0
    return f"{bytes_count:.2f} PB"

def print_traffic_summary(traffic):
    """Print formatted traffic analysis"""
    
    print("=" * 70)
    print("PLUME NETWORK TRAFFIC ANALYZER")
    print("=" * 70)
    
    # Network-wide summary
    print("\n--- NETWORK-WIDE SUMMARY ---")
    print(f"Total Data Transferred:   {format_bytes(traffic['network_totals']['total_bytes'])}")
    print(f"Total Packets:            {traffic['network_totals']['total_packets']:,}")
    print(f"Unique Devices:           {len(traffic['devices'])}")
    print(f"Unique Destinations:      {len(traffic['network_totals']['unique_destinations'])}")
    
    # Top protocols
    if traffic['network_totals']['protocols_used']:
        print("\nTop Protocols:")
        for protocol, count in traffic['network_totals']['protocols_used'].most_common(5):
            print(f"  {protocol:15} {count:,} flows")
    
    # Peak usage times
    if traffic['time_analysis']['peak_hours']:
        tz = traffic['time_analysis']['timezone']
        print(f"\n--- PEAK USAGE HOURS ({tz}) ---")
        sorted_hours = sorted(traffic['time_analysis']['peak_hours'].items(), 
                             key=lambda x: x[1], reverse=True)
        for hour, count in sorted_hours[:10]:
            bar = '#' * min(50, count // 10)
            print(f"  {hour:02d}:00 - {hour:02d}:59 {tz}  {bar} ({count:,} events)")
    
    # Per-device statistics
    print("\n--- TOP DEVICES BY ACTIVITY ---")
    
    # Sort devices by DNS queries (good indicator of activity)
    devices_by_activity = sorted(
        [(mac, data) for mac, data in traffic['devices'].items()],
        key=lambda x: len(x[1]['dns_queries']) + len(x[1]['http_requests']),
        reverse=True
    )
    
    for i, (mac, data) in enumerate(devices_by_activity[:20], 1):
        hostname = data['hostname'] or 'Unknown'
        total_traffic = data['total_bytes_tx'] + data['total_bytes_rx']
        
        print(f"\n{i}. {mac} ({hostname})")
        
        if data['ip_addresses']:
            print(f"   IP Address(es): {', '.join(sorted(data['ip_addresses']))}")
        
        if total_traffic > 0:
            print(f"   Total Traffic:  {format_bytes(total_traffic)}")
        
        print(f"   DNS Queries:    {len(data['dns_queries']):,}")
        print(f"   HTTP Requests:  {len(data['http_requests']):,}")
        print(f"   Flow Records:   {len(data['flow_records']):,}")
        
        # Top protocols for this device
        if data['protocols']:
            top_protocols = data['protocols'].most_common(3)
            proto_str = ', '.join([f"{p}({c})" for p, c in top_protocols])
            print(f"   Top Protocols:  {proto_str}")
        
        # Destination IPs
        if data['destination_ips']:
            top_dest_ips = data['destination_ips'].most_common(5)
            print(f"   Top Dest IPs:   {', '.join([f'{ip}({c})' for ip, c in top_dest_ips])}")
        
        # Destination Ports
        if data['destination_ports']:
            top_dest_ports = data['destination_ports'].most_common(5)
            print(f"   Top Dest Ports: {', '.join([f'{port}({c})' for port, c in top_dest_ports])}")
        
        # Source Ports
        if data['source_ports']:
            top_src_ports = data['source_ports'].most_common(5)
            print(f"   Top Src Ports:  {', '.join([f'{port}({c})' for port, c in top_src_ports])}")
        
        # Top DNS queries
        if data['dns_queries']:
            domains = [q['domain'] for q in data['dns_queries']]
            domain_counts = Counter(domains)
            top_domains = domain_counts.most_common(3)
            print(f"   Top Domains:    {', '.join([d for d, c in top_domains])}")
    
    # DNS Analysis
    all_dns_queries = []
    for mac, data in traffic['devices'].items():
        all_dns_queries.extend(data['dns_queries'])
    
    all_domains = []
    if all_dns_queries:
        print("\n--- TOP ACCESSED DOMAINS (Network-Wide) ---")
        all_domains = [q['domain'] for q in all_dns_queries]
        domain_counts = Counter(all_domains)
        
        for i, (domain, count) in enumerate(domain_counts.most_common(20), 1):
            print(f"{i:2d}. {domain:50} {count:5,} queries")
    else:
        print("\n--- TOP ACCESSED DOMAINS (Network-Wide) ---")
        print("  No DNS query data available in logs")
    
    # Application/Service Detection
    print("\n--- DETECTED SERVICES & APPLICATIONS ---")
    
    # Well-known port to service mapping
    port_services = {
        80: 'HTTP (Web)',
        443: 'HTTPS (Secure Web)',
        53: 'DNS',
        22: 'SSH',
        25: 'SMTP (Email)',
        110: 'POP3 (Email)',
        143: 'IMAP (Email)',
        993: 'IMAPS (Secure Email)',
        995: 'POP3S (Secure Email)',
        3389: 'RDP (Remote Desktop)',
        5223: 'Apple Push (iMessage/FaceTime)',
        5228: 'Google Push (Android)',
        1935: 'RTMP (Streaming)',
        554: 'RTSP (Streaming)',
        8080: 'HTTP Proxy',
        3478: 'STUN (VoIP/Video)',
        5060: 'SIP (VoIP)',
        27015: 'Steam Gaming',
        3074: 'Xbox Live',
        3075: 'Xbox Live',
        3544: 'Xbox Live',
        3659: 'Apple HomeKit',
        2350: 'Roku',
        8008: 'Chromecast',
        8009: 'Chromecast',
        1900: 'UPnP/SSDP (Smart Home)',
        5353: 'mDNS (Device Discovery)',
    }
    
    # Analyze port usage across all devices
    service_usage = Counter()
    for mac, data in traffic['devices'].items():
        for port, count in data['destination_ports'].items():
            if port in port_services:
                service_usage[port_services[port]] += count
            elif 6881 <= port <= 6889 or port == 51413:
                service_usage['BitTorrent'] += count
    
    # Cloud provider detection by IP
    cloud_providers = Counter()
    aws_prefixes = ['3.', '13.', '18.', '34.', '35.', '52.', '54.', '100.24.', '44.', '98.', '16.']
    google_prefixes = ['34.', '35.', '216.239.']
    
    for mac, data in traffic['devices'].items():
        for ip, count in data['destination_ips'].items():
            if any(ip.startswith(p) for p in aws_prefixes):
                cloud_providers['AWS'] += count
            if any(ip.startswith(p) for p in google_prefixes):
                cloud_providers['Google Cloud'] += count
    
    if service_usage:
        print("\nBy Service/Protocol:")
        for service, count in sorted(service_usage.items(), key=lambda x: x[1], reverse=True)[:15]:
            print(f"  {service:30} {count:6,} connections")
    
    if cloud_providers:
        print("\nCloud Provider Usage:")
        for provider, count in sorted(cloud_providers.items(), key=lambda x: x[1], reverse=True):
            print(f"  {provider:30} {count:6,} connections")
    
    # DNS-based detection (if available)
    if all_dns_queries:
        service_indicators = {
            'Streaming': ['netflix', 'hulu', 'disney', 'youtube', 'twitch'],
            'Gaming': ['xbox', 'playstation', 'steam', 'epic'],
            'Social': ['facebook', 'instagram', 'twitter', 'tiktok'],
            'Video Conf': ['zoom', 'teams', 'webex', 'meet.google']
        }
        detected = defaultdict(int)
        for domain in all_domains:
            domain_lower = domain.lower()
            for service, keywords in service_indicators.items():
                if any(kw in domain_lower for kw in keywords):
                    detected[service] += 1
        if detected:
            print("\nBy DNS Queries:")
            for service, count in sorted(detected.items(), key=lambda x: x[1], reverse=True):
                print(f"  {service:30} {count:6,} queries")
    
    if not service_usage and not cloud_providers:
        print("  Using port numbers for service identification")
    
    # Security events
    if traffic['security_events']:
        print(f"\n--- SECURITY EVENTS ---")
        print(f"Total blocked/dropped events: {len(traffic['security_events'])}")
        print("\nRecent security events (last 10):")
        for event in traffic['security_events'][-10:]:
            print(f"  {event['timestamp']}: {event['line'][:100]}")
    
    # QoS events
    if traffic['qos_events']:
        print(f"\n--- QoS/BANDWIDTH MANAGEMENT ---")
        print(f"Total QoS events: {len(traffic['qos_events'])}")
        print("\nRecent QoS events (last 5):")
        for event in traffic['qos_events'][-5:]:
            print(f"  {event['timestamp']}: {event['line'][:100]}")
    
    # Recommendations
    print(f"\n--- TRAFFIC ANALYSIS RECOMMENDATIONS ---")
    issues_found = False
    
    # Check for bandwidth hogs
    heavy_users = [(mac, data) for mac, data in traffic['devices'].items() 
                   if len(data['dns_queries']) > 500 or len(data['http_requests']) > 200]
    if heavy_users:
        issues_found = True
        print(f"  WARNING: {len(heavy_users)} high-traffic device(s) detected:")
        for mac, data in heavy_users[:5]:
            hostname = data['hostname'] or 'Unknown'
            print(f"    - {mac} ({hostname})")
            print(f"      DNS: {len(data['dns_queries'])}, HTTP: {len(data['http_requests'])}")
        print("    Action: Monitor for excessive bandwidth consumption")
        print("    Action: Consider QoS policies if impacting other users")
    
    # Check for gaming traffic
    if all_domains:
        gaming_domains = [d for d in all_domains if any(kw in d.lower() for kw in ['xbox', 'playstation', 'steam', 'epic'])]
        if len(gaming_domains) > 100:
            issues_found = True
            print(f"  INFO: Gaming traffic detected ({len(gaming_domains)} queries)")
            print("    Action: Ensure QoS is configured for low latency")
            print("    Action: Consider dedicating bandwidth for gaming devices")
    
    # Check for streaming
    if all_domains:
        streaming_domains = [d for d in all_domains if any(kw in d.lower() for kw in ['netflix', 'youtube', 'hulu', 'disney'])]
        if len(streaming_domains) > 200:
            issues_found = True
            print(f"  INFO: Heavy streaming usage detected ({len(streaming_domains)} queries)")
            print("    Action: Ensure sufficient bandwidth for video quality")
            print("    Action: Consider upgrading internet plan if buffering occurs")
    
    # Check for smart home devices
    smart_devices = [mac for mac, data in traffic['devices'].items() if data['upnp_devices']]
    if len(smart_devices) > 10:
        issues_found = True
        print(f"  INFO: {len(smart_devices)} smart home/IoT devices detected")
        print("    Action: Consider isolating IoT devices on separate VLAN")
        print("    Action: Monitor for unusual traffic patterns (security)")
    
    # Check for security concerns
    if len(traffic['security_events']) > 50:
        issues_found = True
        print(f"  WARNING: {len(traffic['security_events'])} security events detected")
        print("    Action: Review security events above for patterns")
        print("    Action: Check for compromised devices or malware")
    
    # Check for excessive DNS queries from single device
    for mac, data in traffic['devices'].items():
        if len(data['dns_queries']) > 1000:
            issues_found = True
            hostname = data['hostname'] or 'Unknown'
            print(f"  WARNING: Excessive DNS queries from {mac} ({hostname})")
            print(f"    {len(data['dns_queries'])} queries detected")
            print("    Action: May indicate malware, DNS tunneling, or misconfiguration")
            break  # Only show one example
    
    if not issues_found:
        print("  OK: No major traffic anomalies detected")
        print("    Network usage appears normal and balanced")
    
    print("\n" + "=" * 70)

def main():
    if len(sys.argv) < 2:
        print("Usage: plume_traffic_analyzer.py <log_directory>")
        print("\nAnalyzes network traffic patterns, bandwidth usage, and application behavior")
        print("for all devices connected to Plume/OpenSync gateways.")
        sys.exit(1)
    
    log_dir = sys.argv[1]
    traffic = parse_traffic_data(Path(log_dir))
    print_traffic_summary(traffic)

if __name__ == "__main__":
    main()
