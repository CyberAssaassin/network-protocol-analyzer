#!/usr/bin/env python3
"""
Simple Network Protocol Analyzer - Version 3 (Fixed)
With filtering capabilities
"""

from scapy.all import *
import sys
import signal
from datetime import datetime
from collections import Counter

# Global variables
packet_count = 0
filtered_count = 0
protocol_counter = Counter()
capturing = True

# Filter settings
filters = {
    'protocol': None,    # 'TCP', 'UDP', 'ICMP', etc.
    'src_ip': None,      # Source IP filter
    'dst_ip': None,      # Destination IP filter
    'src_port': None,    # Source port filter
    'dst_port': None,    # Destination port filter
    'host': None         # Host IP (either source or destination)
}

# Color codes
class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    CYAN = '\033[96m'
    END = '\033[0m'
    BOLD = '\033[1m'

def signal_handler(sig, frame):
    """Handle Ctrl+C gracefully"""
    global capturing
    print(f"\n\n{Colors.BOLD}{Colors.HEADER}=== Capture Statistics ==={Colors.END}")
    print(f"Total packets captured: {packet_count}")
    print(f"Packets matching filters: {filtered_count}")
    if packet_count > 0:
        print(f"Filter efficiency: {(filtered_count/packet_count*100):.1f}%")
    print("\nProtocol breakdown (filtered packets):")
    for proto, count in protocol_counter.most_common():
        percentage = (count / filtered_count * 100) if filtered_count > 0 else 0
        print(f"  {proto}: {count} ({percentage:.1f}%)")
    print(f"\n{Colors.BOLD}Capture stopped. Goodbye!{Colors.END}")
    capturing = False
    sys.exit(0)

def apply_filters(info):
    """Check if packet matches all active filters"""
    
    # Protocol filter
    if filters['protocol'] and info['protocol'] != filters['protocol']:
        return False
    
    # Source IP filter
    if filters['src_ip'] and info['src_ip'] != filters['src_ip']:
        return False
    
    # Destination IP filter
    if filters['dst_ip'] and info['dst_ip'] != filters['dst_ip']:
        return False
    
    # Host filter (either source or destination)
    if filters['host']:
        if info['src_ip'] != filters['host'] and info['dst_ip'] != filters['host']:
            return False
    
    # Source port filter
    if filters['src_port'] and info['src_port'] != filters['src_port']:
        return False
    
    # Destination port filter
    if filters['dst_port'] and info['dst_port'] != filters['dst_port']:
        return False
    
    return True

def identify_protocol(packet):
    """Identify the protocol of the packet"""
    # Fix: Use packet.haslayer() method, not module-level haslayer
    if packet.haslayer(TCP):
        return "TCP"
    elif packet.haslayer(UDP):
        return "UDP"
    elif packet.haslayer(ICMP):
        return "ICMP"
    elif packet.haslayer(ARP):
        return "ARP"
    elif packet.haslayer(IP):
        return f"IP-{packet[IP].proto}"
    else:
        return "Other"

def extract_packet_info(packet):
    """Extract relevant information from the packet"""
    info = {
        'timestamp': datetime.now().strftime('%H:%M:%S.%f')[:-3],
        'protocol': identify_protocol(packet),
        'src_ip': None,
        'dst_ip': None,
        'src_port': None,
        'dst_port': None,
        'size': len(packet),
        'summary': packet.summary()
    }
    
    if packet.haslayer(IP):
        info['src_ip'] = packet[IP].src
        info['dst_ip'] = packet[IP].dst
        
        if packet.haslayer(TCP):
            info['src_port'] = packet[TCP].sport
            info['dst_port'] = packet[TCP].dport
        elif packet.haslayer(UDP):
            info['src_port'] = packet[UDP].sport
            info['dst_port'] = packet[UDP].dport
    
    return info

def display_packet_info(info):
    """Display packet information in a clean format"""
    global packet_count, filtered_count, protocol_counter
    
    packet_count += 1
    
    # Only display and count if it passes filters
    if apply_filters(info):
        filtered_count += 1
        protocol_counter[info['protocol']] += 1
        
        # Color coding based on protocol
        if info['protocol'] == 'TCP':
            color = Colors.GREEN
        elif info['protocol'] == 'UDP':
            color = Colors.BLUE
        elif info['protocol'] == 'ICMP':
            color = Colors.YELLOW
        else:
            color = Colors.END
        
        # Print packet header
        print(f"\n{Colors.BOLD}[#{filtered_count}] {color}{info['protocol']}{Colors.END} Packet "
              f"| Size: {info['size']} bytes "
              f"| Time: {info['timestamp']}")
        
        print(f"{'─' * 60}")
        
        # Print IP information
        if info['src_ip'] and info['dst_ip']:
            print(f"  {Colors.BOLD}From:{Colors.END} {info['src_ip']}")
            print(f"  {Colors.BOLD}To:{Colors.END}   {info['dst_ip']}")
        
        # Print port information for TCP/UDP
        if info['src_port'] and info['dst_port']:
            print(f"  {Colors.BOLD}Ports:{Colors.END} {info['src_port']} → {info['dst_port']}")

def configure_filters():
    """Interactive filter configuration"""
    print(f"\n{Colors.BOLD}{Colors.CYAN}=== Filter Configuration ==={Colors.END}")
    print("Leave blank to disable any filter")
    
    # Protocol filter
    print(f"\n{Colors.BOLD}Protocol filter (TCP/UDP/ICMP/ARP):{Colors.END}")
    proto = input().strip().upper()
    if proto in ['TCP', 'UDP', 'ICMP', 'ARP']:
        filters['protocol'] = proto
        print(f"  {Colors.GREEN}✓{Colors.END} Filtering for {proto} packets")
    
    # Host filter
    print(f"\n{Colors.BOLD}Host IP filter (show packets to/from this IP):{Colors.END}")
    host = input().strip()
    if host:
        filters['host'] = host
        print(f"  {Colors.GREEN}✓{Colors.END} Filtering for host: {host}")
    
    # Source IP
    print(f"\n{Colors.BOLD}Source IP filter:{Colors.END}")
    src_ip = input().strip()
    if src_ip:
        filters['src_ip'] = src_ip
        print(f"  {Colors.GREEN}✓{Colors.END} Filtering for source IP: {src_ip}")
    
    # Destination IP
    print(f"\n{Colors.BOLD}Destination IP filter:{Colors.END}")
    dst_ip = input().strip()
    if dst_ip:
        filters['dst_ip'] = dst_ip
        print(f"  {Colors.GREEN}✓{Colors.END} Filtering for destination IP: {dst_ip}")
    
    # Source port
    print(f"\n{Colors.BOLD}Source port filter (for TCP/UDP):{Colors.END}")
    try:
        src_port = input().strip()
        if src_port:
            filters['src_port'] = int(src_port)
            print(f"  {Colors.GREEN}✓{Colors.END} Filtering for source port: {src_port}")
    except ValueError:
        print(f"  {Colors.RED}✗ Invalid port, ignoring{Colors.END}")
    
    # Destination port
    print(f"\n{Colors.BOLD}Destination port filter (for TCP/UDP):{Colors.END}")
    try:
        dst_port = input().strip()
        if dst_port:
            filters['dst_port'] = int(dst_port)
            print(f"  {Colors.GREEN}✓{Colors.END} Filtering for destination port: {dst_port}")
    except ValueError:
        print(f"  {Colors.RED}✗ Invalid port, ignoring{Colors.END}")
    
    # Show active filters
    print(f"\n{Colors.BOLD}{Colors.CYAN}Active Filters:{Colors.END}")
    active_filters = {k: v for k, v in filters.items() if v is not None}
    if active_filters:
        for k, v in active_filters.items():
            print(f"  {k}: {v}")
    else:
        print("  No filters active - capturing all packets")
    
    input(f"\n{Colors.BOLD}Press Enter to start capture...{Colors.END}")

def main():
    """Main function"""
    
    signal.signal(signal.SIGINT, signal_handler)
    
    print(f"{Colors.BOLD}{Colors.HEADER}")
    print("=" * 60)
    print("     SIMPLE NETWORK PROTOCOL ANALYZER - v3")
    print("          with Filtering Capabilities")
    print("=" * 60)
    print(f"{Colors.END}")
    
    # Configure filters
    configure_filters()
    
    # Show available interfaces
    print(f"\n{Colors.BOLD}Available network interfaces:{Colors.END}")
    interfaces = get_if_list()
    for i, iface in enumerate(interfaces, 1):
        print(f"  {i}. {iface}")
    
    # Interface selection
    print(f"\n{Colors.BOLD}Enter interface name (or press Enter for all):{Colors.END}")
    iface = input().strip() or None
    
    print(f"\n{Colors.GREEN}[*] Starting packet capture...{Colors.END}")
    if iface:
        print(f"{Colors.GREEN}[*] Interface: {iface}{Colors.END}")
    print(f"{Colors.GREEN}[*] Press Ctrl+C to stop and see statistics{Colors.END}\n")
    
    try:
        if iface:
            sniff(iface=iface, prn=lambda pkt: display_packet_info(extract_packet_info(pkt)), 
                  store=0)
        else:
            sniff(prn=lambda pkt: display_packet_info(extract_packet_info(pkt)), 
                  store=0)
        
    except PermissionError:
        print(f"\n{Colors.RED}[!] Permission denied! Run with sudo:{Colors.END}")
        sys.exit(1)
    except Exception as e:
        print(f"\n{Colors.RED}[!] Error: {e}{Colors.END}")
        sys.exit(1)

if __name__ == "__main__":
    main()
