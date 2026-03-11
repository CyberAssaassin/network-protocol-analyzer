#!/usr/bin/env python3
"""
Simple Network Protocol Analyzer - Version 2
Enhanced packet sniffer with protocol identification and clean output
"""

from scapy.all import *
import sys
import signal
from datetime import datetime
from collections import Counter

# Global counters
packet_count = 0
protocol_counter = Counter()
capturing = True

# Color codes for terminal output (optional)
class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    END = '\033[0m'
    BOLD = '\033[1m'

def signal_handler(sig, frame):
    """Handle Ctrl+C gracefully and show statistics"""
    global capturing
    print(f"\n\n{Colors.BOLD}{Colors.HEADER}=== Capture Statistics ==={Colors.END}")
    print(f"Total packets captured: {packet_count}")
    print("\nProtocol breakdown:")
    for proto, count in protocol_counter.most_common():
        percentage = (count / packet_count * 100) if packet_count > 0 else 0
        print(f"  {proto}: {count} ({percentage:.1f}%)")
    print(f"\n{Colors.BOLD}Capture stopped. Goodbye!{Colors.END}")
    capturing = False
    sys.exit(0)

def identify_protocol(packet):
    """Identify the protocol of the packet"""
    if packet.haslayer(TCP):
        return "TCP"
    elif packet.haslayer(UDP):
        return "UDP"
    elif packet.haslayer(ICMP):
        return "ICMP"
    elif packet.haslayer(ARP):
        return "ARP"
    elif packet.haslayer(IP):
        return f"IP (proto: {packet[IP].proto})"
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
    
    # Extract IP information
    if packet.haslayer(IP):
        info['src_ip'] = packet[IP].src
        info['dst_ip'] = packet[IP].dst
        
        # Extract port information based on protocol
        if packet.haslayer(TCP):
            info['src_port'] = packet[TCP].sport
            info['dst_port'] = packet[TCP].dport
        elif packet.haslayer(UDP):
            info['src_port'] = packet[UDP].sport
            info['dst_port'] = packet[UDP].dport
    
    return info

def display_packet_info(info):
    """Display packet information in a clean format"""
    global packet_count, protocol_counter
    
    # Update counters
    packet_count += 1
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
    
    # Print packet header with number
    print(f"\n{Colors.BOLD}[#{packet_count}] {color}{info['protocol']}{Colors.END} Packet "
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
    
    # Print summary (optional, can be commented out if too verbose)
    # print(f"  {Colors.BOLD}Summary:{Colors.END} {info['summary']}")

def main():
    """Main function to start packet capture"""
    
    # Set up signal handler
    signal.signal(signal.SIGINT, signal_handler)
    
    print(f"{Colors.BOLD}{Colors.HEADER}")
    print("=" * 60)
    print("     SIMPLE NETWORK PROTOCOL ANALYZER - v2")
    print("=" * 60)
    print(f"{Colors.END}")
    print(f"{Colors.BOLD}Available network interfaces:{Colors.END}")
    
    # Show available interfaces
    interfaces = get_if_list()
    for i, iface in enumerate(interfaces, 1):
        print(f"  {i}. {iface}")
    
    # Ask user for interface (optional)
    print(f"\n{Colors.BOLD}Press Enter to capture on all interfaces, or enter interface name:{Colors.END}")
    user_input = input().strip()
    
    iface = user_input if user_input else None
    
    print(f"\n{Colors.GREEN}[*] Starting packet capture...{Colors.END}")
    if iface:
        print(f"{Colors.GREEN}[*] Interface: {iface}{Colors.END}")
    else:
        print(f"{Colors.GREEN}[*] Interface: All interfaces{Colors.END}")
    print(f"{Colors.GREEN}[*] Press Ctrl+C to stop and see statistics{Colors.END}\n")
    
    try:
        # Start sniffing with or without interface specification
        if iface:
            sniff(iface=iface, prn=lambda pkt: display_packet_info(extract_packet_info(pkt)), 
                  store=0)
        else:
            sniff(prn=lambda pkt: display_packet_info(extract_packet_info(pkt)), 
                  store=0)
        
    except PermissionError:
        print(f"\n{Colors.RED}[!] Permission denied! Run with sudo:{Colors.END}")
        print("    sudo python3 src/protocol_analyzer_v2.py")
        sys.exit(1)
    except Exception as e:
        print(f"\n{Colors.RED}[!] Error: {e}{Colors.END}")
        sys.exit(1)

if __name__ == "__main__":
    main()
