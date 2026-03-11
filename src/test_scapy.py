#!/usr/bin/env python3
from scapy.all import *

def main():
    print("=" * 50)
    print("Network Protocol Analyzer - Scapy Test")
    print("=" * 50)
    
    # Test 1: Check Scapy version
    print(f"\n[1] Scapy version: {scapy.__version__}")
    
    # Test 2: Create a simple packet
    print("\n[2] Creating test packets...")
    ip_pkt = IP(dst="8.8.8.8")
    tcp_pkt = TCP(sport=12345, dport=80)
    udp_pkt = UDP(sport=12345, dport=53)
    icmp_pkt = ICMP()
    
    print(f"    IP Packet: {ip_pkt.summary()}")
    print(f"    TCP Packet: {tcp_pkt.summary()}")
    print(f"    UDP Packet: {udp_pkt.summary()}")
    print(f"    ICMP Packet: {icmp_pkt.summary()}")
    
    # Test 3: Combine layers
    print("\n[3] Building complete packets...")
    tcp_complete = ip_pkt/tcp_pkt
    udp_complete = ip_pkt/udp_pkt
    icmp_complete = ip_pkt/icmp_pkt
    
    print(f"    TCP Packet: {tcp_complete.summary()}")
    print(f"    UDP Packet: {udp_complete.summary()}")
    print(f"    ICMP Packet: {icmp_complete.summary()}")
    
    print("\n" + "=" * 50)
    print("✓ All tests passed! Scapy is working correctly.")
    print("=" * 50)

if __name__ == "__main__":
    main()
