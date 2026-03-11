#!/usr/bin/env python3
"""
Simple Network Protocol Analyzer - Version 1
Basic packet sniffer that captures and displays packet information
"""

from scapy.all import *
import sys
import signal

# Global flag to control packet capture
capturing = True

def signal_handler(sig, frame):
    """Handle Ctrl+C gracefully"""
    global capturing
    print("\n\n[!] Stopping packet capture...")
    capturing = False
    sys.exit(0)

def packet_callback(packet):
    """Callback function called for each captured packet"""
    print("\n" + "="*60)
    print("Packet Captured!")
    print("="*60)
    
    # Show packet summary
    print(f"Summary: {packet.summary()}")
    
    # Show packet layers
    print(f"Layers: {packet.layers()}")
    
    # Show raw packet details
    print("\nPacket Details:")
    packet.show()

def main():
    """Main function to start packet capture"""
    
    # Set up signal handler for Ctrl+C
    signal.signal(signal.SIGINT, signal_handler)
    
    print("="*60)
    print("SIMPLE NETWORK PROTOCOL ANALYZER - v1")
    print("="*60)
    print("\n[*] Starting packet capture...")
    print("[*] Press Ctrl+C to stop capturing\n")
    
    try:
        # Start sniffing packets
        # count=0 means capture indefinitely
        # prn is the callback function for each packet
        # store=0 means don't store packets in memory
        sniff(prn=packet_callback, count=0, store=0)
        
    except PermissionError:
        print("\n[!] Permission denied! Run with sudo:")
        print("    sudo python3 src/sniffer_v1.py")
        sys.exit(1)
    except Exception as e:
        print(f"\n[!] Error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
