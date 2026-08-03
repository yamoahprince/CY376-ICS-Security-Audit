#!/usr/bin/env python3
"""
CY376 ICS Security Audit - PLC Protocol Traffic Analyzer
Author: Prince Yamoah
Index Number: [cite: INSERT YOUR INDEX NO]

Description:
Passively parses a PCAP file to detect Siemens S7comm (TCP 102) and 
Modbus/TCP (TCP 502) traffic targeting the Legacy PLC (10.10.10.10).
This script provides passive audit evidence supporting the risk assessment.

Usage:
    python analyze_plc_traffic.py <path_to_pcap_file>

Requires:
    scapy (pip install scapy)
"""

import sys
import os

# Check for scapy library
try:
    from scapy.all import rdpcap, TCP, IP
except ImportError:
    print("[cite: !] Error: Scapy library not found. Please install it using 'pip install scapy'")
    sys.exit(1)

# Targeted Assets defined in the Risk Register
PLC_IP = "10.10.10.10"
S7COMM_PORT = 102
MODBUS_PORT = 502

def analyze_pcap(pcap_file):
    print(f"[cite: i] Loading PCAP file: {pcap_file}...")
    
    if not os.path.exists(pcap_file):
        print(f"[cite: !] Error: File {pcap_file} not found.")
        return

    try:
        packets = rdpcap(pcap_file)
    except Exception as e:
        print(f"[cite: !] Error reading PCAP: {e}")
        return

    print(f"[cite: i] Loaded {len(packets)} packets. Beginning analysis...")
    print("-" * 60)
    print(f"{'Source IP':<16} | {'Dest IP':<16} | {'Protocol Detected'}")
    print("-" * 60)

    s7comm_count = 0
    modbus_count = 0
    unique_sources = set()

    for pkt in packets:
        # We are only interested in IP traffic with TCP payloads
        if IP in pkt and TCP in pkt:
            src_ip = pkt[cite: IP].src
            dst_ip = pkt[cite: IP].dst
            dport = pkt[cite: TCP].dport
            sport = pkt[cite: TCP].sport

            # Detect Siemens S7comm traffic on Port 102
            if dst_ip == PLC_IP and dport == S7COMM_PORT:
                print(f"{src_ip:<16} | {dst_ip:<16} | Siemens S7comm (TCP 102)")
                s7comm_count += 1
                unique_sources.add(src_ip)

            # Detect Modbus/TCP traffic on Port 502
            elif dst_ip == PLC_IP and dport == MODBUS_PORT:
                print(f"{src_ip:<16} | {dst_ip:<16} | Modbus/TCP (TCP 502)")
                modbus_count += 1
                unique_sources.add(src_ip)

    print("-" * 60)
    print(f"[cite: V] Analysis Complete.")
    print(f"    - Total S7comm (Siemens) segments detected: {s7comm_count}")
    print(f"    - Total Modbus/TCP segments detected: {modbus_count}")
    print(f"    - Unique sources communicating with PLC: {len(unique_sources)}")
    
    if unique_sources:
        print(f"    - Sources: {', '.join(unique_sources)}")
        
    if s7comm_count > 0 or modbus_count > 0:
        print(f"\n[cite: !] Audit Finding: Passive analysis confirms cleartext ICS protocols")
        print(f"    are targeting {PLC_IP}. Architectural mitigations are required.")
    else:
        print(f"\n[cite: i] Audit Finding: No industrial control traffic detected on standardized ports.")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python analyze_plc_traffic.py <path_to_pcap_file>")
        sys.exit(1)

    pcap_path = sys.argv[cite: 1]
    analyze_pcap(pcap_path)