from scapy.all import sniff, TCP, IP
from collections import Counter
import time

# Define the threshold for detecting a SYN flood.
SYN_THRESHOLD = 20
PACKET_BATCH_SIZE = 100

# This list will store the source IPs of sniffed SYN packets.
syn_packet_ips = []

def process_packet(packet):
    """
    This function is called for each packet sniffed by Scapy.
    """
    if IP in packet and TCP in packet:
        if packet[TCP].flags == 'S':
            source_ip = packet[IP].src
            syn_packet_ips.append(source_ip)

def detect_syn_flood():
    """
    Analyzes the collected SYN packet IPs to see if a flood is occurring.
    """
    print("\n--- Analyzing Packet Batch ---")
    ip_counter = Counter(syn_packet_ips)
    print(f"[*] Batch Report: {dict(ip_counter)}") 
    for ip, count in ip_counter.items():
        if count > SYN_THRESHOLD:
            print(f"🚨 ALERT: SYN Flood Attack Detected! 🚨")
            print(f"Source IP: {ip}, SYN Count: {count}")
    syn_packet_ips.clear()

# --- Main Execution ---
if __name__ == "__main__":
    print("Starting network sniffer... Press Ctrl+C to stop.")
    try:
        while True:
            # MODIFIED LINE: Explicitly listen on the loopback interface
            sniff(iface="lo", prn=process_packet, count=PACKET_BATCH_SIZE)
            detect_syn_flood()
    # CORRECTED INDENTATION for the following lines
    except PermissionError:
        print("\nError: Please run this script with sudo privileges.")
    except KeyboardInterrupt:
        print("\nSniffer stopped by user.")
