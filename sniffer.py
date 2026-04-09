"""
Packet capture module using scapy
"""

from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime
from analyzer import analyze_packet
from config import CAPTURE_COUNT, CAPTURE_TIMEOUT, PACKET_FILTER

def process_packet(packet):
    """Process each captured packet"""
    timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    
    # Check if packet has IP layer
    if IP in packet:
        ip_layer = packet[IP]
        
        # Extract basic info
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        protocol = ip_layer.proto
        
        # Map protocol number to name
        protocol_name = {
            1: "ICMP",
            6: "TCP",
            17: "UDP"
        }.get(protocol, f"Unknown({protocol})")
        
        # Extract ports for TCP/UDP
        src_port = None
        dst_port = None
        
        if TCP in packet:
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
        elif UDP in packet:
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
        
        # Analyze packet for anomalies
        analyze_packet(src_ip, dst_ip, protocol_name, src_port, dst_port, timestamp, packet)
        
    else:
        # Non-IP packet (ARP, etc.)
        if not PACKET_FILTER:  # Only if not filtering
            print(f"[{timestamp}] Non-IP packet: {packet.summary()}")

def start_sniffing():
    """Start packet capture"""
    try:
        sniff(
            filter=PACKET_FILTER,
            prn=process_packet,
            store=False,  # Don't store packets in memory
            count=CAPTURE_COUNT,
            timeout=CAPTURE_TIMEOUT
        )
    except Exception as e:
        raise e