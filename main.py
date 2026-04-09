#!/usr/bin/env python3
"""
PacketWatch - Network Packet Analyzer & Anomaly Detector
"""

import sys
from sniffer import start_sniffing
from config import THRESHOLD_PACKETS_PER_SECOND, SUSPICIOUS_PORTS

def main():
    print("=" * 60)
    print("🛡️  PacketWatch - Network Anomaly Detector Started")
    print("=" * 60)
    print(f"📊 Detection Settings:")
    print(f"   - Rate threshold: {THRESHOLD_PACKETS_PER_SECOND} packets/sec")
    print(f"   - Suspicious ports: {sorted(SUSPICIOUS_PORTS)}")
    print(f"\n🔍 Monitoring network traffic... (Press Ctrl+C to stop)")
    print("-" * 60)
    
    try:
        start_sniffing()
    except KeyboardInterrupt:
        print("\n\n" + "=" * 60)
        print("👋 PacketWatch stopped. Goodbye!")
        print("=" * 60)
        sys.exit(0)
    except PermissionError:
        print("\n❌ ERROR: Administrator/root privileges required!")
        print("   Please run as Administrator (Windows) or sudo (Linux/Mac)")
        sys.exit(1)
    except Exception as e:
        print(f"\n❌ Unexpected error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()