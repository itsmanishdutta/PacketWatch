#!/bin/bash
echo "================================"
echo "  PacketWatch Launcher"
echo "================================"
echo ""

# Check if running as root
if [ "$EUID" -ne 0 ]; then 
    echo "⚠️  Requesting root privileges (required for packet capture)..."
    sudo python3 main.py
else
    python3 main.py
fi