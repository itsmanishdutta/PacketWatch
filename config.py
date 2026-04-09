"""
Configuration settings for PacketWatch
"""

# Rate detection (packets per second)
THRESHOLD_PACKETS_PER_SECOND = 100  # Alert if >100 packets/sec from same IP
TIME_WINDOW_SECONDS = 1  # Time window for rate calculation

# Suspicious ports (commonly exploited)
SUSPICIOUS_PORTS = {
    21,    # FTP (often brute-forced)
    22,    # SSH (brute force)
    23,    # Telnet (insecure)
    25,    # SMTP (spam)
    135,   # RPC (EternalBlue)
    139,   # NetBIOS
    445,   # SMB (WannaCry, ransomware)
    1433,  # MSSQL (brute force)
    1434,  # MSSQL Monitor
    3306,  # MySQL (brute force)
    3389,  # RDP (BlueKeep, brute force)
    4444,  # Metasploit Meterpreter
    5432,  # PostgreSQL
    5900,  # VNC
    6379,  # Redis
    6667,  # IRC (botnets)
    8080,  # Proxy/Web (common attacks)
    27017, # MongoDB
}

# Packet capture settings
CAPTURE_COUNT = 0  # 0 = unlimited
CAPTURE_TIMEOUT = None  # None = no timeout
PACKET_FILTER = "ip"  # Capture only IP packets

# Display settings
SHOW_NORMAL_TRAFFIC = False  # Set True to show all packets
VERBOSE_ALERTS = True  # Show detailed alert information