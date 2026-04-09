"""
Anomaly detection module
"""

from collections import defaultdict, deque
import time
from config import THRESHOLD_PACKETS_PER_SECOND, TIME_WINDOW_SECONDS, SUSPICIOUS_PORTS, VERBOSE_ALERTS
from alert import raise_alert

# Store packet history for rate detection
packet_history = defaultdict(lambda: deque(maxlen=1000))  # Store timestamps per source IP
last_alert_time = defaultdict(float)  # Prevent alert spam
ALERT_COOLDOWN = 5  # Seconds between same alerts

def check_rate_attack(src_ip, current_time):
    """Check if source IP is sending too many packets"""
    # Add current timestamp to history
    packet_history[src_ip].append(current_time)
    
    # Calculate packets in time window
    cutoff_time = current_time - TIME_WINDOW_SECONDS
    recent_packets = sum(1 for t in packet_history[src_ip] if t > cutoff_time)
    
    # Check if exceeding threshold
    if recent_packets > THRESHOLD_PACKETS_PER_SECOND:
        # Check cooldown to avoid spam
        if current_time - last_alert_time[src_ip] > ALERT_COOLDOWN:
            last_alert_time[src_ip] = current_time
            raise_alert(
                "🚨 POSSIBLE DoS/DDoS ATTACK",
                f"Source {src_ip} sent {recent_packets} packets in {TIME_WINDOW_SECONDS} second(s)",
                severity="HIGH"
            )
            return True
    return False

def check_suspicious_port(port, direction, src_ip, dst_ip, protocol):
    """Check if port is in suspicious list"""
    if port in SUSPICIOUS_PORTS:
        raise_alert(
            "⚠️ SUSPICIOUS PORT DETECTED",
            f"{direction}: {src_ip} → {dst_ip} | Protocol: {protocol} | Port: {port}",
            severity="MEDIUM"
        )
        return True
    return False

def check_port_scan_pattern(src_ip, dst_port, current_time):
    """Detect possible port scanning (multiple ports from same IP)"""
    # This is a simplified version - you can expand it
    if not hasattr(check_port_scan_pattern, 'port_history'):
        check_port_scan_pattern.port_history = defaultdict(lambda: set())
        check_port_scan_pattern.scan_alert_time = defaultdict(float)
    
    # Add port to history for this source IP
    check_port_scan_pattern.port_history[src_ip].add(dst_port)
    
    # If scanning many ports, alert
    if len(check_port_scan_pattern.port_history[src_ip]) > 10:
        if current_time - check_port_scan_pattern.scan_alert_time[src_ip] > ALERT_COOLDOWN:
            check_port_scan_pattern.scan_alert_time[src_ip] = current_time
            raise_alert(
                "🔍 PORT SCAN DETECTED",
                f"Source {src_ip} is scanning ports (touched {len(check_port_scan_pattern.port_history[src_ip])} ports)",
                severity="MEDIUM"
            )
            return True
    return False

def analyze_packet(src_ip, dst_ip, protocol, src_port, dst_port, timestamp, packet):
    """Main analysis function"""
    current_time = time.time()
    alerts_triggered = []
    
    # Display normal traffic if configured
    from config import SHOW_NORMAL_TRAFFIC
    if SHOW_NORMAL_TRAFFIC:
        port_info = ""
        if src_port and dst_port:
            port_info = f" | Ports: {src_port}→{dst_port}"
        print(f"[{timestamp}] {protocol}: {src_ip} → {dst_ip}{port_info}")
    
    # 1. Check for rate-based attacks (DoS/DDoS)
    if check_rate_attack(src_ip, current_time):
        alerts_triggered.append("rate_attack")
    
    # 2. Check suspicious ports
    if src_port:
        check_suspicious_port(src_port, "Source port", src_ip, dst_ip, protocol)
    if dst_port:
        check_suspicious_port(dst_port, "Destination port", src_ip, dst_ip, protocol)
    
    # 3. Check for port scan patterns (only for TCP/UDP)
    if dst_port and protocol in ["TCP", "UDP"]:
        check_port_scan_pattern(src_ip, dst_port, current_time)
    
    # 4. Additional checks (ICMP flood)
    if protocol == "ICMP":
        # ICMP floods are already caught by rate attack detection
        if check_rate_attack(src_ip, current_time):
            pass  # Already alerted
    
    return alerts_triggered