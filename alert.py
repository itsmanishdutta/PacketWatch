"""
Alert management module
"""

from datetime import datetime
import sys

# Alert counters
alert_count = 0
alert_history = []

def raise_alert(alert_type, details, severity="MEDIUM"):
    """Display and log alerts"""
    global alert_count
    alert_count += 1
    
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    # Color coding for terminal (Windows/Linux compatible)
    colors = {
        "HIGH": "\033[91m",     # Red
        "MEDIUM": "\033[93m",   # Yellow
        "LOW": "\033[94m",      # Blue
        "RESET": "\033[0m"      # Reset
    }
    
    # Try to use colors, fallback if not supported
    try:
        color = colors.get(severity, colors["RESET"])
        reset = colors["RESET"]
    except:
        color = ""
        reset = ""
    
    # Format alert message
    alert_message = f"\n{color}[!] ALERT #{alert_count} [{timestamp}] {alert_type}{reset}"
    alert_message += f"\n    {color}📋 {details}{reset}"
    alert_message += f"\n    ⚠️  Severity: {severity}"
    
    print(alert_message)
    print("-" * 60)
    
    # Log to file (optional)
    log_to_file(alert_count, timestamp, alert_type, details, severity)
    
    # Store in history
    alert_history.append({
        "id": alert_count,
        "timestamp": timestamp,
        "type": alert_type,
        "details": details,
        "severity": severity
    })

def log_to_file(alert_id, timestamp, alert_type, details, severity):
    """Optional: Write alerts to log file"""
    try:
        with open("packetwatch_alerts.log", "a") as f:
            f.write(f"[{timestamp}] Alert #{alert_id} [{severity}] {alert_type}: {details}\n")
    except:
        pass  # Silent fail if can't write to file

def get_alert_summary():
    """Return summary of all alerts"""
    global alert_count
    return {
        "total_alerts": alert_count,
        "alerts": alert_history
    }