# Quick Start Guide

Get the Smart Security Detector running in under 5 minutes!

---

## Prerequisites

- **Python 3.7+** installed
- No external libraries needed (uses Python standard library only)

---

## Installation

1. **Download or clone the project**
   ```powershell
   # If you haven't already, navigate to the project directory
   cd smart-security-detector
   ```

2. **Verify Python installation**
   ```powershell
   python --version
   # Should show Python 3.7 or higher
   ```

---

## Running the Tool

### Option 1: Demo Mode (Recommended First Run)

```powershell
python main.py --demo
```

**What it does:**
- Generates 90+ simulated security events
- Analyzes them for threats
- Shows detailed alerts and incident reports
- Creates output files for review

**Expected output:**
- Console: Real-time analysis with threat detection
- `generated_logs.json`: Simulated security events
- `soc_dashboard.txt`: SOC dashboard summary
- `alerts_export.csv`: Alert data in spreadsheet format

---

### Option 2: Quick Analysis (Default)

```powershell
python main.py
```

**What it does:**
- Generates simulated logs
- Performs analysis
- Shows SOC dashboard
- No detailed incident reports

---

### Option 3: Custom Log File

```powershell
python main.py --logs your_security_logs.json
```

**What it does:**
- Analyzes your own log file
- Must be in JSON format with required fields

**Required JSON schema:**
```json
[
  {
    "event_id": "EVT-1001",
    "timestamp": "2026-02-03T12:30:45",
    "src_ip": "192.168.1.100",
    "user": "jsmith",
    "event_type": "failed_login",
    "dst_ip": "10.0.0.5",
    "protocol": "SSH"
  }
]
```

---

## Understanding the Output

### 1. SOC Dashboard (`soc_dashboard.txt`)

The main overview showing:
- **Alert Summary**: Total events, actionable alerts, false positives
- **Risk Distribution**: Breakdown by severity (Critical/High/Medium/Low)
- **Top Threat Sources**: IPs generating the most alerts
- **Attack Patterns**: Detected malicious behaviors
- **Immediate Actions**: High-priority threats requiring response

### 2. Generated Logs (`generated_logs.json`)

Raw simulated security events including:
- Authentication attempts (successful and failed)
- Network connections
- Privilege escalation attempts
- Port scanning activity
- Lateral movement patterns

### 3. Alert Export (`alerts_export.csv`)

Spreadsheet-friendly format with:
- Event ID and timestamp
- Source IP and user
- Event type
- Risk level and score
- Detected behaviors
- Action required (yes/no)

---

## Sample Output Walkthrough

After running `python main.py --demo`, you'll see:

```
╔══════════════════════════════════════════════════════════════════
║     SMART SECURITY DETECTOR - SOC LOG & RISK ANALYSIS TOOL
║                     Demo Mode - Full Analysis
╚══════════════════════════════════════════════════════════════════

[+] Generated 98 simulated security events
[+] Saved to generated_logs.json

======================================================================
ANALYZING SECURITY EVENTS
======================================================================
[*] Processed 20/98 events...
[*] Processed 40/98 events...

[!] High-Priority Alert Detected:
    Event: EVT-1045
    Risk: HIGH (180.0)
    Source: 192.168.100.45 -> admin

[✓] Analysis complete: 98 events processed
[✓] Alerts generated: 98
[✓] Escalated: 23
[✓] False positives filtered: 12

======================================================================
GENERATING SECURITY REPORTS
======================================================================

╔══════════════════════════════════════════════════════════════════
║              SMART SECURITY DETECTOR - SOC DASHBOARD
║                  Generated: 2026-02-03 13:45:22
╠══════════════════════════════════════════════════════════════════
║
║ ALERT SUMMARY
║ ─────────────────────────────────────────────────────────────────
║   Total Events Analyzed: 98
║   Actionable Alerts: 86
║   False Positives Filtered: 12
║   Escalated to Tier 2: 23
```

---

## Interpreting Risk Levels

### 🟢 LOW (0-74 points)
- **Meaning**: Normal activity or minor issues
- **Action**: Monitor, no immediate response needed
- **Examples**: Single failed login, routine file access

### 🟡 MEDIUM (75-149 points)
- **Meaning**: Potential threats worth investigating
- **Action**: Review logs, check for patterns
- **Examples**: 5-7 failed logins, minor policy violations

### 🟠 HIGH (150-249 points)
- **Meaning**: Confirmed attack patterns
- **Action**: Investigate immediately, consider blocking
- **Examples**: Brute force attack, privilege escalation

### 🔴 CRITICAL (250+ points)
- **Meaning**: Active security incident
- **Action**: Engage incident response team immediately
- **Examples**: Successful compromise, multiple attack vectors

---

## Attack Patterns Explained

### Brute Force
- **What**: Repeated login attempts to crack passwords
- **Detected by**: ≥5 failed auth attempts in 5 minutes
- **Risk**: HIGH - can lead to account compromise

### Privilege Escalation
- **What**: Attempts to gain admin/root access
- **Detected by**: ≥3 sudo commands in short timeframe
- **Risk**: CRITICAL - indicates compromise attempt

### Lateral Movement
- **What**: Moving between systems after initial compromise
- **Detected by**: ≥4 SSH/RDP connections to different hosts
- **Risk**: HIGH - attacker expanding access

### Reconnaissance
- **What**: Scanning network for vulnerabilities
- **Detected by**: ≥20 rapid connection attempts
- **Risk**: MEDIUM - precursor to attack

### Persistence
- **What**: Establishing long-term access (backdoors)
- **Detected by**: Cron job creation, scheduled tasks
- **Risk**: CRITICAL - indicates successful compromise

### Suspicious Source
- **What**: Traffic from known-bad IP ranges
- **Detected by**: IP matches threat intelligence
- **Risk**: Varies - automatic flag for investigation

---

## Troubleshooting

### "Python not found"
- Install Python from python.org
- Make sure Python is in your PATH

### "No module named X"
- This project uses only standard library
- Ensure you're using Python 3.7+

### "File not found" error
- Check you're in the `smart-security-detector` directory
- Use `cd smart-security-detector` first

### Custom logs not working
- Verify JSON format is correct
- Check required fields are present
- Use `generated_logs.json` as a template

---

## Next Steps

1. **Review the outputs**: Open `soc_dashboard.txt` and `alerts_export.csv`

2. **Read the documentation**:
   - `README.md` - Full project overview
   - `METHODOLOGY.md` - Technical deep dive
   - `INTERVIEW_GUIDE.md` - Interview preparation

3. **Customize detection rules**:
   - Edit thresholds in `risk_engine.py`
   - Add new attack patterns
   - Tune false positive filtering

4. **Practice explaining**:
   - Walk through the code
   - Explain risk scoring methodology
   - Discuss real-world applications

---

## Questions?

For interviews, be ready to discuss:
- Why you chose specific detection thresholds
- How you would tune the system for different environments
- What enhancements you would add for enterprise scale
- How this compares to tools like Splunk or QRadar

---

**Ready to impress in your SOC analyst interviews? 🚀**

Run the demo, review the outputs, and practice explaining the detection logic!
