# Smart Security Detector - SOC Log & Risk Analysis Tool

**A sophisticated security event detection and risk analysis system designed for SOC operations**

---

## 🎯 Project Overview

The Smart Security Detector is a Python-based security analytics tool that simulates real-world SOC (Security Operations Center) workflows. It ingests security logs, applies intelligent detection rules, performs behavioral analysis, calculates risk scores, and generates prioritized alerts—just like enterprise SIEM systems such as Splunk, QRadar, or Sentinel.

### Purpose
This project demonstrates core SOC analyst competencies:
- **Threat Detection**: Identifying malicious patterns in security events
- **Risk Assessment**: Quantifying threat severity using scoring algorithms
- **Alert Triage**: Filtering false positives and prioritizing incidents
- **Incident Response**: Generating actionable intelligence for security teams

### Target Audience
- **Junior SOC Analysts** building their portfolio
- **Cybersecurity Students** learning threat detection
- **Hiring Managers** evaluating SOC analyst candidates

---

## 🚀 Key Features

### 1. **Multi-Layer Detection Engine**
- **Threshold-based Detection**: Identifies anomalies based on event frequency
- **Behavioral Analysis**: Detects attack patterns (brute force, lateral movement, privilege escalation)
- **Temporal Analysis**: Flags suspicious after-hours activity
- **IP Reputation**: Checks against simulated threat intelligence

### 2. **Risk Scoring System**
- Base score calculation from event attributes
- Behavioral multipliers for attack patterns
- Frequency-based risk amplification
- 4-tier classification: LOW → MEDIUM → HIGH → CRITICAL

### 3. **False Positive Filtering**
- Whitelist management for known-safe sources
- Service account behavior recognition
- Maintenance window awareness
- Contextual analysis for alert validation

### 4. **SOC Dashboard & Reporting**
- Real-time threat intelligence dashboard
- Risk distribution visualization
- Top threat source identification
- Attack pattern statistics
- Incident report generation (ServiceNow/Jira format)

---

## 📊 Detection Logic & Risk Methodology

### Attack Patterns Detected

| Attack Type | Detection Logic | Risk Multiplier |
|------------|-----------------|-----------------|
| **Brute Force** | ≥5 failed auth attempts in 5 min | 2.0x |
| **Privilege Escalation** | ≥3 sudo commands in short timeframe | 2.5x |
| **Lateral Movement** | ≥4 SSH/RDP connections to multiple hosts | 2.0x |
| **Reconnaissance** | ≥20 rapid port scan events | 1.5x |
| **Persistence** | Cron job or scheduled task creation | 2.2x |
| **Data Exfiltration** | Large file transfers to external IPs | 3.0x |

### Risk Score Calculation

```
Final Score = Base Score × Behavioral Multiplier + Frequency Bonus

Where:
  Base Score = Event Severity (20-40) + Time-based Score (0-15)
  Behavioral Multiplier = Highest attack pattern multiplier (1.0-3.0x)
  Frequency Bonus = (Event Count - 10) × 5 (if count > 10)
  
Risk Levels:
  0-74    → LOW
  75-149  → MEDIUM
  150-249 → HIGH
  250+    → CRITICAL
```

### Example Scenario

**Event**: 12 failed SSH login attempts from 192.168.100.45 targeting user "admin"

1. **Base Score**: 20 (failed auth) + 15 (after hours) = 35
2. **Behavioral Analysis**: Brute force detected (multiplier 2.0x)
3. **Frequency Boost**: (12 - 10) × 5 = 10
4. **Final Score**: (35 × 2.0) + 10 = **80 points → MEDIUM risk**
5. **Alert Action**: Monitor and investigate

---

## 🛠️ Installation & Setup

### Prerequisites
- Python 3.7+
- No external dependencies required (uses standard library only)

### Quick Start

```powershell
# Navigate to project directory
cd smart-security-detector

# Run demo mode (recommended first run)
python main.py --demo

# Run with default simulated logs
python main.py

# Run with custom log file
python main.py --logs your_logs.json
```

---

## 📁 Project Structure

```
smart-security-detector/
│
├── main.py                  # Main application orchestrator
├── risk_engine.py          # Risk scoring and detection logic
├── alert_manager.py        # Alert prioritization and reporting
├── log_generator.py        # Simulated log generation
│
├── generated_logs.json     # Sample security events (auto-generated)
├── soc_dashboard.txt       # Dashboard output
├── alerts_export.csv       # Alert data for analysis
│
├── README.md               # This file
├── METHODOLOGY.md          # Detailed technical documentation
└── INTERVIEW_GUIDE.md      # Interview talking points
```

---

## 📈 Sample Output

### SOC Dashboard
```
╔══════════════════════════════════════════════════════════════════
║              SMART SECURITY DETECTOR - SOC DASHBOARD
║                  Generated: 2026-02-03 13:45:22
╠══════════════════════════════════════════════════════════════════
║
║ ALERT SUMMARY
║ ─────────────────────────────────────────────────────────────────
║   Total Events Analyzed: 97
║   Actionable Alerts: 85
║   False Positives Filtered: 12
║   Escalated to Tier 2: 23
║
║ RISK DISTRIBUTION
║ ─────────────────────────────────────────────────────────────────
║   🔴 CRITICAL:   8 alerts
║   🟠 HIGH:      15 alerts
║   🟡 MEDIUM:    34 alerts
║   🟢 LOW:       40 alerts
║
║ TOP THREAT SOURCES (by IP)
║ ─────────────────────────────────────────────────────────────────
║   1. 192.168.100.45         (18 alerts)
║   2. 10.0.0.99              (12 alerts)
║   3. 172.16.99.88           (9 alerts)
```

### Alert Details
```
╔═══════════════════════════════════════════════════════════════
║ SECURITY ALERT - HIGH
╠═══════════════════════════════════════════════════════════════
║ Event ID: EVT-1045
║ Timestamp: 2026-02-03T12:15:42
║ Risk Score: 180.0/1000
║ 
║ Source IP: 192.168.100.45
║ User: admin
║ Event Type: failed_login
║ 
║ Frequency Analysis:
║   └─ Event Count: 12 events in 5 min window
║   └─ Anomaly Detected: YES
║ 
║ Threat Indicators:
║   ⚠ BRUTE FORCE
║   ⚠ SUSPICIOUS SOURCE
║ 
║ Recommended Action: INVESTIGATE IMMEDIATELY
╚═══════════════════════════════════════════════════════════════
```

---

## 🎓 Learning Outcomes

By studying and demonstrating this project, you can articulate:

1. **Threat Detection Fundamentals**
   - How to identify attack patterns in logs
   - Difference between signature-based and anomaly-based detection
   - Importance of baseline establishment

2. **Risk Management**
   - Risk scoring methodology
   - How to prioritize security incidents
   - Balancing sensitivity vs. false positive rates

3. **SOC Operations**
   - Alert triage workflow
   - Escalation criteria
   - Incident reporting standards

4. **Technical Skills**
   - Log parsing and normalization
   - Statistical analysis for anomaly detection
   - Automation of security workflows

---

## 🔍 Technical Highlights for Interviews

### Architecture Decisions
- **Stateful Analysis**: Event cache tracks patterns over time windows
- **Modular Design**: Separation of detection, scoring, and alerting
- **Scalability**: Dictionary-based caching for O(1) lookups

### Detection Techniques
- **Sliding Time Windows**: 5-minute windows for frequency analysis
- **Multi-Factor Scoring**: Combines severity, frequency, and behavior
- **Contextual Filtering**: Reduces false positives through whitelisting

### Real-World Alignment
- Follows MITRE ATT&CK framework principles
- Uses SOC analyst terminology (Tier 1/2, IOCs, TTPs)
- Generates SIEM-style output formats

---

## 🚀 Future Enhancements

If asked about scaling or improving the project:

1. **Machine Learning Integration**
   - Use scikit-learn for anomaly detection
   - Train models on historical data

2. **Real-Time Processing**
   - Implement streaming with Apache Kafka
   - Add WebSocket dashboard updates

3. **External Integration**
   - Connect to VirusTotal API for IP reputation
   - Export to SIEM platforms (Splunk, ELK)

4. **Advanced Analytics**
   - User Entity Behavior Analytics (UEBA)
   - Graph-based attack chain analysis
   - Threat hunting queries

---

## 📝 Usage Examples

### Example 1: Quick Analysis
```powershell
python main.py
```
Generates logs, analyzes them, and produces a basic dashboard.

### Example 2: Full Demo
```powershell
python main.py --demo
```
Shows detailed alert breakdowns and incident reports.

### Example 3: Custom Logs
```powershell
python main.py --logs production_logs.json
```
Analyzes your own log files (must match JSON schema).

---

## 📄 License

This project is created for educational and portfolio purposes.

---

## 👤 Author

**SOC Analyst Portfolio Project**  
*Demonstrating threat detection, risk analysis, and incident response capabilities*

For questions or discussions about this project in interviews, be prepared to discuss:
- Why you chose specific thresholds
- How you would tune false positive rates
- How this scales to enterprise environments
- Integration points with existing SOC tools

---

## 🔗 Additional Resources

- `METHODOLOGY.md` - Deep dive into detection algorithms
- `INTERVIEW_GUIDE.md` - Common questions and talking points
- `generated_logs.json` - Sample data for analysis
