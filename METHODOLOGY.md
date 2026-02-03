# Detection Logic & Risk Methodology

**Technical Deep Dive into Smart Security Detector**

---

## Table of Contents

1. [Overview](#overview)
2. [Detection Architecture](#detection-architecture)
3. [Threshold-Based Detection](#threshold-based-detection)
4. [Behavioral Analysis](#behavioral-analysis)
5. [Risk Scoring Algorithm](#risk-scoring-algorithm)
6. [False Positive Filtering](#false-positive-filtering)
7. [Alert Prioritization](#alert-prioritization)
8. [Incident Response Integration](#incident-response-integration)

---

## Overview

The Smart Security Detector implements a multi-stage security event analysis pipeline that mirrors industry-standard SIEM detection logic. The system processes security logs through four primary stages:

```
Raw Logs → Detection Engine → Risk Scoring → Alert Management → Dashboard
```

### Design Principles

1. **Stateful Analysis**: Maintains event history for pattern detection
2. **Multi-Factor Correlation**: Combines frequency, severity, and behavior
3. **Context-Aware**: Considers time, source, and operational context
4. **Actionable Output**: Generates incident reports with remediation steps

---

## Detection Architecture

### Component Overview

```
┌─────────────────────────────────────────────────────────┐
│                    Log Ingestion                        │
│  (JSON parser, schema validation, normalization)        │
└────────────────────┬────────────────────────────────────┘
                     │
┌────────────────────▼────────────────────────────────────┐
│              Risk Score Engine                          │
│  ┌──────────────────────────────────────────────────┐  │
│  │ 1. Base Score Calculation                        │  │
│  │ 2. Frequency Anomaly Detection                   │  │
│  │ 3. Behavioral Pattern Analysis                   │  │
│  │ 4. Risk Score Finalization                       │  │
│  │ 5. Classification (LOW/MED/HIGH/CRITICAL)        │  │
│  └──────────────────────────────────────────────────┘  │
└────────────────────┬────────────────────────────────────┘
                     │
┌────────────────────▼────────────────────────────────────┐
│              Alert Manager                              │
│  ┌──────────────────────────────────────────────────┐  │
│  │ 1. False Positive Filtering                      │  │
│  │ 2. Alert Prioritization                          │  │
│  │ 3. Escalation Logic                              │  │
│  │ 4. Report Generation                             │  │
│  └──────────────────────────────────────────────────┘  │
└────────────────────┬────────────────────────────────────┘
                     │
┌────────────────────▼────────────────────────────────────┐
│              Output Layer                               │
│  • SOC Dashboard (text-based visualization)             │
│  • Incident Reports (structured format)                 │
│  • CSV Export (data analysis)                           │
└─────────────────────────────────────────────────────────┘
```

### Data Flow

1. **Input**: Security event (JSON dict) with fields:
   - `event_id`: Unique identifier
   - `timestamp`: ISO 8601 format
   - `src_ip`: Source IP address
   - `user`: Username/account
   - `event_type`: Category (failed_login, sudo_command, etc.)
   - `dst_ip`, `protocol`, `destination`: Optional context

2. **Processing**: Event passes through detection pipeline
   - Cached for frequency analysis
   - Scored for risk
   - Classified and tagged

3. **Output**: Analyzed event with:
   - Original fields
   - Risk scores (base, final)
   - Detected behaviors
   - Classification and action recommendation

---

## Threshold-Based Detection

### Frequency Anomaly Detection

The system uses **sliding time windows** to detect abnormal event frequency.

#### Algorithm

```python
def detect_frequency_anomaly(event, time_window=300):
    """
    Time window: 300 seconds (5 minutes)
    
    Process:
    1. Create composite key: src_ip:user:event_type
    2. Add current event timestamp to cache
    3. Filter cache to retain only events within time window
    4. Count remaining events
    5. Compare against threshold for event type
    """
    
    key = f"{event.src_ip}:{event.user}:{event.event_type}"
    current_time = parse_timestamp(event.timestamp)
    
    # Add to cache
    cache[key].append(current_time)
    
    # Sliding window filter
    cutoff = current_time - timedelta(seconds=time_window)
    cache[key] = [t for t in cache[key] if t > cutoff]
    
    count = len(cache[key])
    
    # Threshold comparison
    if "failed_login" in event.event_type and count >= 5:
        return True, count  # Anomaly detected
    
    return False, count
```

#### Thresholds by Event Type

| Event Type | Threshold | Rationale |
|-----------|-----------|-----------|
| failed_login | 5 | Brute force attacks typically try 5-20 passwords |
| failed_auth | 5 | General authentication failures |
| access_denied | 8 | File/resource access attempts |
| sudo_command | 10 | Privilege escalation attempts |
| port_scan | 20 | Network reconnaissance |

**Tuning Considerations:**
- Lower thresholds increase sensitivity (more detections, more FPs)
- Higher thresholds reduce noise but may miss attacks
- Production systems should baseline normal behavior first

### Time-Based Scoring

Events occurring during off-hours receive bonus risk points:

```python
def is_off_hours(timestamp):
    hour = parse_timestamp(timestamp).hour
    return hour < 6 or hour > 22  # Before 6 AM or after 10 PM

if is_off_hours(event.timestamp):
    base_score += 15  # Off-hours bonus
```

**Rationale**: Legitimate user activity is rare outside business hours. Attackers often operate at night to avoid detection.

---

## Behavioral Analysis

### Attack Pattern Detection

The system identifies six attack patterns aligned with MITRE ATT&CK framework:

#### 1. Brute Force (MITRE T1110)

**Detection Logic:**
```python
if event_count >= 5 and ("failed" in event_type or "denied" in event_type):
    behaviors.append("brute_force")
```

**Indicators:**
- ≥5 authentication failures in 5 minutes
- Same source IP targeting single account
- Rapid succession (< 10 seconds between attempts)

**Real-World Example:**
- Attacker uses Hydra tool to crack SSH passwords
- Tries 100+ passwords in 2 minutes
- System detects pattern after 5th attempt

---

#### 2. Privilege Escalation (MITRE T1068)

**Detection Logic:**
```python
if ("sudo" in event_type or "admin" in user) and event_count >= 3:
    behaviors.append("privilege_escalation")
```

**Indicators:**
- Multiple sudo command attempts
- Targeting administrative accounts
- Commands like `/bin/bash`, `usermod`, `passwd`

**Real-World Example:**
- Low-privilege user attempts to become root
- Runs `sudo su -` multiple times
- System flags after 3 attempts in short window

---

#### 3. Lateral Movement (MITRE T1021)

**Detection Logic:**
```python
if ("ssh" in event_type or "rdp" in event_type) and event_count >= 4:
    behaviors.append("lateral_movement")
```

**Indicators:**
- SSH/RDP connections to multiple hosts
- Same source IP accessing different servers
- Sequential connection pattern

**Real-World Example:**
- Attacker compromises web server
- Uses stolen credentials to SSH to database server
- Then to file server, then to domain controller
- System detects after 4 lateral hops

---

#### 4. Reconnaissance (MITRE T1046)

**Detection Logic:**
```python
if "port_scan" in event_type or event_count >= 15:
    behaviors.append("reconnaissance")
```

**Indicators:**
- High volume of connection attempts
- Targeting multiple ports
- Network mapping behavior

**Real-World Example:**
- Attacker runs Nmap scan
- Touches 100+ ports in seconds
- System detects after 15-20 connection attempts

---

#### 5. Persistence (MITRE T1053)

**Detection Logic:**
```python
if "cron" in event_type or "scheduled_task" in event_type:
    behaviors.append("persistence")
```

**Indicators:**
- Cron job creation
- Scheduled task modification
- Startup script changes

**Real-World Example:**
- Attacker adds backdoor to crontab
- Ensures reverse shell runs every hour
- System flags cron modification immediately

---

#### 6. Suspicious Source

**Detection Logic:**
```python
def is_suspicious_ip(ip):
    threat_ranges = [
        r'^10\.0\.0\.',          # Simulated threat intel
        r'^192\.168\.100\.',     # Known bad subnet
        r'^172\.16\.99\.'        # Suspicious range
    ]
    for pattern in threat_ranges:
        if re.match(pattern, ip):
            return True
```

**Indicators:**
- IP matches threat intelligence
- Known attacker infrastructure
- Geo-location anomalies (production would use MaxMind)

---

## Risk Scoring Algorithm

### Three-Component Model

#### Component 1: Base Score

```python
base_score = 0

# Event type severity
if "failed" in event_type or "denied" in event_type:
    base_score += 20
if "success" in event_type and "admin" in user:
    base_score += 30
if "sudo" in event_type or "privilege" in event_type:
    base_score += 40

# Temporal bonus
if is_off_hours(timestamp):
    base_score += 15

# Range: 0-55 points
```

#### Component 2: Behavioral Multiplier

```python
multipliers = {
    'brute_force': 2.0,
    'privilege_escalation': 2.5,
    'lateral_movement': 2.0,
    'data_exfiltration': 3.0,
    'persistence': 2.2,
    'reconnaissance': 1.5
}

max_multiplier = 1.0
for behavior in detected_behaviors:
    max_multiplier = max(max_multiplier, multipliers[behavior])

# Apply highest multiplier only (no stacking)
score = base_score * max_multiplier
```

**Rationale**: Using the maximum multiplier prevents score inflation from multiple overlapping behaviors.

#### Component 3: Frequency Boost

```python
if event_count >= 10:
    frequency_bonus = (event_count - 10) * 5
    score += frequency_bonus

# Cap final score at 1000
final_score = min(score + frequency_bonus, 1000)
```

### Classification Thresholds

```python
def classify_risk(score):
    if score >= 250: return "CRITICAL"
    elif score >= 150: return "HIGH"
    elif score >= 75: return "MEDIUM"
    else: return "LOW"
```

**Threshold Justification:**

- **LOW (0-74)**: Normal activity or low-impact events
  - Single failed login
  - Routine file access
  - Expected service behavior

- **MEDIUM (75-149)**: Potential threats requiring monitoring
  - 5-7 failed logins
  - Single privilege escalation attempt
  - Minor policy violations

- **HIGH (150-249)**: Confirmed attack patterns needing investigation
  - 10+ failed logins (brute force confirmed)
  - Multiple sudo attempts
  - Lateral movement detected

- **CRITICAL (250+)**: Active security incidents requiring immediate response
  - Successful compromise indicators
  - Multiple attack patterns
  - High-frequency, high-severity events

---

## False Positive Filtering

### Contextual Filtering Strategies

#### 1. Whitelist Management

```python
safe_ips = ['192.168.1.10', '10.0.0.5']
if event.src_ip in safe_ips and risk_level == "LOW":
    mark_as_false_positive("Whitelisted IP - routine activity")
```

#### 2. Service Account Recognition

```python
service_accounts = ['backup_svc', 'monitoring_svc', 'nagios']
if event.user in service_accounts and risk_level in ["LOW", "MEDIUM"]:
    mark_as_false_positive("Service account - expected behavior")
```

#### 3. Maintenance Window Awareness

```python
if event.timestamp.hour == 2 and "system" in event.user:
    mark_as_false_positive("Maintenance window activity")
```

### False Positive Metrics

In production SOCs, target false positive rates:
- **Excellent**: < 10% FP rate
- **Good**: 10-20% FP rate
- **Acceptable**: 20-30% FP rate
- **Poor**: > 30% FP rate (requires tuning)

---

## Alert Prioritization

### Escalation Logic

```python
def should_escalate(event):
    """
    Escalation criteria for Tier 2 SOC analysts
    """
    if event.is_false_positive:
        return False
    
    if event.risk_level in ["HIGH", "CRITICAL"]:
        return True
    
    # Additional business logic
    if "admin" in event.user and event.risk_level == "MEDIUM":
        return True  # Prioritize admin account activity
    
    return False
```

### Priority Queue

Alerts are sorted by:
1. Risk level (CRITICAL > HIGH > MEDIUM > LOW)
2. Risk score (descending within each level)
3. Timestamp (most recent first)

```python
def prioritize_alerts(alerts):
    priority_map = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    
    return sorted(alerts,
                 key=lambda x: (priority_map[x.risk_level], x.final_score),
                 reverse=True)
```

---

## Incident Response Integration

### Incident Report Structure

Generated reports follow industry-standard format (ServiceNow, Jira):

```python
{
    "incident_id": "INC-EVT-1045",
    "severity": "HIGH",
    "title": "HIGH - failed_login from 192.168.100.45",
    "description": "Security event detected with HIGH severity...",
    "affected_assets": ["auth-server"],
    "indicators_of_compromise": {
        "source_ip": "192.168.100.45",
        "user_account": "admin",
        "attack_vectors": ["brute_force", "suspicious_source"]
    },
    "recommended_actions": [
        "Block source IP at firewall",
        "Force password reset for targeted accounts",
        "Enable MFA if not already active"
    ],
    "analyst_notes": "Frequency anomaly: 12 events in short timeframe"
}
```

### Recommended Response Actions

System provides tailored recommendations based on detected behavior:

| Attack Pattern | Recommended Actions |
|---------------|---------------------|
| Brute Force | Block IP, reset passwords, enable MFA |
| Privilege Escalation | Review sudo logs, disable account, check for unauthorized changes |
| Lateral Movement | Isolate systems, review auth logs, check persistence |
| Reconnaissance | Block at perimeter, review firewall, monitor for follow-up |

---

## Performance Considerations

### Time Complexity

- Event processing: **O(1)** average case
- Frequency check: **O(n)** where n = events in time window
- Alert prioritization: **O(m log m)** where m = total alerts

### Space Complexity

- Event cache: **O(k × w)** where k = unique keys, w = window size
- Alert storage: **O(m)** where m = total alerts

### Scalability Recommendations

For enterprise deployment:
1. **Replace in-memory cache with Redis**: Distributed state management
2. **Implement log rotation**: Time-based cache expiration
3. **Use message queues**: Kafka for high-throughput ingestion
4. **Parallel processing**: Worker pools for concurrent analysis

---

## Validation & Testing

### Test Scenarios

The system is validated against these attack simulations:

1. **Brute Force**: 15 failed logins in 2 minutes
2. **Privilege Escalation**: 6 sudo commands in 90 seconds
3. **Lateral Movement**: 4 SSH connections to different hosts
4. **Reconnaissance**: 25 port scan events
5. **Mixed Attack**: Brute force → lateral movement → privilege escalation

### Expected Detection Rates

- **True Positive Rate**: > 95% for simulated attacks
- **False Negative Rate**: < 5%
- **False Positive Rate**: Target < 15% with contextual filtering

---

## References & Further Reading

### MITRE ATT&CK Framework
- T1110: Brute Force
- T1068: Exploitation for Privilege Escalation
- T1021: Remote Services
- T1046: Network Service Scanning
- T1053: Scheduled Task/Job

### Industry Standards
- NIST Cybersecurity Framework
- SANS Top 20 Critical Security Controls
- CIS Benchmarks for logging and monitoring

### SIEM Best Practices
- Gartner SIEM Market Guide
- "Applied Security Visualization" by Raffael Marty
- "Security Information and Event Management (SIEM) Implementation" by David R. Miller

---

## Conclusion

The Smart Security Detector implements production-grade detection logic in a portfolio-friendly format. The multi-stage pipeline, behavioral analysis, and risk-based prioritization mirror real-world SOC operations, making it an excellent demonstration of security analyst capabilities.

For interview discussions, focus on:
- Why specific thresholds were chosen
- How the system balances sensitivity vs. specificity
- Real-world deployment considerations
- Integration with existing security tools
