"""
Alert Manager & SOC Dashboard
Handles alert prioritization, validation, and reporting
"""

from typing import List, Dict
from collections import Counter, defaultdict
from datetime import datetime


class AlertManager:
    """
    Manages security alerts with SOC-style prioritization and reporting
    """
    
    def __init__(self):
        self.alerts = []
        self.escalated_alerts = []
        self.suppressed_alerts = []
        
    def add_alert(self, analyzed_event: Dict):
        """Add analyzed event to alert queue"""
        self.alerts.append(analyzed_event)
        
        # Auto-escalate high-priority alerts
        if analyzed_event['requires_action']:
            self.escalated_alerts.append(analyzed_event)
        elif analyzed_event['is_false_positive']:
            self.suppressed_alerts.append(analyzed_event)
    
    def prioritize_alerts(self) -> List[Dict]:
        """
        Prioritize alerts based on risk score and business impact
        Returns sorted list with highest priority first
        """
        # Filter out false positives
        actionable_alerts = [a for a in self.alerts if not a['is_false_positive']]
        
        # Sort by risk level (CRITICAL > HIGH > MEDIUM > LOW) and then by score
        priority_map = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1}
        
        sorted_alerts = sorted(
            actionable_alerts,
            key=lambda x: (priority_map.get(x['risk_level'], 0), x['final_score']),
            reverse=True
        )
        
        return sorted_alerts
    
    def generate_alert_summary(self, alert: Dict) -> str:
        """Generate human-readable alert summary"""
        summary = f"""
╔═══════════════════════════════════════════════════════════════
║ SECURITY ALERT - {alert['risk_level']}
╠═══════════════════════════════════════════════════════════════
║ Event ID: {alert['event_id']}
║ Timestamp: {alert['timestamp']}
║ Risk Score: {alert['final_score']}/1000
║ 
║ Source IP: {alert['src_ip']}
║ User: {alert['user']}
║ Event Type: {alert['event_type']}
║ 
║ Frequency Analysis:
║   └─ Event Count: {alert['event_count']} events in 5 min window
║   └─ Anomaly Detected: {'YES' if alert['is_anomaly'] else 'NO'}
║ 
║ Threat Indicators:
"""
        if alert['behaviors']:
            for behavior in alert['behaviors']:
                summary += f"║   ⚠ {behavior.upper().replace('_', ' ')}\n"
        else:
            summary += "║   └─ No specific attack patterns detected\n"
        
        summary += f"""║ 
║ Recommended Action: {'INVESTIGATE IMMEDIATELY' if alert['requires_action'] else 'Monitor'}
╚═══════════════════════════════════════════════════════════════
"""
        return summary
    
    def generate_soc_dashboard(self) -> str:
        """
        Generate SOC dashboard-style summary report
        Similar to SIEM dashboard views
        """
        total_alerts = len(self.alerts)
        actionable = len([a for a in self.alerts if not a['is_false_positive']])
        false_positives = len(self.suppressed_alerts)
        
        # Risk distribution
        risk_counts = Counter([a['risk_level'] for a in self.alerts])
        
        # Top threat sources
        threat_ips = [a['src_ip'] for a in self.alerts 
                     if a['risk_level'] in ['HIGH', 'CRITICAL']]
        top_threats = Counter(threat_ips).most_common(5)
        
        # Attack patterns detected
        all_behaviors = []
        for alert in self.alerts:
            all_behaviors.extend(alert['behaviors'])
        behavior_stats = Counter(all_behaviors).most_common(5)
        
        dashboard = f"""
╔══════════════════════════════════════════════════════════════════
║              SMART SECURITY DETECTOR - SOC DASHBOARD
║                  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
╠══════════════════════════════════════════════════════════════════
║
║ ALERT SUMMARY
║ ─────────────────────────────────────────────────────────────────
║   Total Events Analyzed: {total_alerts}
║   Actionable Alerts: {actionable}
║   False Positives Filtered: {false_positives}
║   Escalated to Tier 2: {len(self.escalated_alerts)}
║
║ RISK DISTRIBUTION
║ ─────────────────────────────────────────────────────────────────
║   🔴 CRITICAL: {risk_counts.get('CRITICAL', 0):>3} alerts
║   🟠 HIGH:     {risk_counts.get('HIGH', 0):>3} alerts
║   🟡 MEDIUM:   {risk_counts.get('MEDIUM', 0):>3} alerts
║   🟢 LOW:      {risk_counts.get('LOW', 0):>3} alerts
║
║ TOP THREAT SOURCES (by IP)
║ ─────────────────────────────────────────────────────────────────
"""
        
        for i, (ip, count) in enumerate(top_threats, 1):
            dashboard += f"║   {i}. {ip:<20} ({count} alerts)\n"
        
        if not top_threats:
            dashboard += "║   └─ No significant threats detected\n"
        
        dashboard += """║
║ ATTACK PATTERNS DETECTED
║ ─────────────────────────────────────────────────────────────────
"""
        
        for behavior, count in behavior_stats:
            dashboard += f"║   ⚠ {behavior.upper().replace('_', ' '):<30} ({count}x)\n"
        
        if not behavior_stats:
            dashboard += "║   └─ No attack patterns identified\n"
        
        dashboard += """║
║ IMMEDIATE ACTION REQUIRED
║ ─────────────────────────────────────────────────────────────────
"""
        
        critical_alerts = [a for a in self.alerts 
                          if a['risk_level'] in ['CRITICAL', 'HIGH'] 
                          and not a['is_false_positive']][:5]
        
        if critical_alerts:
            for alert in critical_alerts:
                dashboard += f"""║   [{alert['risk_level']}] {alert['event_id']} - {alert['event_type']}
║      Source: {alert['src_ip']} | User: {alert['user']}
║      Score: {alert['final_score']} | Behaviors: {', '.join(alert['behaviors'][:2])}
║
"""
        else:
            dashboard += "║   ✓ No critical alerts requiring immediate action\n║\n"
        
        dashboard += """╚══════════════════════════════════════════════════════════════════
"""
        
        return dashboard
    
    def generate_incident_report(self, alert: Dict) -> Dict:
        """
        Generate detailed incident report for escalation
        Format suitable for ticket systems (ServiceNow, Jira, etc.)
        """
        report = {
            'incident_id': f"INC-{alert['event_id']}",
            'severity': alert['risk_level'],
            'title': f"{alert['risk_level']} - {alert['event_type']} from {alert['src_ip']}",
            'description': self._build_incident_description(alert),
            'affected_assets': [alert.get('destination', 'Unknown')],
            'indicators_of_compromise': {
                'source_ip': alert['src_ip'],
                'user_account': alert['user'],
                'attack_vectors': alert['behaviors']
            },
            'timeline': alert['timestamp'],
            'risk_score': alert['final_score'],
            'recommended_actions': self._get_recommended_actions(alert),
            'analyst_notes': self._generate_analyst_notes(alert)
        }
        
        return report
    
    def _build_incident_description(self, alert: Dict) -> str:
        """Build detailed incident description"""
        desc = f"Security event detected with {alert['risk_level']} severity.\n\n"
        desc += f"Event Type: {alert['event_type']}\n"
        desc += f"Source: {alert['src_ip']} (User: {alert['user']})\n"
        desc += f"Risk Score: {alert['final_score']}/1000\n\n"
        
        if alert['is_anomaly']:
            desc += f"ANOMALY DETECTED: {alert['event_count']} events in 5-minute window\n\n"
        
        if alert['behaviors']:
            desc += "Detected Attack Patterns:\n"
            for behavior in alert['behaviors']:
                desc += f"  - {behavior.replace('_', ' ').title()}\n"
        
        return desc
    
    def _get_recommended_actions(self, alert: Dict) -> List[str]:
        """Generate recommended response actions"""
        actions = []
        
        if 'brute_force' in alert['behaviors']:
            actions.append("Block source IP at firewall")
            actions.append("Force password reset for targeted accounts")
            actions.append("Enable MFA if not already active")
        
        if 'privilege_escalation' in alert['behaviors']:
            actions.append("Review sudo/admin access logs")
            actions.append("Disable compromised account")
            actions.append("Check for unauthorized privilege changes")
        
        if 'lateral_movement' in alert['behaviors']:
            actions.append("Isolate affected systems")
            actions.append("Review authentication logs across network")
            actions.append("Check for persistence mechanisms")
        
        if 'reconnaissance' in alert['behaviors']:
            actions.append("Block scanning IP at perimeter")
            actions.append("Review firewall rules")
            actions.append("Monitor for follow-up attacks")
        
        if alert['risk_level'] == 'CRITICAL':
            actions.insert(0, "IMMEDIATE: Engage incident response team")
        
        return actions if actions else ["Monitor and investigate further"]
    
    def _generate_analyst_notes(self, alert: Dict) -> str:
        """Generate contextual notes for SOC analysts"""
        notes = []
        
        if alert['is_anomaly']:
            notes.append(f"Frequency anomaly: {alert['event_count']} events detected in short timeframe")
        
        if alert['is_false_positive']:
            notes.append(f"Marked as false positive: {alert['fp_reason']}")
        
        if alert['src_ip'].startswith('10.0.0') or alert['src_ip'].startswith('192.168'):
            notes.append("Internal IP - potential insider threat or compromised host")
        else:
            notes.append("External IP - perimeter breach attempt")
        
        return " | ".join(notes) if notes else "Standard detection - investigate as per SOP"
    
    def export_csv_report(self, filename: str):
        """Export alerts to CSV for further analysis"""
        import csv
        
        with open(filename, 'w', newline='') as f:
            fieldnames = ['event_id', 'timestamp', 'src_ip', 'user', 'event_type', 
                         'risk_level', 'final_score', 'behaviors', 'requires_action']
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            
            writer.writeheader()
            for alert in self.alerts:
                row = {k: alert[k] for k in fieldnames if k != 'behaviors'}
                row['behaviors'] = '; '.join(alert['behaviors'])
                writer.writerow(row)
