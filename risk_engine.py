"""
Smart Security Detector - Risk Scoring Engine
SOC-style threat detection and risk analysis
"""

from datetime import datetime, timedelta
from collections import defaultdict
from typing import Dict, List, Tuple
import re


class RiskScoreEngine:
    """
    Core engine for calculating risk scores based on security events.
    Uses SOC best practices for threat detection and prioritization.
    """
    
    # Risk thresholds and scoring weights
    SEVERITY_WEIGHTS = {
        'critical': 100,
        'high': 70,
        'medium': 40,
        'low': 10
    }
    
    # Behavioral multipliers
    BEHAVIOR_MULTIPLIERS = {
        'brute_force': 2.0,
        'privilege_escalation': 2.5,
        'lateral_movement': 2.0,
        'data_exfiltration': 3.0,
        'persistence': 2.2,
        'reconnaissance': 1.5
    }
    
    def __init__(self):
        self.event_cache = defaultdict(list)
        self.ip_reputation = {}
        self.user_baseline = {}
        
    def calculate_base_score(self, event: Dict) -> float:
        """Calculate base risk score from event attributes"""
        score = 0.0
        
        # Event type severity
        event_type = event.get('event_type', '').lower()
        if 'failed' in event_type or 'denied' in event_type:
            score += 20
        if 'success' in event_type and 'admin' in event.get('user', '').lower():
            score += 30
        if 'sudo' in event_type or 'privilege' in event_type:
            score += 40
            
        # Time-based scoring (off-hours activity)
        event_time = event.get('timestamp')
        if event_time:
            hour = datetime.fromisoformat(event_time).hour
            if hour < 6 or hour > 22:  # After hours
                score += 15
                
        return score
    
    def detect_frequency_anomaly(self, event: Dict, time_window: int = 300) -> Tuple[bool, int]:
        """
        Detect abnormal frequency of events (threshold-based detection)
        Returns: (is_anomaly, event_count)
        """
        key = f"{event.get('src_ip')}:{event.get('user')}:{event.get('event_type')}"
        current_time = datetime.fromisoformat(event.get('timestamp'))
        
        # Add current event
        self.event_cache[key].append(current_time)
        
        # Filter events within time window
        cutoff_time = current_time - timedelta(seconds=time_window)
        self.event_cache[key] = [t for t in self.event_cache[key] if t > cutoff_time]
        
        event_count = len(self.event_cache[key])
        
        # Threshold-based detection
        thresholds = {
            'failed_login': 5,
            'failed_auth': 5,
            'access_denied': 8,
            'sudo_command': 10,
            'port_scan': 20
        }
        
        event_type = event.get('event_type', '').lower()
        for pattern, threshold in thresholds.items():
            if pattern in event_type and event_count >= threshold:
                return True, event_count
                
        return False, event_count
    
    def analyze_attacker_behavior(self, event: Dict, event_count: int) -> List[str]:
        """
        Analyze attacker behavior patterns
        Returns list of detected attack patterns
        """
        behaviors = []
        src_ip = event.get('src_ip', '')
        user = event.get('user', '')
        event_type = event.get('event_type', '').lower()
        
        # Brute force detection
        if event_count >= 5 and ('failed' in event_type or 'denied' in event_type):
            behaviors.append('brute_force')
            
        # Privilege escalation attempts
        if 'sudo' in event_type or 'admin' in user.lower():
            if event_count >= 3:
                behaviors.append('privilege_escalation')
                
        # Lateral movement indicators
        if 'ssh' in event_type or 'rdp' in event_type:
            if event_count >= 4:
                behaviors.append('lateral_movement')
                
        # Reconnaissance patterns
        if 'port_scan' in event_type or event_count >= 15:
            behaviors.append('reconnaissance')
            
        # Persistence mechanisms
        if 'cron' in event_type or 'scheduled_task' in event_type:
            behaviors.append('persistence')
            
        # Suspicious IP patterns
        if self._is_suspicious_ip(src_ip):
            behaviors.append('suspicious_source')
            
        return behaviors
    
    def _is_suspicious_ip(self, ip: str) -> bool:
        """Check if IP shows suspicious patterns"""
        if not ip:
            return False
            
        # Check against known suspicious patterns
        suspicious_patterns = [
            r'^10\.0\.0\.',  # Simulated threat intel
            r'^192\.168\.100\.',  # Known bad subnet in simulation
            r'^172\.16\.99\.'  # Suspicious range
        ]
        
        for pattern in suspicious_patterns:
            if re.match(pattern, ip):
                return True
                
        return False
    
    def calculate_final_score(self, base_score: float, behaviors: List[str], 
                             event_count: int) -> float:
        """
        Calculate final risk score with behavioral multipliers
        Score range: 0-1000
        """
        final_score = base_score
        
        # Apply behavioral multipliers
        max_multiplier = 1.0
        for behavior in behaviors:
            if behavior in self.BEHAVIOR_MULTIPLIERS:
                max_multiplier = max(max_multiplier, self.BEHAVIOR_MULTIPLIERS[behavior])
        
        final_score *= max_multiplier
        
        # Frequency boost
        if event_count >= 10:
            final_score += (event_count - 10) * 5
        
        # Cap at 1000
        return min(final_score, 1000.0)
    
    def classify_risk(self, score: float) -> str:
        """
        Classify risk level based on score
        SOC standard risk levels
        """
        if score >= 250:
            return 'CRITICAL'
        elif score >= 150:
            return 'HIGH'
        elif score >= 75:
            return 'MEDIUM'
        else:
            return 'LOW'
    
    def is_false_positive(self, event: Dict, risk_level: str) -> Tuple[bool, str]:
        """
        Filter false positives using contextual analysis
        Returns: (is_fp, reason)
        """
        src_ip = event.get('src_ip', '')
        user = event.get('user', '')
        
        # Whitelist known safe IPs
        safe_ips = ['192.168.1.10', '10.0.0.5']
        if src_ip in safe_ips and risk_level == 'LOW':
            return True, "Whitelisted IP - routine activity"
        
        # Service accounts with expected behavior
        service_accounts = ['backup_svc', 'monitoring_svc', 'nagios']
        if user in service_accounts and risk_level in ['LOW', 'MEDIUM']:
            return True, "Service account - expected behavior"
        
        # Known maintenance windows
        event_time = datetime.fromisoformat(event.get('timestamp'))
        if event_time.hour == 2 and 'system' in user.lower():
            return True, "Maintenance window activity"
        
        return False, ""
    
    def analyze_event(self, event: Dict) -> Dict:
        """
        Main analysis function - returns complete risk assessment
        """
        # Calculate base risk score
        base_score = self.calculate_base_score(event)
        
        # Detect frequency anomalies
        is_anomaly, event_count = self.detect_frequency_anomaly(event)
        
        # Analyze attacker behaviors
        behaviors = self.analyze_attacker_behavior(event, event_count)
        
        # Calculate final score
        final_score = self.calculate_final_score(base_score, behaviors, event_count)
        
        # Classify risk
        risk_level = self.classify_risk(final_score)
        
        # Check for false positives
        is_fp, fp_reason = self.is_false_positive(event, risk_level)
        
        return {
            'event_id': event.get('event_id'),
            'timestamp': event.get('timestamp'),
            'src_ip': event.get('src_ip'),
            'user': event.get('user'),
            'event_type': event.get('event_type'),
            'base_score': round(base_score, 2),
            'final_score': round(final_score, 2),
            'risk_level': risk_level,
            'is_anomaly': is_anomaly,
            'event_count': event_count,
            'behaviors': behaviors,
            'is_false_positive': is_fp,
            'fp_reason': fp_reason,
            'requires_action': not is_fp and risk_level in ['HIGH', 'CRITICAL']
        }
