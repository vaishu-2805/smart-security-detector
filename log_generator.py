"""
Simulated Log Generator
Creates realistic security logs for testing detection capabilities
"""

from datetime import datetime, timedelta
import random
import json


class LogGenerator:
    """Generate realistic security event logs"""
    
    def __init__(self):
        self.event_id_counter = 1000
        
        # Realistic IP pools
        self.legitimate_ips = [
            '192.168.1.10', '192.168.1.15', '192.168.1.20',
            '10.0.0.5', '10.0.0.12', '10.0.0.25'
        ]
        
        self.suspicious_ips = [
            '10.0.0.99', '192.168.100.45', '172.16.99.88',
            '203.0.113.42', '198.51.100.77'
        ]
        
        self.legitimate_users = [
            'jsmith', 'mdavis', 'rwilliams', 'backup_svc', 
            'monitoring_svc', 'developer1'
        ]
        
        self.suspicious_users = [
            'admin', 'root', 'test123', 'administrator'
        ]
    
    def generate_normal_activity(self, count: int = 20) -> list[dict]:
        """Generate normal baseline activity"""
        logs = []
        base_time = datetime.now() - timedelta(hours=2)
        
        for i in range(count):
            timestamp = base_time + timedelta(seconds=random.randint(0, 7200))
            
            event = {
                'event_id': f"EVT-{self.event_id_counter}",
                'timestamp': timestamp.isoformat(),
                'src_ip': random.choice(self.legitimate_ips),
                'dst_ip': '192.168.1.100',
                'user': random.choice(self.legitimate_users),
                'event_type': random.choice([
                    'successful_login',
                    'file_access',
                    'network_connection'
                ]),
                'destination': random.choice(['web-server', 'db-server', 'file-server']),
                'protocol': random.choice(['SSH', 'HTTPS', 'SMB'])
            }
            
            logs.append(event)
            self.event_id_counter += 1
            
        return logs
    
    def generate_brute_force_attack(self, start_time: datetime) -> list[dict]:
        """Generate brute force authentication attack pattern"""
        logs = []
        attacker_ip = random.choice(self.suspicious_ips)
        target_user = random.choice(self.legitimate_users + self.suspicious_users)
        
        # Rapid failed login attempts
        for i in range(12):
            timestamp = start_time + timedelta(seconds=i * 8)
            
            event = {
                'event_id': f"EVT-{self.event_id_counter}",
                'timestamp': timestamp.isoformat(),
                'src_ip': attacker_ip,
                'dst_ip': '192.168.1.100',
                'user': target_user,
                'event_type': 'failed_login',
                'destination': 'auth-server',
                'protocol': 'SSH',
                'failure_reason': 'invalid_password'
            }
            
            logs.append(event)
            self.event_id_counter += 1
        
        # Potentially successful login after brute force
        if random.random() > 0.5:
            timestamp = start_time + timedelta(seconds=100)
            event = {
                'event_id': f"EVT-{self.event_id_counter}",
                'timestamp': timestamp.isoformat(),
                'src_ip': attacker_ip,
                'dst_ip': '192.168.1.100',
                'user': target_user,
                'event_type': 'successful_login',
                'destination': 'auth-server',
                'protocol': 'SSH'
            }
            logs.append(event)
            self.event_id_counter += 1
            
        return logs
    
    def generate_privilege_escalation(self, start_time: datetime) -> list[dict]:
        """Generate privilege escalation attempt"""
        logs = []
        attacker_ip = random.choice(self.suspicious_ips)
        
        # Multiple sudo attempts
        for i in range(6):
            timestamp = start_time + timedelta(seconds=i * 15)
            
            event = {
                'event_id': f"EVT-{self.event_id_counter}",
                'timestamp': timestamp.isoformat(),
                'src_ip': attacker_ip,
                'dst_ip': '192.168.1.50',
                'user': 'developer1',
                'event_type': 'sudo_command',
                'destination': 'web-server',
                'protocol': 'SSH',
                'command': random.choice([
                    '/bin/bash', '/usr/bin/passwd', 
                    '/etc/shadow', 'usermod -aG sudo'
                ])
            }
            
            logs.append(event)
            self.event_id_counter += 1
            
        return logs
    
    def generate_lateral_movement(self, start_time: datetime) -> list[dict]:
        """Generate lateral movement pattern"""
        logs = []
        attacker_ip = random.choice(self.suspicious_ips)
        target_servers = ['192.168.1.50', '192.168.1.51', '192.168.1.52', '192.168.1.53']
        
        # Multiple SSH connections to different servers
        for i, target in enumerate(target_servers):
            timestamp = start_time + timedelta(minutes=i * 3)
            
            event = {
                'event_id': f"EVT-{self.event_id_counter}",
                'timestamp': timestamp.isoformat(),
                'src_ip': attacker_ip,
                'dst_ip': target,
                'user': 'admin',
                'event_type': 'ssh_connection',
                'destination': f'server-{i+1}',
                'protocol': 'SSH',
                'port': 22
            }
            
            logs.append(event)
            self.event_id_counter += 1
            
        return logs
    
    def generate_reconnaissance(self, start_time: datetime) -> list[dict]:
        """Generate network reconnaissance/port scanning"""
        logs = []
        attacker_ip = random.choice(self.suspicious_ips)
        
        # Port scan activity
        for i in range(25):
            timestamp = start_time + timedelta(seconds=i * 2)
            
            event = {
                'event_id': f"EVT-{self.event_id_counter}",
                'timestamp': timestamp.isoformat(),
                'src_ip': attacker_ip,
                'dst_ip': '192.168.1.100',
                'user': 'unknown',
                'event_type': 'port_scan_detected',
                'destination': 'firewall',
                'protocol': 'TCP',
                'port': random.randint(1, 65535)
            }
            
            logs.append(event)
            self.event_id_counter += 1
            
        return logs
    
    def generate_after_hours_activity(self, base_date: datetime) -> list[dict]:
        """Generate suspicious after-hours activity"""
        logs = []
        # Set time to 2:30 AM
        suspicious_time = base_date.replace(hour=2, minute=30, second=0)
        
        attacker_ip = random.choice(self.suspicious_ips)
        
        for i in range(5):
            timestamp = suspicious_time + timedelta(minutes=i * 5)
            
            event = {
                'event_id': f"EVT-{self.event_id_counter}",
                'timestamp': timestamp.isoformat(),
                'src_ip': attacker_ip,
                'dst_ip': '192.168.1.200',
                'user': 'admin',
                'event_type': 'file_access',
                'destination': 'file-server',
                'protocol': 'SMB',
                'file_path': '/sensitive_data/financials.xlsx'
            }
            
            logs.append(event)
            self.event_id_counter += 1
            
        return logs
    
    def generate_mixed_scenario(self) -> list[dict]:
        """Generate a realistic mixed scenario with various attack types"""
        all_logs = []
        base_time = datetime.now() - timedelta(hours=3)
        
        # Normal activity baseline
        all_logs.extend(self.generate_normal_activity(30))
        
        # Brute force attack at T+30min
        all_logs.extend(self.generate_brute_force_attack(base_time + timedelta(minutes=30)))
        
        # More normal activity
        all_logs.extend(self.generate_normal_activity(15))
        
        # Privilege escalation at T+1hr
        all_logs.extend(self.generate_privilege_escalation(base_time + timedelta(hours=1)))
        
        # Lateral movement at T+1.5hr
        all_logs.extend(self.generate_lateral_movement(base_time + timedelta(hours=1, minutes=30)))
        
        # Reconnaissance at T+2hr
        all_logs.extend(self.generate_reconnaissance(base_time + timedelta(hours=2)))
        
        # After hours activity (backdated to 2 AM)
        all_logs.extend(self.generate_after_hours_activity(base_time))
        
        # Sort by timestamp
        all_logs.sort(key=lambda x: x['timestamp'])
        
        return all_logs
    
    def save_to_file(self, logs: list[dict], filename: str):
        """Save logs to JSON file"""
        with open(filename, 'w') as f:
            json.dump(logs, f, indent=2)


# Standalone execution
if __name__ == "__main__":
    generator = LogGenerator()
    
    # Generate comprehensive test scenario
    logs = generator.generate_mixed_scenario()
    
    print(f"Generated {len(logs)} security events")
    generator.save_to_file(logs, "sample_security_logs.json")
    print("Saved to sample_security_logs.json")
