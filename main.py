"""
Smart Security Detector - Main Application
SOC-style Log & Risk Analysis Tool

Usage:
    python main.py                    # Run with default generated logs
    python main.py --logs <file>      # Run with custom log file
    python main.py --demo             # Run demo with detailed output
"""

import json
import sys
from typing import List, Dict
from log_generator import LogGenerator
from risk_engine import RiskScoreEngine
from alert_manager import AlertManager


class SecurityDetector:
    """
    Main orchestrator for security event detection and analysis
    """
    
    def __init__(self):
        self.risk_engine = RiskScoreEngine()
        self.alert_manager = AlertManager()
        self.log_generator = LogGenerator()
        
    def load_logs(self, filename: str = None) -> List[Dict]:
        """Load security logs from file or generate them"""
        if filename:
            try:
                with open(filename, 'r') as f:
                    logs = json.load(f)
                print(f"[+] Loaded {len(logs)} events from {filename}")
                return logs
            except FileNotFoundError:
                print(f"[!] File not found: {filename}")
                print("[*] Generating simulated logs instead...")
        
        # Generate simulated logs
        logs = self.log_generator.generate_mixed_scenario()
        print(f"[+] Generated {len(logs)} simulated security events")
        
        # Save for reference
        self.log_generator.save_to_file(logs, 'generated_logs.json')
        print("[+] Saved to generated_logs.json")
        
        return logs
    
    def analyze_logs(self, logs: List[Dict], verbose: bool = False):
        """
        Main analysis pipeline
        Process logs through risk engine and alert manager
        """
        print("\n" + "="*70)
        print("ANALYZING SECURITY EVENTS")
        print("="*70)
        
        for i, log_entry in enumerate(logs, 1):
            # Analyze each event through risk engine
            analyzed_event = self.risk_engine.analyze_event(log_entry)
            
            # Add to alert manager
            self.alert_manager.add_alert(analyzed_event)
            
            # Show progress
            if verbose and analyzed_event['requires_action']:
                print(f"\n[!] High-Priority Alert Detected:")
                print(f"    Event: {analyzed_event['event_id']}")
                print(f"    Risk: {analyzed_event['risk_level']} ({analyzed_event['final_score']})")
                print(f"    Source: {analyzed_event['src_ip']} -> {analyzed_event['user']}")
            elif i % 20 == 0:
                print(f"[*] Processed {i}/{len(logs)} events...")
        
        print(f"\n[✓] Analysis complete: {len(logs)} events processed")
        print(f"[✓] Alerts generated: {len(self.alert_manager.alerts)}")
        print(f"[✓] Escalated: {len(self.alert_manager.escalated_alerts)}")
        print(f"[✓] False positives filtered: {len(self.alert_manager.suppressed_alerts)}")
    
    def generate_reports(self, detailed: bool = False):
        """Generate SOC dashboard and detailed reports"""
        print("\n" + "="*70)
        print("GENERATING SECURITY REPORTS")
        print("="*70 + "\n")
        
        # Main SOC Dashboard
        dashboard = self.alert_manager.generate_soc_dashboard()
        print(dashboard)
        
        # Save dashboard to file
        with open('soc_dashboard.txt', 'w', encoding='utf-8') as f:
            f.write(dashboard)
        print("\n[+] Dashboard saved to soc_dashboard.txt")
        
        # Export CSV for analysis
        self.alert_manager.export_csv_report('alerts_export.csv')
        print("[+] Alert data exported to alerts_export.csv")
        
        if detailed:
            self._generate_detailed_reports()
    
    def _generate_detailed_reports(self):
        """Generate detailed reports for high-priority alerts"""
        print("\n" + "="*70)
        print("DETAILED ALERT REPORTS (Top 5 Critical/High)")
        print("="*70 + "\n")
        
        # Get prioritized alerts
        prioritized = self.alert_manager.prioritize_alerts()
        top_alerts = [a for a in prioritized 
                     if a['risk_level'] in ['CRITICAL', 'HIGH']][:5]
        
        if not top_alerts:
            print("[✓] No critical or high-severity alerts found.")
            return
        
        for alert in top_alerts:
            print(self.alert_manager.generate_alert_summary(alert))
            print()
            
            # Generate incident report
            incident_report = self.alert_manager.generate_incident_report(alert)
            
            print(f"INCIDENT REPORT: {incident_report['incident_id']}")
            print("-" * 70)
            print(f"Title: {incident_report['title']}")
            print(f"\nDescription:\n{incident_report['description']}")
            print(f"\nRecommended Actions:")
            for action in incident_report['recommended_actions']:
                print(f"  • {action}")
            print(f"\nAnalyst Notes: {incident_report['analyst_notes']}")
            print("\n" + "="*70 + "\n")
    
    def run_demo(self):
        """Run comprehensive demo with all features"""
        print("""
╔══════════════════════════════════════════════════════════════════
║     SMART SECURITY DETECTOR - SOC LOG & RISK ANALYSIS TOOL
║                     Demo Mode - Full Analysis
╚══════════════════════════════════════════════════════════════════
""")
        
        # Generate and load logs
        logs = self.load_logs()
        
        # Analyze with verbose output
        self.analyze_logs(logs, verbose=True)
        
        # Generate comprehensive reports
        self.generate_reports(detailed=True)
        
        print("""
╔══════════════════════════════════════════════════════════════════
║                        DEMO COMPLETE
║  
║  Generated Files:
║    • generated_logs.json      - Simulated security events
║    • soc_dashboard.txt        - SOC dashboard summary
║    • alerts_export.csv        - Alert data for analysis
║  
║  Use these outputs for your portfolio and interview discussions!
╚══════════════════════════════════════════════════════════════════
""")


def main():
    """Main entry point"""
    detector = SecurityDetector()
    
    # Parse simple command line arguments
    if '--demo' in sys.argv:
        detector.run_demo()
    elif '--logs' in sys.argv:
        try:
            idx = sys.argv.index('--logs')
            logfile = sys.argv[idx + 1]
            logs = detector.load_logs(logfile)
            detector.analyze_logs(logs)
            detector.generate_reports(detailed=False)
        except (IndexError, ValueError):
            print("Usage: python main.py --logs <filename>")
            sys.exit(1)
    else:
        # Default: quick analysis
        logs = detector.load_logs()
        detector.analyze_logs(logs)
        detector.generate_reports(detailed=False)


if __name__ == "__main__":
    main()
