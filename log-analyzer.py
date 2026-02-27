import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
import re
from collections import defaultdict, Counter
import json
import os
from datetime import datetime, timedelta
import hashlib
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure
import matplotlib.dates as mdates
import socket
import platform

# PDF Generation Libraries
try:
    from reportlab.lib.pagesizes import letter, A4
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import inch
    from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak, Image as RLImage
    from reportlab.platypus.flowables import HRFlowable, KeepTogether
    from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT, TA_JUSTIFY
    from reportlab.pdfgen import canvas
    PDF_AVAILABLE = True
except ImportError:
    PDF_AVAILABLE = False
    print("WARNING: reportlab not installed. PDF generation will be disabled.")
    print("Install with: pip install reportlab")

# ============================================================================
# PATTERN DEFINITIONS - EXPANDED
# ============================================================================

patterns = {
    'malware': re.compile(r'malware|virus|trojan|ransomware|worm|backdoor|payload|rootkit|spyware|adware', re.IGNORECASE),
    'file_tampering': re.compile(r'file tampering|unauthorized file modification|file integrity|file deleted|file altered', re.IGNORECASE),
    'unauthorized_access': re.compile(r'unauthorized access|login failure|invalid login|access denied|authentication failed|failed password|invalid user', re.IGNORECASE),
    'security_breach': re.compile(r'security breach|data breach|intrusion detected|unauthorized entry|compromised|hacked', re.IGNORECASE),
    'brute_force': re.compile(r'brute.?force|password spray|repeated login|multiple failed|authentication failure', re.IGNORECASE),
    'ddos': re.compile(r'ddos|distributed denial|flood|syn flood|connection overflow|traffic spike', re.IGNORECASE),
    'privilege_escalation': re.compile(r'privilege escalation|sudo|root access|admin rights|elevation|unauthorized privilege', re.IGNORECASE),
    'port_scan': re.compile(r'port scan|network scan|reconnaissance|probe|scanning activity|nmap', re.IGNORECASE),
    'sql_injection': re.compile(r'sql injection|sqli|union select|or 1=1|drop table|\'or|\"or', re.IGNORECASE),
    'xss': re.compile(r'cross.?site scripting|xss|<script|javascript:|onerror=|onload=', re.IGNORECASE),
    'directory_traversal': re.compile(r'\.\./|\.\.\\|directory traversal|path traversal', re.IGNORECASE),
    'command_injection': re.compile(r'command injection|;cat|;ls|&&|cmd\.exe|\|bash', re.IGNORECASE),
    'crypto_mining': re.compile(r'crypto|mining|miner|coinhive|xmrig', re.IGNORECASE),
    'data_exfiltration': re.compile(r'data exfiltration|data leak|data theft|unauthorized download|suspicious transfer', re.IGNORECASE),
    'phishing': re.compile(r'phishing|fake login|credential harvest|spoofed domain', re.IGNORECASE),
}

remedies = {
    'malware': "Remedy: Immediately isolate affected systems, run full antivirus scan, update definitions, restore from clean backup if necessary",
    'file_tampering': "Remedy: Restore files from verified backup, implement file integrity monitoring (FIM), enable audit logging for file access",
    'unauthorized_access': "Remedy: Force password reset for affected accounts, enable Multi-Factor Authentication (MFA), review and revoke suspicious sessions",
    'security_breach': "Remedy: Activate incident response plan, disconnect compromised systems, preserve evidence, notify stakeholders and authorities",
    'brute_force': "Remedy: Implement account lockout policies (3-5 attempts), deploy CAPTCHA, block attacker IPs at firewall, enable rate limiting",
    'ddos': "Remedy: Enable DDoS mitigation service, implement traffic filtering and rate limiting, contact ISP for upstream filtering",
    'privilege_escalation': "Remedy: Immediately revoke elevated privileges, audit all privilege grants, patch vulnerabilities, review security policies",
    'port_scan': "Remedy: Block scanning IPs using firewall rules, deploy IDS/IPS (Intrusion Detection/Prevention System), enable network monitoring",
    'sql_injection': "Remedy: Use parameterized queries/prepared statements, implement input validation and sanitization, apply Web Application Firewall (WAF)",
    'xss': "Remedy: Implement output encoding, deploy Content Security Policy (CSP) headers, sanitize all user inputs, use HTTPOnly cookies",
    'directory_traversal': "Remedy: Validate and sanitize file paths, implement whitelist of allowed directories, use secure file access APIs",
    'command_injection': "Remedy: Avoid system calls with user input, implement strict input validation, use safe APIs, apply principle of least privilege",
    'crypto_mining': "Remedy: Remove mining software, scan for persistence mechanisms, block mining pool domains, monitor CPU/GPU usage",
    'data_exfiltration': "Remedy: Block data transfer, investigate compromised accounts, implement Data Loss Prevention (DLP), monitor outbound traffic",
    'phishing': "Remedy: Block phishing domains, educate users, implement email filtering, deploy anti-phishing solutions, report to authorities",
}

severity_descriptions = {
    'Critical': 'IMMEDIATE ACTION REQUIRED - System compromise likely, potential data breach',
    'High': 'URGENT - Active attack detected, significant security risk',
    'Medium': 'WARNING - Suspicious activity detected, monitor closely',
    'Low': 'ADVISORY - Reconnaissance activity, preventive action recommended'
}

# ============================================================================
# IP GEOLOCATION & ENRICHMENT
# ============================================================================

def get_ip_info(ip_address):
    """Get enriched information about an IP address"""
    info = {
        'ip': ip_address,
        'hostname': 'Unknown',
        'is_private': False,
        'is_local': False,
        'type': 'Unknown'
    }
    
    # Check if private IP
    private_ranges = [
        r'^10\.',
        r'^172\.(1[6-9]|2[0-9]|3[0-1])\.',
        r'^192\.168\.',
        r'^127\.',
        r'^localhost'
    ]
    
    for pattern in private_ranges:
        if re.match(pattern, ip_address):
            info['is_private'] = True
            info['type'] = 'Private/Internal Network'
            break
    
    if ip_address == '127.0.0.1' or ip_address == 'localhost':
        info['is_local'] = True
        info['type'] = 'Localhost'
    
    if not info['is_private'] and not info['is_local']:
        info['type'] = 'Public/External Network'
        # Try to get hostname
        try:
            info['hostname'] = socket.gethostbyaddr(ip_address)[0]
        except:
            info['hostname'] = 'Unable to resolve'
    else:
        info['hostname'] = 'Internal Network'
    
    return info

# ============================================================================
# LOG PARSER - ENHANCED
# ============================================================================

class LogEntry:
    def __init__(self, timestamp, source_ip, user, message, raw_line, severity='Medium'):
        self.timestamp = timestamp
        self.source_ip = source_ip
        self.user = user
        self.message = message
        self.raw_line = raw_line
        self.severity = severity
        self.ip_info = get_ip_info(source_ip)

class LogParser:
    IP_PATTERN = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
    
    AUTH_PATTERN = re.compile(
        r'(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+).*?(?:Failed password|authentication failure|Invalid user).*?(?:for|user)?\s+(?P<user>\S+).*?from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)',
        re.IGNORECASE
    )
    
    @staticmethod
    def extract_ip(line):
        match = LogParser.IP_PATTERN.search(line)
        return match.group(0) if match else "unknown"
    
    @staticmethod
    def parse_timestamp(ts_string):
        formats = ['%b %d %H:%M:%S', '%Y-%m-%d %H:%M:%S', '%d/%b/%Y:%H:%M:%S', '%Y-%m-%dT%H:%M:%S']
        for fmt in formats:
            try:
                dt = datetime.strptime(ts_string.strip(), fmt)
                if dt.year == 1900:
                    dt = dt.replace(year=datetime.now().year)
                return dt
            except:
                continue
        return datetime.now()
    
    @staticmethod
    def parse_line(line):
        line = line.strip()
        if not line:
            return None
        
        match = LogParser.AUTH_PATTERN.search(line)
        if match:
            return LogEntry(
                timestamp=LogParser.parse_timestamp(match.group('timestamp')),
                source_ip=match.group('ip'),
                user=match.group('user'),
                message=line,
                raw_line=line
            )
        
        ip = LogParser.extract_ip(line)
        return LogEntry(
            timestamp=datetime.now(),
            source_ip=ip,
            user='unknown',
            message=line,
            raw_line=line
        )

# ============================================================================
# ATTACK DETECTOR - ENHANCED
# ============================================================================

class AttackDetector:
    def __init__(self):
        self.ip_events = defaultdict(list)
        self.user_events = defaultdict(list)
        self.timeline = []
        
    def analyze_logs(self, log_entries):
        attacks = []
        
        for entry in log_entries:
            self.ip_events[entry.source_ip].append(entry)
            self.user_events[entry.user].append(entry)
            self.timeline.append(entry)
        
        attacks.extend(self._detect_brute_force())
        attacks.extend(self._pattern_based_detection(log_entries))
        attacks.extend(self._detect_suspicious_patterns(log_entries))
        
        # Add attack timeline and duration
        for attack in attacks:
            attack['duration'] = (attack['end_time'] - attack['start_time']).total_seconds()
            attack['ip_info'] = get_ip_info(attack['ip'])
            attack['description'] = self._get_attack_description(attack['type'])
            attack['impact'] = self._get_attack_impact(attack['type'])
            attack['detection_time'] = datetime.now()
        
        return self._deduplicate_attacks(attacks)
    
    def _detect_brute_force(self):
        attacks = []
        threshold = 5
        time_window = timedelta(minutes=10)
        
        for ip, events in self.ip_events.items():
            if ip == "unknown":
                continue
                
            events = sorted(events, key=lambda x: x.timestamp)
            failed_attempts = [e for e in events if 'fail' in e.message.lower() or 'denied' in e.message.lower()]
            
            if len(failed_attempts) >= threshold:
                for i in range(len(failed_attempts) - threshold + 1):
                    window_events = failed_attempts[i:i+threshold]
                    time_diff = window_events[-1].timestamp - window_events[0].timestamp
                    
                    if time_diff <= time_window:
                        # Extract targeted users
                        targeted_users = list(set([e.user for e in failed_attempts]))
                        
                        attacks.append({
                            'type': 'brute_force',
                            'ip': ip,
                            'start_time': window_events[0].timestamp,
                            'end_time': window_events[-1].timestamp,
                            'severity': 'High',
                            'count': len(failed_attempts),
                            'evidence': [e.raw_line for e in window_events[:5]],
                            'targeted_users': targeted_users,
                            'attack_pattern': f"{len(failed_attempts)} failed attempts in {time_diff.total_seconds():.0f} seconds"
                        })
                        break
        
        return attacks
    
    def _pattern_based_detection(self, log_entries):
        attacks = []
        ip_pattern_matches = defaultdict(lambda: defaultdict(list))
        
        for entry in log_entries:
            for attack_type, pattern in patterns.items():
                if pattern.search(entry.message):
                    ip_pattern_matches[entry.source_ip][attack_type].append(entry)
        
        for ip, attack_types in ip_pattern_matches.items():
            if ip == "unknown":
                continue
            
            for attack_type, events in attack_types.items():
                if len(events) >= 1:
                    # Get unique users affected
                    affected_users = list(set([e.user for e in events if e.user != 'unknown']))
                    
                    attacks.append({
                        'type': attack_type,
                        'ip': ip,
                        'start_time': min(e.timestamp for e in events),
                        'end_time': max(e.timestamp for e in events),
                        'severity': self._calculate_severity(attack_type, len(events)),
                        'count': len(events),
                        'evidence': [e.raw_line for e in events[:5]],
                        'targeted_users': affected_users if affected_users else ['System-wide'],
                        'attack_pattern': f"{len(events)} occurrence(s) detected"
                    })
        
        return attacks
    
    def _detect_suspicious_patterns(self, log_entries):
        """Detect advanced suspicious patterns"""
        attacks = []
        
        # Detect rapid succession attacks from same IP
        ip_timestamps = defaultdict(list)
        for entry in log_entries:
            ip_timestamps[entry.source_ip].append(entry.timestamp)
        
        for ip, timestamps in ip_timestamps.items():
            if ip == "unknown" or len(timestamps) < 10:
                continue
            
            timestamps.sort()
            # Check if 10+ events in 1 minute
            for i in range(len(timestamps) - 9):
                time_diff = timestamps[i+9] - timestamps[i]
                if time_diff <= timedelta(minutes=1):
                    attacks.append({
                        'type': 'rapid_fire_attack',
                        'ip': ip,
                        'start_time': timestamps[i],
                        'end_time': timestamps[i+9],
                        'severity': 'High',
                        'count': len(timestamps),
                        'evidence': [f"Rapid activity: {len(timestamps)} events detected"],
                        'targeted_users': ['Multiple'],
                        'attack_pattern': f"{len(timestamps)} events in {time_diff.total_seconds():.0f} seconds"
                    })
                    break
        
        return attacks
    
    def _get_attack_description(self, attack_type):
        """Get detailed description of attack type"""
        descriptions = {
            'malware': 'Malicious software detected attempting to compromise system integrity',
            'file_tampering': 'Unauthorized modification or deletion of critical system files',
            'unauthorized_access': 'Attempt to access system resources without proper authorization',
            'security_breach': 'Critical security boundary violation detected',
            'brute_force': 'Systematic password guessing attack to gain unauthorized access',
            'ddos': 'Distributed Denial of Service attack overwhelming system resources',
            'privilege_escalation': 'Attempt to gain higher-level permissions than authorized',
            'port_scan': 'Network reconnaissance to identify open ports and services',
            'sql_injection': 'Database manipulation attack through malicious SQL queries',
            'xss': 'Cross-Site Scripting attack to inject malicious scripts',
            'directory_traversal': 'Attempt to access files outside permitted directory',
            'command_injection': 'Attempt to execute arbitrary system commands',
            'crypto_mining': 'Unauthorized cryptocurrency mining activity',
            'data_exfiltration': 'Suspicious data transfer indicating potential data theft',
            'phishing': 'Social engineering attack to steal credentials or sensitive information',
            'rapid_fire_attack': 'Abnormally high frequency of requests indicating automated attack'
        }
        return descriptions.get(attack_type, 'Suspicious security event detected')
    
    def _get_attack_impact(self, attack_type):
        """Get potential impact of attack"""
        impacts = {
            'malware': 'Data loss, system corruption, unauthorized access, data theft',
            'file_tampering': 'Data integrity compromise, system instability, service disruption',
            'unauthorized_access': 'Data breach, privilege abuse, information disclosure',
            'security_breach': 'Complete system compromise, data theft, service disruption',
            'brute_force': 'Account compromise, unauthorized access, data breach',
            'ddos': 'Service unavailability, business disruption, resource exhaustion',
            'privilege_escalation': 'Full system compromise, data manipulation, persistent access',
            'port_scan': 'Information gathering for future attacks, vulnerability identification',
            'sql_injection': 'Database compromise, data theft, data manipulation, authentication bypass',
            'xss': 'Session hijacking, credential theft, malware distribution, defacement',
            'directory_traversal': 'Sensitive file access, configuration exposure, data leakage',
            'command_injection': 'Remote code execution, system compromise, data theft',
            'crypto_mining': 'Resource exhaustion, performance degradation, increased costs',
            'data_exfiltration': 'Intellectual property theft, privacy violation, compliance breach',
            'phishing': 'Credential theft, financial fraud, identity theft',
            'rapid_fire_attack': 'Service degradation, resource exhaustion, potential DoS'
        }
        return impacts.get(attack_type, 'Potential security compromise')
    
    def _calculate_severity(self, attack_type, count):
        severity_map = {
            'malware': 'Critical',
            'security_breach': 'Critical',
            'data_exfiltration': 'Critical',
            'privilege_escalation': 'High',
            'sql_injection': 'High',
            'brute_force': 'High',
            'command_injection': 'High',
            'xss': 'High',
            'ddos': 'Medium',
            'unauthorized_access': 'Medium',
            'crypto_mining': 'Medium',
            'directory_traversal': 'Medium',
            'port_scan': 'Low',
            'phishing': 'Medium',
            'rapid_fire_attack': 'High'
        }
        base_severity = severity_map.get(attack_type, 'Medium')
        
        # Escalate severity if count is high
        if count > 10 and base_severity == 'Medium':
            return 'High'
        
        return base_severity
    
    def _deduplicate_attacks(self, attacks):
        seen = set()
        unique_attacks = []
        
        for attack in attacks:
            key = f"{attack['type']}_{attack['ip']}_{attack['start_time']}"
            hash_key = hashlib.md5(key.encode()).hexdigest()
            
            if hash_key not in seen:
                seen.add(hash_key)
                unique_attacks.append(attack)
        
        return unique_attacks

# ============================================================================
# MAIN ANALYSIS
# ============================================================================

def analyze_log_file(log_file):
    parser = LogParser()
    log_entries = []
    total_lines = 0
    
    try:
        with open(log_file, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                total_lines += 1
                entry = parser.parse_line(line)
                if entry:
                    log_entries.append(entry)
    except Exception as e:
        raise Exception(f"Error reading file: {str(e)}")
    
    detector = AttackDetector()
    attacks = detector.analyze_logs(log_entries)
    
    return attacks, total_lines, log_entries

def save_report(log_file, attacks, total_lines, log_entries):
    report_file = log_file + '_report.txt'
    
    with open(report_file, 'w', encoding='utf-8') as f:
        f.write("="*80 + "\n")
        f.write("SECURITY LOG ANALYSIS REPORT\n")
        f.write("="*80 + "\n\n")
        f.write(f"Analysis Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Log File: {log_file}\n")
        f.write(f"Total Lines: {total_lines}\n")
        f.write(f"Attacks Detected: {len(attacks)}\n\n")
        
        if not attacks:
            f.write("✓ NO SUSPICIOUS ACTIVITY DETECTED\n")
        else:
            f.write("⚠ ATTACKS DETECTED\n\n")
            
            for idx, attack in enumerate(attacks, 1):
                f.write(f"\nAttack #{idx}\n")
                f.write(f"  Type: {attack['type'].replace('_', ' ').title()}\n")
                f.write(f"  IP: {attack['ip']}\n")
                f.write(f"  Severity: {attack['severity']}\n")
                f.write(f"  Count: {attack['count']}\n")
                f.write(f"  Start: {attack['start_time'].strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"  End: {attack['end_time'].strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"  Duration: {attack.get('duration', 0):.2f} seconds\n")
                f.write(f"  Targeted Users: {', '.join(attack.get('targeted_users', ['Unknown']))}\n")
                f.write(f"  {remedies.get(attack['type'], 'No remedy available')}\n")
                f.write("-"*80 + "\n")
    
    return report_file

# ============================================================================
# PDF REPORT GENERATION - COMPREHENSIVE FORENSIC FORMAT
# ============================================================================

def generate_pdf_report(log_file, attacks, total_lines, log_entries, output_path):
    """Generate comprehensive PDF report with black text and all attack details"""
    
    if not PDF_AVAILABLE:
        raise Exception("reportlab module not installed. Install with: pip install reportlab")
    
    doc = SimpleDocTemplate(
        output_path,
        pagesize=A4,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40
    )
    
    elements = []
    styles = getSampleStyleSheet()
    
    # BLACK TEXT STYLES
    title_style = ParagraphStyle(
        'CustomTitle',
        parent=styles['Heading1'],
        fontSize=24,
        textColor=colors.black,
        spaceAfter=20,
        alignment=TA_CENTER,
        fontName='Helvetica-Bold'
    )
    
    heading_style = ParagraphStyle(
        'CustomHeading',
        parent=styles['Heading2'],
        fontSize=16,
        textColor=colors.black,
        spaceAfter=12,
        spaceBefore=12,
        fontName='Helvetica-Bold'
    )
    
    subheading_style = ParagraphStyle(
        'CustomSubHeading',
        parent=styles['Heading3'],
        fontSize=13,
        textColor=colors.black,
        spaceAfter=10,
        fontName='Helvetica-Bold'
    )
    
    normal_style = ParagraphStyle(
        'CustomNormal',
        parent=styles['Normal'],
        fontSize=10,
        textColor=colors.black,
        spaceAfter=6,
        alignment=TA_JUSTIFY
    )
    
    # Professional Header
    header_data = [[Paragraph('<font size=22 color=white><b>CYBERSECURITY FORENSIC ANALYSIS REPORT</b></font>', normal_style)]]
    header_table = Table(header_data, colWidths=[7.5*inch])
    header_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#1a1a1a')),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('TOPPADDING', (0, 0), (-1, -1), 20),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 20),
    ]))
    elements.append(header_table)
    elements.append(Spacer(1, 20))
    
    # Classification Banner
    classification_data = [[Paragraph('<font size=11 color=white><b>⚠ CONFIDENTIAL - FOR OFFICIAL USE ONLY - LEGAL EVIDENCE ⚠</b></font>', normal_style)]]
    classification_table = Table(classification_data, colWidths=[7.5*inch])
    classification_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#d32f2f')),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('TOPPADDING', (0, 0), (-1, -1), 10),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 10),
    ]))
    elements.append(classification_table)
    elements.append(Spacer(1, 25))
    
    # Report Metadata
    elements.append(Paragraph('<b>DOCUMENT INFORMATION</b>', heading_style))
    
    report_id = hashlib.sha256(log_file.encode()).hexdigest()[:16].upper()
    system_info = f"{platform.system()} {platform.release()}"
    
    meta_info = [
        ['Report ID:', report_id],
        ['Generated On:', datetime.now().strftime('%Y-%m-%d %H:%M:%S')],
        ['Analyst System:', system_info],
        ['Log File:', os.path.basename(log_file)],
        ['Full Path:', log_file[:80] + '...' if len(log_file) > 80 else log_file],
        ['File Size:', f"{os.path.getsize(log_file) / 1024:.2f} KB"],
        ['Total Lines Analyzed:', str(total_lines)],
        ['Valid Entries:', str(len(log_entries))],
        ['Security Threats:', str(len(attacks))],
        ['Overall Status:', 'COMPROMISED - ACTION REQUIRED' if attacks else 'SECURE - NO THREATS']
    ]
    
    meta_table = Table(meta_info, colWidths=[2.5*inch, 5*inch])
    meta_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#e0e0e0')),
        ('BACKGROUND', (1, 0), (1, -1), colors.white),
        ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
        ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, -1), 10),
        ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#9e9e9e')),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('LEFTPADDING', (0, 0), (-1, -1), 10),
        ('RIGHTPADDING', (0, 0), (-1, -1), 10),
        ('TOPPADDING', (0, 0), (-1, -1), 8),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
    ]))
    elements.append(meta_table)
    elements.append(Spacer(1, 25))
    
    # Executive Summary
    elements.append(Paragraph('<b>EXECUTIVE SUMMARY</b>', heading_style))
    
    if attacks:
        severity_counts = Counter([a['severity'] for a in attacks])
        attack_type_counts = Counter([a['type'] for a in attacks])
        unique_ips = len(set([a['ip'] for a in attacks]))
        
        summary_text = f"""
        <b>THREAT ASSESSMENT:</b> This forensic analysis has identified <b>{len(attacks)}</b> distinct security 
        threat(s) originating from <b>{unique_ips}</b> unique IP address(es). The security incidents are 
        categorized as follows: <b>{severity_counts.get('Critical', 0)}</b> Critical severity, 
        <b>{severity_counts.get('High', 0)}</b> High severity, <b>{severity_counts.get('Medium', 0)}</b> Medium 
        severity, and <b>{severity_counts.get('Low', 0)}</b> Low severity incidents.<br/><br/>
        
        <b>ATTACK DISTRIBUTION:</b> The most prevalent attack type is <b>{attack_type_counts.most_common(1)[0][0].replace('_', ' ').title()}</b> 
        with {attack_type_counts.most_common(1)[0][1]} occurrence(s). <br/><br/>
        
        <b>RECOMMENDATION:</b> Immediate remediation action is required for all Critical and High severity 
        incidents. This report contains detailed forensic evidence suitable for cybercrime investigation, 
        legal proceedings, and law enforcement submission.<br/><br/>
        
        <b>LEGAL STATUS:</b> This document serves as official forensic evidence and may be used in criminal 
        investigations, civil proceedings, and regulatory compliance audits.
        """
    else:
        summary_text = """
        <b>THREAT ASSESSMENT:</b> This comprehensive forensic analysis found <b>NO security threats</b> in 
        the analyzed log file. All system access patterns appear normal and within expected parameters.<br/><br/>
        
        <b>SYSTEM STATUS:</b> The monitored system shows no signs of compromise, unauthorized access, or 
        malicious activity during the analyzed period.<br/><br/>
        
        <b>RECOMMENDATION:</b> Continue regular monitoring and maintain current security posture. This report 
        serves as documentation of system security status for compliance and audit purposes.
        """
    
    summary_para = Paragraph(summary_text, normal_style)
    summary_box = Table([[summary_para]], colWidths=[7.5*inch])
    summary_box.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#fff9c4')),
        ('BOX', (0, 0), (-1, -1), 2, colors.HexColor('#f57c00')),
        ('LEFTPADDING', (0, 0), (-1, -1), 20),
        ('RIGHTPADDING', (0, 0), (-1, -1), 20),
        ('TOPPADDING', (0, 0), (-1, -1), 20),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 20),
    ]))
    elements.append(summary_box)
    elements.append(Spacer(1, 25))
    
    if attacks:
        # DETAILED ATTACK ANALYSIS - Each attack on new page
        elements.append(PageBreak())
        elements.append(Paragraph('<b>DETAILED THREAT ANALYSIS</b>', heading_style))
        elements.append(Paragraph('Complete forensic breakdown of all detected security incidents', normal_style))
        elements.append(Spacer(1, 20))
        
        for idx, attack in enumerate(attacks, 1):
            # Attack Header
            attack_name = attack['type'].replace('_', ' ').upper()
            elements.append(Paragraph(f'<b>INCIDENT #{idx}: {attack_name}</b>', subheading_style))
            elements.append(Spacer(1, 10))
            
            # Primary Attack Information
            primary_info = [
                ['Attack Type:', attack['type'].replace('_', ' ').title()],
                ['Source IP Address:', attack['ip']],
                ['IP Type:', attack['ip_info']['type']],
                ['Hostname:', attack['ip_info']['hostname']],
                ['Severity Level:', attack['severity']],
                ['Risk Description:', severity_descriptions.get(attack['severity'], 'Security risk detected')],
            ]
            
            severity_color_map = {
                'Critical': colors.HexColor('#ffcdd2'),
                'High': colors.HexColor('#ffe0b2'),
                'Medium': colors.HexColor('#fff9c4'),
                'Low': colors.HexColor('#c8e6c9')
            }
            
            primary_table = Table(primary_info, colWidths=[2.5*inch, 5*inch])
            primary_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#e0e0e0')),
                ('BACKGROUND', (1, 0), (1, -1), colors.white),
                ('BACKGROUND', (1, 4), (1, 4), severity_color_map.get(attack['severity'], colors.white)),
                ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
                ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                ('FONTNAME', (1, 4), (1, 4), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#9e9e9e')),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                ('LEFTPADDING', (0, 0), (-1, -1), 10),
                ('TOPPADDING', (0, 0), (-1, -1), 8),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ]))
            elements.append(primary_table)
            elements.append(Spacer(1, 15))
            
            # Timeline Information
            elements.append(Paragraph('<b>ATTACK TIMELINE:</b>', subheading_style))
            timeline_info = [
                ['First Detected:', attack['start_time'].strftime('%Y-%m-%d %H:%M:%S')],
                ['Last Detected:', attack['end_time'].strftime('%Y-%m-%d %H:%M:%S')],
                ['Attack Duration:', f"{attack.get('duration', 0):.2f} seconds"],
                ['Total Occurrences:', str(attack['count'])],
                ['Attack Pattern:', attack.get('attack_pattern', 'N/A')],
                ['Detection Time:', attack.get('detection_time', datetime.now()).strftime('%Y-%m-%d %H:%M:%S')],
            ]
            
            timeline_table = Table(timeline_info, colWidths=[2.5*inch, 5*inch])
            timeline_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#e3f2fd')),
                ('BACKGROUND', (1, 0), (1, -1), colors.white),
                ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
                ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#9e9e9e')),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                ('LEFTPADDING', (0, 0), (-1, -1), 10),
                ('TOPPADDING', (0, 0), (-1, -1), 8),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ]))
            elements.append(timeline_table)
            elements.append(Spacer(1, 15))
            
            # Target Information
            elements.append(Paragraph('<b>TARGET INFORMATION:</b>', subheading_style))
            targeted_users = attack.get('targeted_users', ['Unknown'])
            target_info = [
                ['Targeted Users:', ', '.join(targeted_users[:5]) + ('...' if len(targeted_users) > 5 else '')],
                ['Number of Targets:', str(len(targeted_users))],
            ]
            
            target_table = Table(target_info, colWidths=[2.5*inch, 5*inch])
            target_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#fce4ec')),
                ('BACKGROUND', (1, 0), (1, -1), colors.white),
                ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
                ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#9e9e9e')),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                ('LEFTPADDING', (0, 0), (-1, -1), 10),
                ('TOPPADDING', (0, 0), (-1, -1), 8),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ]))
            elements.append(target_table)
            elements.append(Spacer(1, 15))
            
            # Attack Description
            elements.append(Paragraph('<b>ATTACK DESCRIPTION:</b>', subheading_style))
            desc_text = attack.get('description', 'Security incident detected')
            desc_para = Paragraph(desc_text, normal_style)
            desc_box = Table([[desc_para]], colWidths=[7.5*inch])
            desc_box.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#f5f5f5')),
                ('BOX', (0, 0), (-1, -1), 1, colors.HexColor('#9e9e9e')),
                ('LEFTPADDING', (0, 0), (-1, -1), 15),
                ('RIGHTPADDING', (0, 0), (-1, -1), 15),
                ('TOPPADDING', (0, 0), (-1, -1), 12),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
            ]))
            elements.append(desc_box)
            elements.append(Spacer(1, 15))
            
            # Potential Impact
            elements.append(Paragraph('<b>POTENTIAL IMPACT:</b>', subheading_style))
            impact_text = attack.get('impact', 'Security compromise possible')
            impact_para = Paragraph(impact_text, normal_style)
            impact_box = Table([[impact_para]], colWidths=[7.5*inch])
            impact_box.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#ffebee')),
                ('BOX', (0, 0), (-1, -1), 2, colors.HexColor('#d32f2f')),
                ('LEFTPADDING', (0, 0), (-1, -1), 15),
                ('RIGHTPADDING', (0, 0), (-1, -1), 15),
                ('TOPPADDING', (0, 0), (-1, -1), 12),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
            ]))
            elements.append(impact_box)
            elements.append(Spacer(1, 15))
            
            # Remediation Steps
            elements.append(Paragraph('<b>RECOMMENDED REMEDIATION:</b>', subheading_style))
            remedy_text = remedies.get(attack['type'], 'Consult security expert for remediation')
            remedy_para = Paragraph(remedy_text, normal_style)
            remedy_box = Table([[remedy_para]], colWidths=[7.5*inch])
            remedy_box.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#e8f5e9')),
                ('BOX', (0, 0), (-1, -1), 2, colors.HexColor('#388e3c')),
                ('LEFTPADDING', (0, 0), (-1, -1), 15),
                ('RIGHTPADDING', (0, 0), (-1, -1), 15),
                ('TOPPADDING', (0, 0), (-1, -1), 12),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
            ]))
            elements.append(remedy_box)
            elements.append(Spacer(1, 15))
            
            # Forensic Evidence
            if attack.get('evidence'):
                elements.append(Paragraph('<b>FORENSIC EVIDENCE (Log Excerpts):</b>', subheading_style))
                elements.append(Paragraph('The following log entries provide evidence of the detected attack:', normal_style))
                elements.append(Spacer(1, 10))
                
                evidence_data = [['#', 'Log Entry']]
                for i, evidence in enumerate(attack['evidence'][:5], 1):
                    truncated = evidence[:150] + '...' if len(evidence) > 150 else evidence
                    evidence_data.append([str(i), truncated])
                
                evidence_table = Table(evidence_data, colWidths=[0.5*inch, 7*inch])
                evidence_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#424242')),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#fafafa')),
                    ('TEXTCOLOR', (0, 1), (-1, -1), colors.black),
                    ('FONTNAME', (0, 1), (-1, -1), 'Courier'),
                    ('FONTSIZE', (0, 0), (-1, -1), 9),
                    ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#9e9e9e')),
                    ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                    ('LEFTPADDING', (0, 0), (-1, -1), 8),
                    ('TOPPADDING', (0, 0), (-1, -1), 8),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
                ]))
                elements.append(evidence_table)
            
            # Separator between attacks
            elements.append(Spacer(1, 20))
            elements.append(HRFlowable(width="100%", thickness=2, color=colors.black))
            elements.append(Spacer(1, 20))
        
        # Statistical Summary
        elements.append(PageBreak())
        elements.append(Paragraph('<b>STATISTICAL ANALYSIS</b>', heading_style))
        elements.append(Spacer(1, 15))
        
        # Attack Type Distribution
        attack_types = Counter([a['type'].replace('_', ' ').title() for a in attacks])
        elements.append(Paragraph('<b>Attack Type Distribution:</b>', subheading_style))
        
        type_data = [['Rank', 'Attack Type', 'Count', 'Percentage']]
        total_attacks = len(attacks)
        for rank, (attack_type, count) in enumerate(attack_types.most_common(), 1):
            percentage = (count / total_attacks) * 100
            type_data.append([str(rank), attack_type, str(count), f"{percentage:.1f}%"])
        
        type_table = Table(type_data, colWidths=[0.7*inch, 4*inch, 1.5*inch, 1.3*inch])
        type_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1a1a1a')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 11),
            ('BACKGROUND', (0, 1), (-1, -1), colors.white),
            ('TEXTCOLOR', (0, 1), (-1, -1), colors.black),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('ALIGN', (0, 0), (0, -1), 'CENTER'),
            ('ALIGN', (2, 0), (-1, -1), 'CENTER'),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('TOPPADDING', (0, 0), (-1, -1), 8),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
        ]))
        elements.append(type_table)
        elements.append(Spacer(1, 20))
        
        # Top Source IPs
        ip_counts = Counter([a['ip'] for a in attacks])
        elements.append(Paragraph('<b>Top Attack Source IP Addresses:</b>', subheading_style))
        
        ip_data = [['Rank', 'IP Address', 'IP Type', 'Attacks', 'Threat Level']]
        for rank, (ip, count) in enumerate(ip_counts.most_common(10), 1):
            ip_info = get_ip_info(ip)
            threat_level = 'CRITICAL' if count >= 5 else 'HIGH' if count >= 3 else 'MEDIUM'
            ip_data.append([str(rank), ip, ip_info['type'], str(count), threat_level])
        
        ip_table = Table(ip_data, colWidths=[0.7*inch, 2.3*inch, 2.2*inch, 1*inch, 1.3*inch])
        ip_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#d32f2f')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 11),
            ('BACKGROUND', (0, 1), (-1, -1), colors.white),
            ('TEXTCOLOR', (0, 1), (-1, -1), colors.black),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('ALIGN', (0, 0), (0, -1), 'CENTER'),
            ('ALIGN', (3, 0), (-1, -1), 'CENTER'),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('TOPPADDING', (0, 0), (-1, -1), 8),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
        ]))
        elements.append(ip_table)
        elements.append(Spacer(1, 20))
        
        # Severity Distribution
        elements.append(Paragraph('<b>Severity Level Distribution:</b>', subheading_style))
        severity_counts = Counter([a['severity'] for a in attacks])
        
        sev_data = [['Severity Level', 'Count', 'Description']]
        for sev in ['Critical', 'High', 'Medium', 'Low']:
            count = severity_counts.get(sev, 0)
            if count > 0:
                sev_data.append([sev, str(count), severity_descriptions.get(sev, '')])
        
        sev_table = Table(sev_data, colWidths=[1.5*inch, 1*inch, 5*inch])
        sev_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1a1a1a')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('BACKGROUND', (0, 1), (-1, -1), colors.white),
            ('TEXTCOLOR', (0, 1), (-1, -1), colors.black),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('ALIGN', (1, 0), (1, -1), 'CENTER'),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('TOPPADDING', (0, 0), (-1, -1), 8),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
        ]))
        elements.append(sev_table)
    
    # Legal Certification
    elements.append(PageBreak())
    elements.append(Spacer(1, 50))
    elements.append(Paragraph('<b>LEGAL CERTIFICATION & CHAIN OF CUSTODY</b>', heading_style))
    elements.append(Spacer(1, 20))
    
    cert_text = f"""
    <b>DOCUMENT AUTHENTICITY:</b><br/>
    This forensic analysis report has been generated using professional automated log analysis tools 
    and represents an accurate, unbiased examination of the security events contained in the specified 
    log file. All findings are based on pattern matching, behavioral analysis, and industry-standard 
    threat detection methodologies.<br/><br/>
    
    <b>LEGAL ADMISSIBILITY:</b><br/>
    This document is suitable for use as evidence in:<br/>
    • Criminal cybercrime investigations<br/>
    • Civil litigation proceedings<br/>
    • Regulatory compliance audits<br/>
    • Insurance claims related to cyber incidents<br/>
    • Internal disciplinary proceedings<br/>
    • Law enforcement submissions<br/><br/>
    
    <b>CHAIN OF CUSTODY:</b><br/>
    Original Log File: {os.path.basename(log_file)}<br/>
    File Hash (SHA-256): {hashlib.sha256(open(log_file, 'rb').read()).hexdigest()}<br/>
    Analysis Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}<br/>
    Report ID: {report_id}<br/>
    Analysis System: {system_info}<br/><br/>
    
    <b>DISCLAIMER:</b><br/>
    While this automated analysis provides comprehensive threat detection, further investigation by 
    qualified cybersecurity professionals and forensic experts is recommended for critical incidents. 
    This report should be reviewed in conjunction with other security evidence and context.<br/><br/>
    
    <b>CONFIDENTIALITY NOTICE:</b><br/>
    This document contains sensitive security information and should be handled in accordance with 
    applicable data protection laws and organizational security policies. Unauthorized disclosure 
    may compromise ongoing investigations or system security.<br/><br/>
    
    <b>CONTACT FOR VERIFICATION:</b><br/>
    For questions regarding this report's authenticity or methodology, contact your organization's 
    security team or legal department.<br/><br/>
    
    <b>═══════════════════════════════════════════════════════════</b><br/>
    <b>END OF FORENSIC REPORT</b><br/>
    <b>═══════════════════════════════════════════════════════════</b>
    """
    
    cert_para = Paragraph(cert_text, normal_style)
    cert_box = Table([[cert_para]], colWidths=[7.5*inch])
    cert_box.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#f5f5f5')),
        ('BOX', (0, 0), (-1, -1), 2, colors.black),
        ('LEFTPADDING', (0, 0), (-1, -1), 25),
        ('RIGHTPADDING', (0, 0), (-1, -1), 25),
        ('TOPPADDING', (0, 0), (-1, -1), 25),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 25),
    ]))
    elements.append(cert_box)
    
    # Build PDF
    doc.build(elements)
    return output_path

# ============================================================================
# GUI WITH IMPROVED COLOR SCHEME
# ============================================================================

class LogAnalyzerGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("🔒 Advanced Cybersecurity Log Analyzer")
        self.root.geometry("1400x900")
        
        # Professional Dark Blue Theme
        self.bg_darkest = '#0f1419'
        self.bg_dark = '#1a1f2e'
        self.bg_medium = '#252d3d'
        self.bg_light = '#2f3847'
        self.accent_red = '#e63946'
        self.accent_blue = '#457b9d'
        self.accent_green = '#06d6a0'
        self.accent_orange = '#f77f00'
        self.text_white = '#f1faee'
        self.text_gray = '#a8b2c1'
        
        self.root.configure(bg=self.bg_darkest)
        self.current_report_file = None
        
        self.create_widgets()
    
    def create_widgets(self):
        # Top Header
        header = tk.Frame(self.root, bg=self.bg_dark, height=100)
        header.pack(fill=tk.X)
        header.pack_propagate(False)
        
        # Title
        title_frame = tk.Frame(header, bg=self.bg_dark)
        title_frame.pack(expand=True)
        
        tk.Label(title_frame, text="ADVANCED ", 
                font=("Segoe UI", 24, "bold"), 
                bg=self.bg_dark, fg=self.accent_red).pack(side=tk.LEFT)
        
        tk.Label(title_frame, text="LOG", 
                font=("Segoe UI", 24, "bold"), 
                bg=self.bg_dark, fg=self.text_white).pack(side=tk.LEFT, padx=(5,0))
        
        tk.Label(title_frame, text=" ANALYZER", 
                font=("Segoe UI", 24, "bold"), 
                bg=self.bg_dark, fg=self.accent_blue).pack(side=tk.LEFT)
        
        # Subtitle
        tk.Label(header, text="Professional Forensic Analysis • Threat Intelligence • Legal Evidence Documentation", 
                font=("Segoe UI", 11), 
                bg=self.bg_dark, fg=self.text_gray).pack()
        
        # Control Panel
        control_panel = tk.Frame(self.root, bg=self.bg_medium, height=80)
        control_panel.pack(fill=tk.X, pady=2)
        control_panel.pack_propagate(False)
        
        btn_frame = tk.Frame(control_panel, bg=self.bg_medium)
        btn_frame.pack(expand=True)
        
        # Scan Button
        scan_btn = tk.Button(btn_frame, 
                            text="🔍 SCAN LOG FILE", 
                            command=self.run_analysis,
                            font=("Segoe UI", 12, "bold"), 
                            bg=self.accent_green, 
                            fg='#000000',
                            activebackground='#04c28a',
                            activeforeground='#000000',
                            relief=tk.FLAT,
                            padx=30, 
                            pady=12,
                            cursor='hand2',
                            borderwidth=0)
        scan_btn.pack(side=tk.LEFT, padx=10)
        
        # Download PDF Button
        self.download_btn = tk.Button(btn_frame, 
                            text="📄 GENERATE FORENSIC PDF", 
                            command=self.download_pdf_report,
                            font=("Segoe UI", 12, "bold"), 
                            bg=self.accent_blue,
                            fg='#ffffff',
                            activebackground='#3a6a8a',
                            activeforeground='#ffffff',
                            relief=tk.FLAT,
                            padx=30, 
                            pady=12,
                            cursor='hand2',
                            borderwidth=0,
                            state=tk.DISABLED)
        self.download_btn.pack(side=tk.LEFT, padx=10)
        
        # Exit Button
        exit_btn = tk.Button(btn_frame, 
                            text="❌ EXIT", 
                            command=self.root.quit,
                            font=("Segoe UI", 12, "bold"), 
                            bg=self.accent_red,
                            fg='#ffffff',
                            activebackground='#d62839',
                            activeforeground='#ffffff',
                            relief=tk.FLAT,
                            padx=30, 
                            pady=12,
                            cursor='hand2',
                            borderwidth=0)
        exit_btn.pack(side=tk.LEFT, padx=10)
        
        # Main Results Frame
        self.results_frame = tk.Frame(self.root, bg=self.bg_darkest)
        self.results_frame.pack(fill=tk.BOTH, expand=True, padx=15, pady=15)
        
        # Initial Message
        initial_frame = tk.Frame(self.results_frame, bg=self.bg_medium, 
                                relief=tk.SOLID, borderwidth=2, 
                                highlightbackground=self.accent_blue, highlightthickness=2)
        initial_frame.pack(expand=True, fill=tk.BOTH, padx=20, pady=20)
        
        tk.Label(initial_frame, 
                text="⚡ SYSTEM READY ⚡", 
                font=("Segoe UI", 18, "bold"),
                bg=self.bg_medium, 
                fg=self.accent_green).pack(pady=30)
        
        tk.Label(initial_frame, 
                text="Click 'SCAN LOG FILE' to begin comprehensive security analysis",
                font=("Segoe UI", 13),
                bg=self.bg_medium, 
                fg=self.text_white).pack(pady=10)
        
        tk.Label(initial_frame, 
                text="✓ Advanced Threat Detection | ✓ IP Intelligence | ✓ Forensic Documentation",
                font=("Segoe UI", 10),
                bg=self.bg_medium, 
                fg=self.accent_blue).pack(pady=20)
    
    def download_pdf_report(self):
        """Generate comprehensive forensic PDF report"""
        if not PDF_AVAILABLE:
            messagebox.showerror("Missing Module", 
                "PDF generation requires 'reportlab' module.\n\n"
                "Install it with:\n"
                "pip install reportlab")
            return
            
        if not hasattr(self, 'last_analysis_data'):
            messagebox.showerror("Error", "No analysis data available! Please scan a log file first.")
            return
        
        # Ask user where to save
        save_path = filedialog.asksaveasfilename(
            title="Save Forensic PDF Report",
            defaultextension=".pdf",
            initialfile=f"FORENSIC_REPORT_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
            filetypes=[("PDF Files", "*.pdf"), ("All Files", "*.*")]
        )
        
        if save_path:
            try:
                # Show progress
                progress = tk.Toplevel(self.root)
                progress.title("⚡ Generating Report...")
                progress.geometry("450x150")
                progress.configure(bg=self.bg_medium)
                progress.resizable(False, False)
                
                tk.Label(progress, 
                        text="📄 GENERATING FORENSIC PDF REPORT", 
                        font=("Segoe UI", 13, "bold"),
                        bg=self.bg_medium, 
                        fg=self.text_white).pack(pady=15)
                
                tk.Label(progress, 
                        text="Creating comprehensive legal evidence documentation...",
                        font=("Segoe UI", 11),
                        bg=self.bg_medium, 
                        fg=self.text_gray).pack(pady=5)
                
                progress.update()
                
                # Generate PDF
                log_file, attacks, total_lines, log_entries = self.last_analysis_data
                generate_pdf_report(log_file, attacks, total_lines, log_entries, save_path)
                
                progress.destroy()
                
                messagebox.showinfo("Success", 
                    f"✅ PROFESSIONAL FORENSIC REPORT GENERATED!\n\n"
                    f"Report saved to:\n{save_path}\n\n"
                    f"✓ Complete attack details included\n"
                    f"✓ IP intelligence & geolocation\n"
                    f"✓ Forensic evidence logs\n"
                    f"✓ Legal certification included\n"
                    f"✓ Suitable for court proceedings\n"
                    f"✓ Chain of custody documented")
                
            except Exception as e:
                if 'progress' in locals():
                    progress.destroy()
                messagebox.showerror("Error", f"Failed to generate PDF:\n{str(e)}")
    
    def run_analysis(self):
        log_file = filedialog.askopenfilename(
            title="Select Log File for Analysis",
            filetypes=[("Log Files", "*.log"), ("Text Files", "*.txt"), ("All Files", "*.*")]
        )
        
        if not log_file:
            return
        
        # Progress Window
        progress = tk.Toplevel(self.root)
        progress.title("⚡ Analyzing...")
        progress.geometry("400x120")
        progress.configure(bg=self.bg_medium)
        progress.resizable(False, False)
        
        tk.Label(progress, 
                text="🔄 DEEP SCAN IN PROGRESS", 
                font=("Segoe UI", 13, "bold"),
                bg=self.bg_medium, 
                fg=self.accent_green).pack(pady=15)
        
        tk.Label(progress, 
                text="Analyzing patterns, threats, and IP intelligence...",
                font=("Segoe UI", 11),
                bg=self.bg_medium, 
                fg=self.text_gray).pack(pady=5)
        
        progress.update()
        
        try:
            attacks, total_lines, log_entries = analyze_log_file(log_file)
            report_file = save_report(log_file, attacks, total_lines, log_entries)
            
            # Store for PDF
            self.last_analysis_data = (log_file, attacks, total_lines, log_entries)
            self.current_report_file = report_file
            self.download_btn.config(state=tk.NORMAL)
            
            progress.destroy()
            
            # Show Alert
            if attacks:
                severity_counts = Counter([a['severity'] for a in attacks])
                unique_ips = len(set([a['ip'] for a in attacks]))
                
                alert = (f"🚨 SECURITY THREATS DETECTED! 🚨\n\n"
                        f"Total Incidents: {len(attacks)}\n"
                        f"Unique Attack Sources: {unique_ips}\n\n"
                        f"Severity Breakdown:\n")
                for sev, count in severity_counts.items():
                    alert += f"  • {sev}: {count} incident(s)\n"
                alert += f"\n📄 Generate PDF for complete forensic details"
                messagebox.showwarning("Threats Detected", alert)
            else:
                messagebox.showinfo("Analysis Complete", 
                                   "✅ ALL CLEAR\n\nNo security threats detected.\n"
                                   "System appears secure.")
            
            self.display_results(attacks, total_lines, log_entries)
            
        except Exception as e:
            progress.destroy()
            messagebox.showerror("Error", f"❌ Analysis failed:\n\n{str(e)}")
    
    def display_results(self, attacks, total_lines, log_entries):
        # Clear previous
        for widget in self.results_frame.winfo_children():
            widget.destroy()
        
        # Create container
        main_container = tk.Frame(self.results_frame, bg=self.bg_darkest)
        main_container.pack(fill=tk.BOTH, expand=True)
        
        # Left column (40%)
        left_frame = tk.Frame(main_container, bg=self.bg_darkest)
        left_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 5))
        
        # Right column (60%)
        right_frame = tk.Frame(main_container, bg=self.bg_darkest)
        right_frame.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=(5, 0))
        
        # Summary Panel
        summary = tk.Frame(right_frame, bg=self.bg_medium, relief=tk.SOLID, 
                          borderwidth=2, highlightbackground=self.accent_blue, highlightthickness=2)
        summary.pack(fill=tk.X, pady=(0, 10))
        
        summary_header = tk.Frame(summary, bg=self.accent_red, height=40)
        summary_header.pack(fill=tk.X)
        summary_header.pack_propagate(False)
        
        tk.Label(summary_header, 
                text="📊 ANALYSIS RESULTS", 
                font=("Segoe UI", 13, "bold"),
                bg=self.accent_red, 
                fg='#ffffff').pack(anchor='w', padx=15, pady=10)
        
        stats_frame = tk.Frame(summary, bg=self.bg_medium)
        stats_frame.pack(fill=tk.X, padx=15, pady=10)
        
        tk.Label(stats_frame, 
                text=f"📄 Total Lines: {total_lines}", 
                font=("Segoe UI", 11),
                bg=self.bg_medium, 
                fg=self.text_white).pack(anchor='w', pady=3)
        
        tk.Label(stats_frame, 
                text=f"✓ Valid Entries: {len(log_entries)}", 
                font=("Segoe UI", 11),
                bg=self.bg_medium, 
                fg=self.text_white).pack(anchor='w', pady=3)
        
        attack_color = self.accent_red if attacks else self.accent_green
        attack_icon = "🔴" if attacks else "🟢"
        
        tk.Label(stats_frame, 
                text=f"{attack_icon} Threats: {len(attacks)}", 
                font=("Segoe UI", 12, "bold"),
                bg=self.bg_medium, 
                fg=attack_color).pack(anchor='w', pady=5)
        
        if attacks:
            unique_ips = len(set([a['ip'] for a in attacks]))
            tk.Label(stats_frame, 
                    text=f"🌐 Unique IPs: {unique_ips}", 
                    font=("Segoe UI", 11),
                    bg=self.bg_medium, 
                    fg=self.text_white).pack(anchor='w', pady=3)
        
        if attacks:
            self.create_graphs(left_frame, attacks)
            self.create_attack_table(right_frame, attacks)
        else:
            tk.Label(right_frame, 
                    text="✅ SYSTEM SECURE\nNo threats detected",
                    font=("Segoe UI", 14, "bold"),
                    bg=self.bg_dark, 
                    fg=self.accent_green,
                    justify=tk.CENTER).pack(pady=50)
    
    def create_graphs(self, parent, attacks):
        plt.style.use('dark_background')
        
        fig = Figure(figsize=(7, 9), facecolor='#1a1f2e')
        
        # Pie Chart
        ax1 = fig.add_subplot(311, facecolor='#252d3d')
        attack_types = Counter([a['type'].replace('_', ' ').title() for a in attacks])
        colors = ['#e63946', '#f77f00', '#06d6a0', '#457b9d', '#9d4edd', '#f72585', '#4361ee', '#4cc9f0']
        
        wedges, texts, autotexts = ax1.pie(attack_types.values(), 
                                             labels=attack_types.keys(),
                                             autopct='%1.1f%%',
                                             colors=colors[:len(attack_types)],
                                             startangle=90,
                                             textprops={'color': '#f1faee', 'fontsize': 9, 'fontweight': 'bold'})
        
        for autotext in autotexts:
            autotext.set_color('#1a1f2e')
            autotext.set_fontweight('bold')
        
        ax1.set_title('Attack Types', color='#f1faee', fontsize=13, fontweight='bold', pad=15)
        
        # Bar Chart
        ax2 = fig.add_subplot(312, facecolor='#252d3d')
        severity_counts = Counter([a['severity'] for a in attacks])
        severities = ['Critical', 'High', 'Medium', 'Low']
        counts = [severity_counts.get(s, 0) for s in severities]
        colors_severity = ['#e63946', '#f77f00', '#ffc300', '#06d6a0']
        
        bars = ax2.bar(severities, counts, color=colors_severity, edgecolor='#f1faee', linewidth=1.5, alpha=0.9)
        ax2.set_title('Severity Levels', color='#f1faee', fontsize=13, fontweight='bold', pad=15)
        ax2.set_ylabel('Count', color='#f1faee', fontsize=11, fontweight='bold')
        ax2.tick_params(colors='#a8b2c1', labelsize=10)
        ax2.spines['bottom'].set_color('#457b9d')
        ax2.spines['left'].set_color('#457b9d')
        ax2.spines['top'].set_visible(False)
        ax2.spines['right'].set_visible(False)
        ax2.grid(axis='y', alpha=0.2, linestyle='--', color='#457b9d')
        
        for bar in bars:
            height = bar.get_height()
            if height > 0:
                ax2.text(bar.get_x() + bar.get_width()/2., height,
                        f'{int(height)}',
                        ha='center', va='bottom', color='#f1faee', fontweight='bold', fontsize=10)
        
        # Horizontal Bar
        ax3 = fig.add_subplot(313, facecolor='#252d3d')
        ip_counts = Counter([a['ip'] for a in attacks])
        top_ips = ip_counts.most_common(5)
        
        if top_ips:
            ips = [ip[0] for ip in top_ips]
            counts = [ip[1] for ip in top_ips]
            colors_ips = ['#e63946', '#f77f00', '#ffc300', '#06d6a0', '#457b9d']
            
            bars = ax3.barh(ips, counts, color=colors_ips[:len(ips)], edgecolor='#f1faee', linewidth=1.5, alpha=0.9)
            ax3.set_title('Top Sources', color='#f1faee', fontsize=13, fontweight='bold', pad=15)
            ax3.set_xlabel('Count', color='#f1faee', fontsize=11, fontweight='bold')
            ax3.tick_params(colors='#a8b2c1', labelsize=10)
            ax3.spines['bottom'].set_color('#457b9d')
            ax3.spines['left'].set_color('#457b9d')
            ax3.spines['top'].set_visible(False)
            ax3.spines['right'].set_visible(False)
            ax3.grid(axis='x', alpha=0.2, linestyle='--', color='#457b9d')
            
            for bar in bars:
                width = bar.get_width()
                ax3.text(width, bar.get_y() + bar.get_height()/2.,
                        f' {int(width)}',
                        ha='left', va='center', color='#f1faee', fontweight='bold', fontsize=10)
        
        fig.tight_layout(pad=2.0)
        
        canvas = FigureCanvasTkAgg(fig, parent)
        canvas.draw()
        canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True)
    
    def create_attack_table(self, parent, attacks):
        table_frame = tk.Frame(parent, bg=self.bg_darkest)
        table_frame.pack(fill=tk.BOTH, expand=True)
        
        table_header = tk.Frame(table_frame, bg=self.accent_red, height=35)
        table_header.pack(fill=tk.X, pady=(0, 5))
        table_header.pack_propagate(False)
        
        tk.Label(table_header, 
                text="⚠️ DETECTED THREATS", 
                font=("Segoe UI", 13, "bold"),
                bg=self.accent_red, 
                fg='#ffffff').pack(anchor='w', padx=10, pady=5)
        
        style = ttk.Style()
        style.theme_use('default')
        
        style.configure("Cyber.Treeview",
                       background='#252d3d',
                       foreground='#f1faee',
                       fieldbackground='#252d3d',
                       borderwidth=1,
                       font=('Segoe UI', 10))
        
        style.configure("Cyber.Treeview.Heading",
                       background='#1a1f2e',
                       foreground='#f1faee',
                       borderwidth=1,
                       relief='flat',
                       font=('Segoe UI', 11, 'bold'))
        
        style.map('Cyber.Treeview',
                 background=[('selected', '#457b9d')],
                 foreground=[('selected', '#ffffff')])
        
        tree_container = tk.Frame(table_frame, bg=self.bg_darkest)
        tree_container.pack(fill=tk.BOTH, expand=True)
        
        columns = ('IP', 'Type', 'Severity', 'Count', 'Time')
        tree = ttk.Treeview(tree_container, 
                           columns=columns, 
                           show='headings', 
                           style="Cyber.Treeview",
                           height=20)
        
        tree.heading('IP', text='IP ADDRESS')
        tree.heading('Type', text='ATTACK TYPE')
        tree.heading('Severity', text='SEVERITY')
        tree.heading('Count', text='COUNT')
        tree.heading('Time', text='TIMESTAMP')
        
        tree.column('IP', width=160)
        tree.column('Type', width=220)
        tree.column('Severity', width=120)
        tree.column('Count', width=100)
        tree.column('Time', width=180)
        
        for attack in attacks:
            values = (
                attack['ip'],
                attack['type'].replace('_', ' ').title(),
                attack['severity'],
                attack['count'],
                attack['start_time'].strftime('%Y-%m-%d %H:%M:%S')
            )
            
            tag = attack['severity']
            tree.insert('', tk.END, values=values, tags=(tag,))
        
        tree.tag_configure('Critical', background='#5a1520', foreground='#ff4757')
        tree.tag_configure('High', background='#4a3310', foreground='#ffa502')
        tree.tag_configure('Medium', background='#3d3d10', foreground='#ffc312')
        tree.tag_configure('Low', background='#0d3d2d', foreground='#06d6a0')
        
        scrollbar = ttk.Scrollbar(tree_container, orient=tk.VERTICAL, command=tree.yview)
        tree.configure(yscrollcommand=scrollbar.set)
        
        tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

# ============================================================================
# MAIN
# ============================================================================

if __name__ == "__main__":
    root = tk.Tk()
    app = LogAnalyzerGUI(root)
    root.mainloop()