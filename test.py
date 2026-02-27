import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
import re
from collections import defaultdict, Counter
import json
import os
from datetime import datetime, timedelta
import hashlib

# ============================================================================
# PATTERN DEFINITIONS
# ============================================================================

patterns = {
    'malware': re.compile(r'malware|virus|trojan|ransomware|worm|backdoor|payload', re.IGNORECASE),
    'file_tampering': re.compile(r'file tampering|unauthorized file modification|file integrity', re.IGNORECASE),
    'unauthorized_access': re.compile(r'unauthorized access|login failure|invalid login|access denied|authentication failed|failed password', re.IGNORECASE),
    'security_breach': re.compile(r'security breach|data breach|intrusion detected|unauthorized entry', re.IGNORECASE),
    'brute_force': re.compile(r'brute.?force|password spray|repeated login|multiple failed|authentication failure', re.IGNORECASE),
    'ddos': re.compile(r'ddos|distributed denial|flood|syn flood|connection overflow', re.IGNORECASE),
    'privilege_escalation': re.compile(r'privilege escalation|sudo|root access|admin rights|elevation', re.IGNORECASE),
    'port_scan': re.compile(r'port scan|network scan|reconnaissance|probe|scanning activity', re.IGNORECASE),
    'sql_injection': re.compile(r'sql injection|sqli|union select|or 1=1|drop table', re.IGNORECASE),
    'xss': re.compile(r'cross.?site scripting|xss|<script|javascript:', re.IGNORECASE),
}

remedies = {
    'malware': "Remedy: Run antivirus scan, isolate systems, update definitions",
    'file_tampering': "Remedy: Restore from backup, implement file monitoring",
    'unauthorized_access': "Remedy: Reset passwords, enforce MFA, review logs",
    'security_breach': "Remedy: Disconnect systems, initiate incident response",
    'brute_force': "Remedy: Implement lockout policies, block IPs, use CAPTCHA",
    'ddos': "Remedy: Enable DDoS mitigation, traffic filtering",
    'privilege_escalation': "Remedy: Audit privileges, patch vulnerabilities",
    'port_scan': "Remedy: Block scanning IPs, implement IDS/IPS",
    'sql_injection': "Remedy: Use parameterized queries, input validation",
    'xss': "Remedy: Output encoding, CSP headers, input sanitization",
}

config_file = 'log_analyzer_config.json'

# ============================================================================
# LOG PARSER
# ============================================================================

class LogEntry:
    def __init__(self, timestamp, source_ip, user, message, raw_line):
        self.timestamp = timestamp
        self.source_ip = source_ip
        self.user = user
        self.message = message
        self.raw_line = raw_line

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
        formats = ['%b %d %H:%M:%S', '%Y-%m-%d %H:%M:%S', '%d/%b/%Y:%H:%M:%S']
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
# ATTACK DETECTOR
# ============================================================================

class AttackDetector:
    def __init__(self):
        self.ip_events = defaultdict(list)
        self.user_events = defaultdict(list)
        
    def analyze_logs(self, log_entries):
        attacks = []
        
        for entry in log_entries:
            self.ip_events[entry.source_ip].append(entry)
            self.user_events[entry.user].append(entry)
        
        attacks.extend(self._detect_brute_force())
        attacks.extend(self._pattern_based_detection(log_entries))
        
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
                        attacks.append({
                            'type': 'brute_force',
                            'ip': ip,
                            'start_time': window_events[0].timestamp,
                            'end_time': window_events[-1].timestamp,
                            'severity': 'High',
                            'count': len(failed_attempts),
                            'evidence': [e.raw_line for e in window_events[:3]]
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
                    attacks.append({
                        'type': attack_type,
                        'ip': ip,
                        'start_time': min(e.timestamp for e in events),
                        'end_time': max(e.timestamp for e in events),
                        'severity': self._calculate_severity(attack_type, len(events)),
                        'count': len(events),
                        'evidence': [e.raw_line for e in events[:3]]
                    })
        
        return attacks
    
    def _calculate_severity(self, attack_type, count):
        severity_map = {
            'malware': 'Critical',
            'security_breach': 'Critical',
            'privilege_escalation': 'High',
            'sql_injection': 'High',
            'brute_force': 'High',
            'ddos': 'Medium',
            'unauthorized_access': 'Medium',
            'port_scan': 'Low',
        }
        return severity_map.get(attack_type, 'Medium')
    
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
    
    with open(report_file, 'w') as f:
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
                f.write(f"  {remedies.get(attack['type'], 'No remedy available')}\n")
                f.write("-"*80 + "\n")
    
    return report_file

# ============================================================================
# GUI WITH CYBERSECURITY THEME
# ============================================================================

class LogAnalyzerGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("🔒 Cybersecurity Log Analyzer")
        self.root.geometry("1200x750")
        self.root.configure(bg='#0a0e27')
        
        # Color Scheme - Cyber Theme
        self.bg_dark = '#0a0e27'
        self.bg_medium = '#1a1f3a'
        self.bg_light = '#2d3561'
        self.accent_cyan = '#00d9ff'
        self.accent_green = '#00ff41'
        self.accent_red = '#ff0055'
        self.text_white = '#ffffff'
        self.text_gray = '#a8b2d1'
        
        self.create_widgets()
    
    def create_widgets(self):
        # Top Header with Gradient Effect
        header = tk.Frame(self.root, bg='#0f1729', height=100)
        header.pack(fill=tk.X)
        header.pack_propagate(False)
        
        # Title with Cyber Icon
        title_frame = tk.Frame(header, bg='#0f1729')
        title_frame.pack(expand=True)
        
        tk.Label(title_frame, text="🛡️", font=("Arial", 35), 
                bg='#0f1729', fg=self.accent_cyan).pack(side=tk.LEFT, padx=10)
        
        tk.Label(title_frame, text="CYBERSECURITY", 
                font=("Consolas", 24, "bold"), 
                bg='#0f1729', fg=self.accent_cyan).pack(side=tk.LEFT)
        
        tk.Label(title_frame, text=" LOG ANALYZER", 
                font=("Consolas", 24, "bold"), 
                bg='#0f1729', fg=self.text_white).pack(side=tk.LEFT)
        
        # Subtitle
        tk.Label(header, text="Advanced Threat Detection & Analysis System", 
                font=("Consolas", 11), 
                bg='#0f1729', fg=self.text_gray).pack()
        
        # Control Panel
        control_panel = tk.Frame(self.root, bg=self.bg_medium, height=80)
        control_panel.pack(fill=tk.X, pady=2)
        control_panel.pack_propagate(False)
        
        btn_frame = tk.Frame(control_panel, bg=self.bg_medium)
        btn_frame.pack(expand=True)
        
        # Scan Button with Glow Effect
        scan_btn = tk.Button(btn_frame, 
                            text="🔍 SCAN LOG FILE", 
                            command=self.run_analysis,
                            font=("Consolas", 12, "bold"), 
                            bg='#00d9ff', 
                            fg='#000000',
                            activebackground='#00ffff',
                            activeforeground='#000000',
                            relief=tk.FLAT,
                            padx=30, 
                            pady=12,
                            cursor='hand2',
                            borderwidth=0)
        scan_btn.pack(side=tk.LEFT, padx=15)
        
        # Exit Button
        exit_btn = tk.Button(btn_frame, 
                            text="❌ EXIT", 
                            command=self.root.quit,
                            font=("Consolas", 12, "bold"), 
                            bg='#ff0055',
                            fg='#ffffff',
                            activebackground='#ff3377',
                            activeforeground='#ffffff',
                            relief=tk.FLAT,
                            padx=30, 
                            pady=12,
                            cursor='hand2',
                            borderwidth=0)
        exit_btn.pack(side=tk.LEFT, padx=15)
        
        # Main Results Frame
        self.results_frame = tk.Frame(self.root, bg=self.bg_dark)
        self.results_frame.pack(fill=tk.BOTH, expand=True, padx=15, pady=15)
        
        # Initial Message
        initial_frame = tk.Frame(self.results_frame, bg=self.bg_medium, 
                                relief=tk.FLAT, borderwidth=2)
        initial_frame.pack(expand=True, fill=tk.BOTH, padx=20, pady=20)
        
        tk.Label(initial_frame, 
                text="⚡ SYSTEM READY ⚡", 
                font=("Consolas", 18, "bold"),
                bg=self.bg_medium, 
                fg=self.accent_cyan).pack(pady=30)
        
        tk.Label(initial_frame, 
                text="Click 'SCAN LOG FILE' to begin security analysis",
                font=("Consolas", 13),
                bg=self.bg_medium, 
                fg=self.text_gray).pack(pady=10)
        
        tk.Label(initial_frame, 
                text="System Status: ONLINE | Threat Database: UPDATED",
                font=("Consolas", 10),
                bg=self.bg_medium, 
                fg=self.accent_green).pack(pady=20)
    
    def run_analysis(self):
        log_file = filedialog.askopenfilename(
            title="Select Log File for Analysis",
            filetypes=[("Log Files", "*.log"), ("Text Files", "*.txt"), ("All Files", "*.*")]
        )
        
        if not log_file:
            return
        
        # Progress Window with Cyber Theme
        progress = tk.Toplevel(self.root)
        progress.title("⚡ Analyzing...")
        progress.geometry("400x120")
        progress.configure(bg='#0f1729')
        progress.resizable(False, False)
        
        tk.Label(progress, 
                text="🔄 SCANNING IN PROGRESS", 
                font=("Consolas", 13, "bold"),
                bg='#0f1729', 
                fg=self.accent_cyan).pack(pady=15)
        
        tk.Label(progress, 
                text="Analyzing log patterns...",
                font=("Consolas", 11),
                bg='#0f1729', 
                fg=self.text_gray).pack(pady=5)
        
        progress.update()
        
        try:
            attacks, total_lines, log_entries = analyze_log_file(log_file)
            report_file = save_report(log_file, attacks, total_lines, log_entries)
            
            progress.destroy()
            
            # Show Alert
            if attacks:
                alert = f"⚠️ THREAT DETECTED!\n\n{len(attacks)} Security threats identified\n\n"
                severity_counts = Counter([a['severity'] for a in attacks])
                for sev, count in severity_counts.items():
                    alert += f"🔴 {sev}: {count} incident(s)\n"
                messagebox.showwarning("Security Alert", alert)
            else:
                messagebox.showinfo("Analysis Complete", 
                                   "✅ ALL CLEAR\n\nNo security threats detected.\nSystem is secure.")
            
            messagebox.showinfo("Report Generated", 
                               f"📊 Analysis report saved:\n\n{report_file}")
            
            self.display_results(attacks, total_lines, log_entries)
            
        except Exception as e:
            progress.destroy()
            messagebox.showerror("Error", f"❌ Analysis failed:\n\n{str(e)}")
    
    def display_results(self, attacks, total_lines, log_entries):
        # Clear previous results
        for widget in self.results_frame.winfo_children():
            widget.destroy()
        
        # Summary Panel
        summary = tk.Frame(self.results_frame, bg=self.bg_medium, relief=tk.FLAT)
        summary.pack(fill=tk.X, pady=(0, 10))
        
        tk.Label(summary, 
                text="📊 SCAN RESULTS", 
                font=("Consolas", 13, "bold"),
                bg=self.bg_medium, 
                fg=self.accent_cyan).pack(anchor='w', padx=15, pady=(10, 5))
        
        stats_frame = tk.Frame(summary, bg=self.bg_medium)
        stats_frame.pack(fill=tk.X, padx=15, pady=(0, 10))
        
        # Stats with Icons
        tk.Label(stats_frame, 
                text=f"📄 Total Lines: {total_lines}", 
                font=("Consolas", 11),
                bg=self.bg_medium, 
                fg=self.text_white).pack(anchor='w', pady=2)
        
        tk.Label(stats_frame, 
                text=f"✓ Valid Entries: {len(log_entries)}", 
                font=("Consolas", 11),
                bg=self.bg_medium, 
                fg=self.text_white).pack(anchor='w', pady=2)
        
        attack_color = self.accent_red if attacks else self.accent_green
        attack_icon = "🔴" if attacks else "🟢"
        
        tk.Label(stats_frame, 
                text=f"{attack_icon} Threats Detected: {len(attacks)}", 
                font=("Consolas", 11, "bold"),
                bg=self.bg_medium, 
                fg=attack_color).pack(anchor='w', pady=2)
        
        if not attacks:
            tk.Label(summary, 
                    text="✅ SYSTEM SECURE - No threats detected",
                    font=("Consolas", 12, "bold"),
                    bg=self.bg_medium, 
                    fg=self.accent_green).pack(pady=15)
            return
        
        # Attack Table with Dark Theme
        table_frame = tk.Frame(self.results_frame, bg=self.bg_dark)
        table_frame.pack(fill=tk.BOTH, expand=True)
        
        tk.Label(table_frame, 
                text="⚠️ DETECTED THREATS", 
                font=("Consolas", 13, "bold"),
                bg=self.bg_dark, 
                fg=self.accent_red).pack(anchor='w', pady=(0, 5))
        
        # Custom Style for Treeview
        style = ttk.Style()
        style.theme_use('default')
        
        # Configure Treeview colors
        style.configure("Cyber.Treeview",
                       background=self.bg_light,
                       foreground=self.text_white,
                       fieldbackground=self.bg_light,
                       borderwidth=0,
                       font=('Consolas', 10))
        
        style.configure("Cyber.Treeview.Heading",
                       background=self.bg_medium,
                       foreground=self.accent_cyan,
                       borderwidth=0,
                       font=('Consolas', 11, 'bold'))
        
        style.map('Cyber.Treeview',
                 background=[('selected', '#00d9ff')],
                 foreground=[('selected', '#000000')])
        
        # Create Treeview
        tree_container = tk.Frame(table_frame, bg=self.bg_dark)
        tree_container.pack(fill=tk.BOTH, expand=True)
        
        columns = ('IP', 'Type', 'Severity', 'Count', 'Time')
        tree = ttk.Treeview(tree_container, 
                           columns=columns, 
                           show='headings', 
                           style="Cyber.Treeview",
                           height=18)
        
        # Configure columns
        tree.heading('IP', text='🌐 IP ADDRESS')
        tree.heading('Type', text='⚡ ATTACK TYPE')
        tree.heading('Severity', text='🔥 SEVERITY')
        tree.heading('Count', text='📊 COUNT')
        tree.heading('Time', text='⏰ TIMESTAMP')
        
        tree.column('IP', width=160)
        tree.column('Type', width=220)
        tree.column('Severity', width=120)
        tree.column('Count', width=100)
        tree.column('Time', width=180)
        
        # Add data with color coding
        for attack in attacks:
            values = (
                attack['ip'],
                attack['type'].replace('_', ' ').title(),
                attack['severity'],
                attack['count'],
                attack['start_time'].strftime('%Y-%m-%d %H:%M:%S')
            )
            
            # Color-coded tags
            tag = attack['severity']
            tree.insert('', tk.END, values=values, tags=(tag,))
        
        # Configure row colors
        tree.tag_configure('Critical', background='#4a0e1f', foreground='#ff3366')
        tree.tag_configure('High', background='#4a2e0e', foreground='#ff9933')
        tree.tag_configure('Medium', background='#3d3d0e', foreground='#ffff66')
        tree.tag_configure('Low', background='#0e3d1f', foreground='#66ff66')
        
        # Scrollbar with custom style
        scrollbar = ttk.Scrollbar(tree_container, 
                                 orient=tk.VERTICAL, 
                                 command=tree.yview)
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