#!/usr/bin/env python3
"""
Web Vulnerability Scanner
Day 1 of Python Pentesting Series
"""

import requests
import sys
import time
from urllib.parse import urljoin, urlparse
from colorama import Fore, Style, init

# Initialize colors for terminal output
init(autoreset=True)

class WebVulnScanner:
    def __init__(self, target_url):
        self.target = target_url
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        self.vulnerabilities = []
        
    def print_status(self, message, status="info"):
        """Color-coded status messages"""
        colors = {
            "info": Fore.CYAN,
            "success": Fore.GREEN,
            "warning": Fore.YELLOW,
            "error": Fore.RED
        }
        timestamp = time.strftime("%H:%M:%S")
        print(f"{Fore.WHITE}[{timestamp}] {colors.get(status, Fore.WHITE)}{message}")
    
    def check_sql_injection(self, test_url=None):
        """Test for SQL Injection vulnerabilities"""
        self.print_status("Testing for SQL Injection...", "info")
        
        # SQLi payloads that trigger errors or time delays
        payloads = [
            "'", 
            "\"", 
            "1' OR '1'='1",
            "1\" OR \"1\"=\"1",
            "' OR 1=1--",
            "\" OR 1=1--",
            "1' AND 1=1--",
            "1' AND 1=2--",
            "' UNION SELECT NULL--",
            "1'; WAITFOR DELAY '0:0:5'--",  # Time-based (MSSQL)
            "1' AND SLEEP(5)--",             # Time-based (MySQL)
        ]
        
        target = test_url or self.target
        
        for payload in payloads:
            try:
                # Test GET parameter injection
                test_url = f"{target}?id={payload}&page=test"
                response = self.session.get(test_url, timeout=10)
                
                # Check for SQL error signatures
                error_signatures = [
                    "sql syntax",
                    "mysql_fetch",
                    "pg_query",
                    "sqlite_query",
                    "ORA-",
                    "Microsoft SQL Server",
                    "ODBC SQL Server Driver",
                    "unclosed quotation mark",
                    "quoted string not properly terminated"
                ]
                
                response_text = response.text.lower()
                
                for error in error_signatures:
                    if error in response_text:
                        vuln = {
                            'type': 'SQL Injection (Error-based)',
                            'url': test_url,
                            'payload': payload,
                            'evidence': error,
                            'severity': 'HIGH'
                        }
                        self.vulnerabilities.append(vuln)
                        self.print_status(f"SQLi Found! Payload: {payload}", "error")
                        break
                
                # Check for time-based blind SQLi (basic check)
                start_time = time.time()
                self.session.get(f"{target}?id={payload}", timeout=10)
                elapsed = time.time() - start_time
                
                if elapsed > 4:  # If response took > 4 seconds
                    vuln = {
                        'type': 'SQL Injection (Time-based Blind)',
                        'url': target,
                        'payload': payload,
                        'evidence': f'Delayed response: {elapsed:.2f}s',
                        'severity': 'HIGH'
                    }
                    self.vulnerabilities.append(vuln)
                    self.print_status(f"Blind SQLi (Time-based) suspected!", "error")
                    
            except requests.RequestException as e:
                self.print_status(f"Request failed: {e}", "warning")
                continue
        
        if not any(v['type'].startswith('SQL') for v in self.vulnerabilities):
            self.print_status("No obvious SQL Injection found", "success")
    
    def check_xss(self, test_url=None):
        """Test for Cross-Site Scripting vulnerabilities"""
        self.print_status("Testing for XSS...", "info")
        
        # XSS payloads
        payloads = [
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "\"><script>alert(String.fromCharCode(88,83,83))</script>",
            "'><script>alert('XSS')</script>",
            "<svg onload=alert('XSS')>",
            "javascript:alert('XSS')",
            "\"><img src=x onerror=alert('XSS')>",
            "'-alert(1)-'",
            "<body onload=alert('XSS')>",
        ]
        
        target = test_url or self.target
        
        for payload in payloads:
            try:
                # Test URL parameters
                test_url = f"{target}?search={payload}&q=test"
                response = self.session.get(test_url, timeout=10)
                
                # Check if payload is reflected without encoding
                if payload in response.text:
                    vuln = {
                        'type': 'Reflected XSS',
                        'url': test_url,
                        'payload': payload,
                        'evidence': 'Payload reflected in response',
                        'severity': 'HIGH'
                    }
                    self.vulnerabilities.append(vuln)
                    self.print_status(f"XSS Found! Payload: {payload[:30]}...", "error")
                
                # Test POST parameters (if there's a form)
                # This is a simplified check - real scenarios need form parsing
                
            except requests.RequestException as e:
                self.print_status(f"Request failed: {e}", "warning")
                continue
        
        if not any(v['type'] == 'Reflected XSS' for v in self.vulnerabilities):
            self.print_status("No obvious XSS found", "success")
    
    def check_security_headers(self):
        """Analyze security headers"""
        self.print_status("Checking Security Headers...", "info")
        
        try:
            response = self.session.get(self.target, timeout=10)
            headers = response.headers
            
            security_headers = {
                'Strict-Transport-Security': 'HSTS - Forces HTTPS',
                'Content-Security-Policy': 'CSP - Prevents XSS/injection',
                'X-Frame-Options': 'Clickjacking protection',
                'X-Content-Type-Options': 'MIME sniffing protection',
                'X-XSS-Protection': 'Legacy XSS filter',
                'Referrer-Policy': 'Controls referrer info',
                'Permissions-Policy': 'Feature restrictions'
            }
            
            missing = []
            present = []
            
            for header, description in security_headers.items():
                if header in headers:
                    present.append(f"{header}: {headers[header]}")
                else:
                    missing.append(f"{header} ({description})")
                    vuln = {
                        'type': 'Missing Security Header',
                        'url': self.target,
                        'payload': 'N/A',
                        'evidence': f"{header} not set",
                        'severity': 'MEDIUM' if header != 'Content-Security-Policy' else 'HIGH'
                    }
                    self.vulnerabilities.append(vuln)
            
            if present:
                self.print_status(f"Found {len(present)} security headers", "success")
            if missing:
                self.print_status(f"Missing {len(missing)} headers", "warning")
                
        except requests.RequestException as e:
            self.print_status(f"Failed to check headers: {e}", "error")
    
    def generate_report(self):
        """Generate scan report"""
        print(f"\n{Fore.CYAN}{'='*60}")
        print(f"{Fore.WHITE}SCAN REPORT FOR: {self.target}")
        print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}\n")
        
        if not self.vulnerabilities:
            print(f"{Fore.GREEN}No vulnerabilities detected!")
            return
        
        # Group by severity
        critical = [v for v in self.vulnerabilities if v['severity'] == 'HIGH']
        medium = [v for v in self.vulnerabilities if v['severity'] == 'MEDIUM']
        low = [v for v in self.vulnerabilities if v['severity'] == 'LOW']
        
        print(f"{Fore.RED}HIGH SEVERITY ({len(critical)}):")
        for v in critical:
            print(f"  [{v['type']}]")
            print(f"  URL: {v['url']}")
            print(f"  Evidence: {v['evidence']}\n")
        
        print(f"{Fore.YELLOW}MEDIUM SEVERITY ({len(medium)}):")
        for v in medium:
            print(f"  [{v['type']}] - {v['evidence']}\n")
        
        print(f"{Fore.GREEN}Total Issues Found: {len(self.vulnerabilities)}")
        print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}")

def main():
    if len(sys.argv) != 2:
        print(f"Usage: python {sys.argv[0]} <target_url>")
        print(f"Example: python {sys.argv[0]} http://testphp.vulnweb.com")
        sys.exit(1)
    
    target = sys.argv[1]
    
    # Validate URL
    if not target.startswith(('http://', 'https://')):
        print(f"{Fore.RED}Error: URL must start with http:// or https://")
        sys.exit(1)
    
    print(f"{Fore.CYAN}{'='*60}")
    print(f"{Fore.WHITE}WEB VULNERABILITY SCANNER v1.0")
    print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}\n")
    
    scanner = WebVulnScanner(target)
    
    # Run tests
    scanner.check_security_headers()
    scanner.check_sql_injection()
    scanner.check_xss()
    
    # Generate report
    scanner.generate_report()

if __name__ == "__main__":
    main()