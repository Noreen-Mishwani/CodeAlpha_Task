#!/usr/bin/env python3
from scapy.all import *
import datetime
import argparse
import re
import urllib.parse

class TCPPacketCapture:
    def __init__(self, interface=None, count=0, filter_string="", verbose=False, show_searches=True):
        self.interface = interface
        self.count = count
        self.verbose = verbose
        self.show_searches = show_searches
        # Force TCP-only filter
        base_filter = "tcp"
        if filter_string:
            self.filter_string = f"{base_filter} and ({filter_string})"
        else:
            self.filter_string = base_filter
        self.packet_count = 0
        self.connections = {}
        
    def packet_handler(self, packet):
        """Process each captured TCP packet"""
        if not packet.haslayer(TCP) or not packet.haslayer(IP):
            return
            
        self.packet_count += 1
        timestamp = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
        
        ip = packet[IP]
        tcp = packet[TCP]
        
        direction = "→"
        src_service = self.get_service_name(tcp.sport)
        dst_service = self.get_service_name(tcp.dport)
        flags = self.get_tcp_flags(tcp.flags)
        
        # Print the main packet info
        print(f"[{timestamp}] #{self.packet_count:4d} {ip.src:15} :{tcp.sport:5} {src_service:8} {direction} {ip.dst:15} :{tcp.dport:5} {dst_service:8} | {flags:12} | Size: {len(packet):4d}")
        
        # Show payload information
        if packet.haslayer(Raw):
            self.analyze_payload(packet, tcp)
    
    def analyze_payload(self, packet, tcp):
        """Analyze packet payload for interesting data"""
        payload = packet[Raw].load
        
        try:
            decoded = payload.decode('utf-8', errors='ignore')
            
            # Search for search queries
            if self.show_searches:
                self.extract_search_queries(decoded, tcp)
            
            # Show HTTP info in verbose mode
            if self.verbose:
                self.show_http_details(decoded, tcp)
                
            # Extract form data and credentials
            self.extract_form_data(decoded)
            
        except Exception as e:
            if self.verbose:
                print(f"      → Payload decode error: {e}")
    
    def extract_search_queries(self, decoded, tcp):
        """Extract and display search queries from various search engines"""
        search_patterns = {
            'google': r'q=([^&]+)',
            'bing': r'q=([^&]+)',
            'yahoo': r'p=([^&]+)',
            'duckduckgo': r'q=([^&]+)',
            'baidu': r'wd=([^&]+)',
            'yandex': r'text=([^&]+)',
            'search': r'search\?.*?q=([^&]+)',
            'query': r'query=([^&]+)'
        }
        
        # Check for search engine domains in the payload
        search_domains = {
            'google.com': 'Google',
            'google.co': 'Google',
            'bing.com': 'Bing',
            'yahoo.com': 'Yahoo',
            'duckduckgo.com': 'DuckDuckGo',
            'baidu.com': 'Baidu',
            'yandex.com': 'Yandex',
            'search.yahoo.com': 'Yahoo'
        }
        
        found_searches = []
        
        # Check for search engine domains first
        for domain, engine in search_domains.items():
            if domain in decoded.lower():
                # Look for search queries
                for pattern_name, pattern in search_patterns.items():
                    matches = re.findall(pattern, decoded, re.IGNORECASE)
                    for match in matches:
                        if len(match) > 3:  # Minimum query length
                            try:
                                query = urllib.parse.unquote(match)
                                if any(keyword in query.lower() for keyword in ['search', 'query', 'q=']):
                                    continue  # Skip meta patterns
                                found_searches.append(f"{engine}: {query}")
                            except:
                                found_searches.append(f"{engine}: {match}")
        
        # Remove duplicates and display
        for search in set(found_searches):
            print(f"      🔍 SEARCH: {search}")
    
    def show_http_details(self, decoded, tcp):
        """Show detailed HTTP information"""
        http_headers = [
            'GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS',
            'HTTP/1.1', 'Host:', 'User-Agent:', 'Referer:',
            'Cookie:', 'Authorization:'
        ]
        
        for header in http_headers:
            if header in decoded:
                lines = decoded.split('\r\n')
                for line in lines:
                    if line.startswith(header):
                        if header in ['Cookie:', 'Authorization:']:
                            print(f"      🔐 {line[:80]}...")
                        else:
                            print(f"      📡 {line[:80]}")
                break
    
    def extract_form_data(self, decoded):
        """Extract form data and potential credentials"""
        # Look for form data patterns
        form_patterns = [
            r'username=([^&]+)',
            r'password=([^&]+)',
            r'email=([^&]+)',
            r'login=([^&]+)',
            r'user=([^&]+)',
            r'pass=([^&]+)'
        ]
        
        for pattern in form_patterns:
            matches = re.findall(pattern, decoded, re.IGNORECASE)
            for match in matches:
                if match and len(match) > 0:
                    try:
                        value = urllib.parse.unquote(match)
                        if pattern in ['password=([^&]+)', 'pass=([^&]+)']:
                            print(f"      🗝️  {pattern.split('=')[0]}=***HIDDEN***")
                        else:
                            print(f"      📝 {pattern.split('=')[0]}={value[:50]}")
                    except:
                        pass
    
    def get_service_name(self, port):
        """Get common service name for port"""
        common_ports = {
            80: "HTTP", 443: "HTTPS", 22: "SSH", 21: "FTP", 25: "SMTP",
            53: "DNS", 110: "POP3", 143: "IMAP", 993: "IMAPS", 995: "POP3S",
            3306: "MySQL", 5432: "PostgreSQL", 27017: "MongoDB", 6379: "Redis",
            8080: "HTTP-P", 8443: "HTTPS-P", 3389: "RDP", 5900: "VNC",
            23: "Telnet", 514: "Syslog", 161: "SNMP", 389: "LDAP", 636: "LDAPS",
            587: "SMTP-S", 465: "SMTP-S", 119: "NNTP", 1433: "MSSQL", 1521: "Oracle"
        }
        return common_ports.get(port, "")
    
    def get_tcp_flags(self, flags):
        """Convert TCP flags to readable string"""
        flag_descriptions = []
        if flags & 0x01: flag_descriptions.append("FIN")
        if flags & 0x02: flag_descriptions.append("SYN")
        if flags & 0x04: flag_descriptions.append("RST")
        if flags & 0x08: flag_descriptions.append("PSH")
        if flags & 0x10: flag_descriptions.append("ACK")
        if flags & 0x20: flag_descriptions.append("URG")
        if flags & 0x40: flag_descriptions.append("ECE")
        if flags & 0x80: flag_descriptions.append("CWR")
        return " ".join(flag_descriptions) if flag_descriptions else "None"
    
    def start_capture(self):
        """Start TCP packet capture"""
        print(f"Starting TCP packet capture on interface: {self.interface or 'default'}")
        print(f"Filter: {self.filter_string}")
        print(f"Count: {self.count if self.count > 0 else 'unlimited'}")
        print(f"Verbose: {self.verbose}")
        print(f"Show searches: {self.show_searches}")
        print("Press Ctrl+C to stop capture\n")
        
        # Print header
        print(f"{'Time':12} {'#':4} {'Source IP':15} {'Port':5} {'Service':8} {'':1} {'Dest IP':15} {'Port':5} {'Service':8} {'Flags':12} {'Size':6}")
        print("-" * 100)
        
        try:
            sniff(
                iface=self.interface,
                count=self.count,
                filter=self.filter_string,
                prn=self.packet_handler,
                store=0
            )
        except KeyboardInterrupt:
            print(f"\nCapture stopped. Total TCP packets captured: {self.packet_count}")
        except PermissionError:
            print("Error: Permission denied. Try running with sudo/Administrator privileges.")
        except Exception as e:
            print(f"Error during capture: {e}")

def list_interfaces():
    """List available network interfaces"""
    print("Available network interfaces:")
    try:
        interfaces = get_windows_if_list() if conf.use_pcap else get_if_list()
        for i, iface in enumerate(interfaces):
            print(f"  {i}: {iface}")
    except Exception as e:
        print(f"Error listing interfaces: {e}")

def main():
    parser = argparse.ArgumentParser(description="TCP Packet Capture Tool with Search Detection", 
                                   formatter_class=argparse.RawDescriptionHelpFormatter,
                                   epilog="""
Examples:
  %(prog)s                          # Capture all TCP traffic with search detection
  %(prog)s -f "port 80"            # Capture only HTTP traffic
  %(prog)s -f "port 443" -c 100    # Capture 100 HTTPS packets
  %(prog)s -f "host google.com"    # Capture traffic to/from Google
  %(prog)s -v                      # Verbose mode with HTTP details
  %(prog)s -l                      # List available interfaces
  %(prog)s --no-search             # Disable search query detection
                                   """)
    parser.add_argument("-i", "--interface", help="Network interface to capture on")
    parser.add_argument("-c", "--count", type=int, default=0, 
                       help="Number of packets to capture (0 = unlimited)")
    parser.add_argument("-f", "--filter", default="", 
                       help="Additional BPF filter (e.g., 'port 80')")
    parser.add_argument("-v", "--verbose", action="store_true", 
                       help="Show HTTP details and more information")
    parser.add_argument("--no-search", action="store_true", 
                       help="Disable search query detection")
    parser.add_argument("-l", "--list", action="store_true", 
                       help="List available interfaces")
    
    args = parser.parse_args()
    
    if args.list:
        list_interfaces()
        return
    
    # Create and start TCP packet capture
    capture = TCPPacketCapture(
        interface=args.interface,
        count=args.count,
        filter_string=args.filter,
        verbose=args.verbose,
        show_searches=not args.no_search
    )
    
    capture.start_capture()

if __name__ == "__main__":
    main()