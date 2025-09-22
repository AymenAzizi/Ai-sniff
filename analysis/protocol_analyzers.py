"""
Protocol-specific analyzers for network traffic.
"""
import time
import logging
import re
from collections import deque, Counter
from typing import Dict, List, Optional, Set, Tuple, Any, Deque

from analysis.base import ProtocolAnalyzerBase

logger = logging.getLogger('network_spy.analysis.protocol')


class HTTPAnalyzer(ProtocolAnalyzerBase):
    """
    HTTP protocol analyzer.
    """

    def __init__(self):
        """
        Initialize HTTP analyzer.
        """
        super().__init__()
        self.user_agents = Counter()
        self.suspicious_paths = [
            r'/admin',
            r'/wp-admin',
            r'/phpmyadmin',
            r'/manager',
            r'/shell',
            r'/cgi-bin',
            r'\.php$',
            r'\.asp$',
            r'\.jsp$',
            r'\.git',
            r'\.env',
            r'\.config',
            r'\.bak$',
            r'\.old$',
            r'\.backup$',
            r'\.zip$',
            r'\.tar$',
            r'\.gz$'
        ]
        self.suspicious_methods = ['PUT', 'DELETE', 'TRACE', 'CONNECT']
        self.suspicious_user_agents = [
            r'sqlmap',
            r'nikto',
            r'nmap',
            r'masscan',
            r'zgrab',
            r'gobuster',
            r'dirbuster',
            r'wfuzz',
            r'curl',
            r'wget',
            r'python-requests',
            r'go-http-client',
            r'burp',
            r'zap'
        ]

    def analyze_packet(self, packet: Dict[str, Any]) -> None:
        """
        Analyze a packet.

        Args:
            packet: Packet information
        """
        self._analyze_impl(packet)

    def _analyze_impl(self, packet: Dict[str, Any]) -> None:
        """
        Analyze HTTP packet.

        Args:
            packet: Packet information
        """
        if packet.get('type') != 'http_request':
            return

        # Check for suspicious paths
        url = packet.get('url', '')
        for pattern in self.suspicious_paths:
            if re.search(pattern, url, re.IGNORECASE):
                self._add_anomaly(packet, 'suspicious_path',
                                 f"Suspicious HTTP path detected: {url}")
                break

        # Check for suspicious methods
        method = packet.get('method', '')
        if method in self.suspicious_methods:
            self._add_anomaly(packet, 'suspicious_method',
                             f"Suspicious HTTP method detected: {method}")

        # Check for suspicious user agents
        user_agent = packet.get('headers', {}).get('User-Agent', '')
        if user_agent:
            self.user_agents[user_agent] += 1

            for pattern in self.suspicious_user_agents:
                if re.search(pattern, user_agent, re.IGNORECASE):
                    self._add_anomaly(packet, 'suspicious_user_agent',
                                     f"Suspicious User-Agent detected: {user_agent}")
                    break

        # Check for SQL injection attempts
        if any(re.search(pattern, url, re.IGNORECASE) for pattern in [
            r"'",
            r"--",
            r";",
            r"\/\*",
            r"UNION.*SELECT",
            r"SELECT.*FROM",
            r"INSERT.*INTO",
            r"UPDATE.*SET",
            r"DELETE.*FROM"
        ]):
            self._add_anomaly(packet, 'sql_injection',
                             f"Possible SQL injection attempt detected: {url}")

        # Check for XSS attempts
        if any(re.search(pattern, url, re.IGNORECASE) for pattern in [
            r"<script>",
            r"javascript:",
            r"onerror=",
            r"onload=",
            r"eval\(",
            r"alert\(",
            r"document\.cookie"
        ]):
            self._add_anomaly(packet, 'xss',
                             f"Possible XSS attempt detected: {url}")

    def _add_anomaly(self, packet: Dict[str, Any], anomaly_type: str, description: str) -> None:
        """
        Add an anomaly.

        Args:
            packet: Packet information
            anomaly_type: Type of anomaly
            description: Description of anomaly
        """
        anomaly = {
            'timestamp': packet.get('timestamp', time.time()),
            'type': 'http_anomaly',
            'subtype': anomaly_type,
            'src_ip': packet.get('src_ip'),
            'dst_ip': packet.get('dst_ip'),
            'src_port': packet.get('src_port'),
            'dst_port': packet.get('dst_port'),
            'url': packet.get('url'),
            'method': packet.get('method'),
            'host': packet.get('host'),
            'description': description
        }
        self.anomalies.append(anomaly)
        logger.warning(f"HTTP anomaly detected: {description}")


class DNSAnalyzer(ProtocolAnalyzerBase):
    """
    DNS protocol analyzer.
    """

    def __init__(self):
        """
        Initialize DNS analyzer.
        """
        super().__init__()
        self.domain_counts = Counter()
        self.query_types = Counter()
        self.suspicious_domains = [
            r'\.tk$',
            r'\.top$',
            r'\.xyz$',
            r'\.pw$',
            r'\.cc$',
            r'\.club$',
            r'\.work$',
            r'\.info$',
            r'\.site$',
            r'\.biz$'
        ]
        self.dga_patterns = [
            r'^[a-z0-9]{10,}\.com$',
            r'^[a-z0-9]{8,}\.[a-z]{2,3}$',
            r'^[a-z0-9]{12,}\.[a-z]{2,3}$'
        ]

    def analyze_packet(self, packet: Dict[str, Any]) -> None:
        """
        Analyze a packet.

        Args:
            packet: Packet information
        """
        self._analyze_impl(packet)

    def _analyze_impl(self, packet: Dict[str, Any]) -> None:
        """
        Analyze DNS packet.

        Args:
            packet: Packet information
        """
        if packet.get('type') != 'dns_query':
            return

        query_name = packet.get('query_name', '')
        query_type = packet.get('query_type', '')

        if query_name:
            self.domain_counts[query_name] += 1

        if query_type:
            self.query_types[query_type] += 1

        # Check for suspicious TLDs
        for pattern in self.suspicious_domains:
            if re.search(pattern, query_name, re.IGNORECASE):
                self._add_anomaly(packet, 'suspicious_domain',
                                 f"Suspicious domain detected: {query_name}")
                break

        # Check for potential DGA domains
        for pattern in self.dga_patterns:
            if re.search(pattern, query_name, re.IGNORECASE):
                self._add_anomaly(packet, 'dga_domain',
                                 f"Potential DGA domain detected: {query_name}")
                break

        # Check for DNS tunneling (long subdomains)
        parts = query_name.split('.')
        if len(parts) > 2:
            for part in parts[:-2]:  # Exclude TLD and domain
                if len(part) > 30:
                    self._add_anomaly(packet, 'dns_tunneling',
                                     f"Potential DNS tunneling detected: {query_name}")
                    break

    def _add_anomaly(self, packet: Dict[str, Any], anomaly_type: str, description: str) -> None:
        """
        Add an anomaly.

        Args:
            packet: Packet information
            anomaly_type: Type of anomaly
            description: Description of anomaly
        """
        anomaly = {
            'timestamp': packet.get('timestamp', time.time()),
            'type': 'dns_anomaly',
            'subtype': anomaly_type,
            'src_ip': packet.get('src_ip'),
            'dst_ip': packet.get('dst_ip'),
            'src_port': packet.get('src_port'),
            'dst_port': packet.get('dst_port'),
            'query_name': packet.get('query_name'),
            'query_type': packet.get('query_type'),
            'description': description
        }
        self.anomalies.append(anomaly)
        logger.warning(f"DNS anomaly detected: {description}")


class TLSAnalyzer(ProtocolAnalyzerBase):
    """
    TLS protocol analyzer.
    """

    def __init__(self):
        """
        Initialize TLS analyzer.
        """
        super().__init__()
        self.sni_counts = Counter()
        self.cipher_suites = Counter()
        self.suspicious_ciphers = [
            'TLS_RSA_WITH_RC4_128_SHA',
            'TLS_RSA_WITH_RC4_128_MD5',
            'TLS_RSA_WITH_DES_CBC_SHA',
            'TLS_RSA_EXPORT_WITH_RC4_40_MD5',
            'TLS_RSA_EXPORT_WITH_DES40_CBC_SHA',
            'TLS_DHE_RSA_WITH_DES_CBC_SHA',
            'TLS_DHE_DSS_WITH_DES_CBC_SHA'
        ]

    def analyze_packet(self, packet: Dict[str, Any]) -> None:
        """
        Analyze a packet.

        Args:
            packet: Packet information
        """
        self._analyze_impl(packet)

    def _analyze_impl(self, packet: Dict[str, Any]) -> None:
        """
        Analyze TLS packet.

        Args:
            packet: Packet information
        """
        if packet.get('type') != 'tls_handshake':
            return

        sni = packet.get('sni', '')
        cipher_suite = packet.get('cipher_suite', '')

        if sni:
            self.sni_counts[sni] += 1

        if cipher_suite:
            self.cipher_suites[cipher_suite] += 1

            # Check for weak cipher suites
            if cipher_suite in self.suspicious_ciphers:
                self._add_anomaly(packet, 'weak_cipher',
                                 f"Weak cipher suite detected: {cipher_suite}")

        # Check for self-signed certificates
        if packet.get('self_signed', False):
            self._add_anomaly(packet, 'self_signed_cert',
                             f"Self-signed certificate detected for {sni}")

        # Check for expired certificates
        if packet.get('cert_expired', False):
            self._add_anomaly(packet, 'expired_cert',
                             f"Expired certificate detected for {sni}")

    def _add_anomaly(self, packet: Dict[str, Any], anomaly_type: str, description: str) -> None:
        """
        Add an anomaly.

        Args:
            packet: Packet information
            anomaly_type: Type of anomaly
            description: Description of anomaly
        """
        anomaly = {
            'timestamp': packet.get('timestamp', time.time()),
            'type': 'tls_anomaly',
            'subtype': anomaly_type,
            'src_ip': packet.get('src_ip'),
            'dst_ip': packet.get('dst_ip'),
            'src_port': packet.get('src_port'),
            'dst_port': packet.get('dst_port'),
            'sni': packet.get('sni'),
            'cipher_suite': packet.get('cipher_suite'),
            'description': description
        }
        self.anomalies.append(anomaly)
        logger.warning(f"TLS anomaly detected: {description}")


class TCPAnalyzer(ProtocolAnalyzerBase):
    """
    TCP protocol analyzer.
    """

    def __init__(self):
        """
        Initialize TCP analyzer.
        """
        super().__init__()
        self.connection_counts = Counter()
        self.port_scan_threshold = 10  # Number of different ports in a short time
        self.syn_flood_threshold = 20  # Number of SYN packets in a short time
        self.port_scan_window = 60  # 1 minute window
        self.port_scan_tracking = {}  # {src_ip: {dst_ip: {port1, port2, ...}}}
        self.syn_flood_tracking = {}  # {src_ip: {dst_ip: count}}

    def analyze_packet(self, packet: Dict[str, Any]) -> None:
        """
        Analyze a packet.

        Args:
            packet: Packet information
        """
        self._analyze_impl(packet)

    def _analyze_impl(self, packet: Dict[str, Any]) -> None:
        """
        Analyze TCP packet.

        Args:
            packet: Packet information
        """
        if packet.get('protocol') != 'TCP':
            return

        src_ip = packet.get('src_ip')
        dst_ip = packet.get('dst_ip')
        dst_port = packet.get('dst_port')
        flags = packet.get('tcp_flags', {})
        timestamp = packet.get('timestamp', time.time())

        if not (src_ip and dst_ip and dst_port):
            return

        # Track connection counts
        conn_key = f"{src_ip}:{dst_ip}:{dst_port}"
        self.connection_counts[conn_key] += 1

        # Check for port scanning
        if src_ip not in self.port_scan_tracking:
            self.port_scan_tracking[src_ip] = {}

        if dst_ip not in self.port_scan_tracking[src_ip]:
            self.port_scan_tracking[src_ip][dst_ip] = {'ports': set(), 'first_seen': timestamp}

        tracking = self.port_scan_tracking[src_ip][dst_ip]
        tracking['ports'].add(dst_port)
        tracking['last_seen'] = timestamp

        # Check if this is a port scan
        if (timestamp - tracking['first_seen'] <= self.port_scan_window and
            len(tracking['ports']) >= self.port_scan_threshold):
            self._add_anomaly(packet, 'port_scan',
                             f"Potential port scan detected from {src_ip} to {dst_ip} ({len(tracking['ports'])} ports)")
            # Reset tracking
            tracking['ports'] = set()
            tracking['first_seen'] = timestamp

        # Check for SYN flood
        if flags.get('SYN', False) and not flags.get('ACK', False):
            if src_ip not in self.syn_flood_tracking:
                self.syn_flood_tracking[src_ip] = {}

            if dst_ip not in self.syn_flood_tracking[src_ip]:
                self.syn_flood_tracking[src_ip][dst_ip] = {'count': 0, 'first_seen': timestamp}

            syn_tracking = self.syn_flood_tracking[src_ip][dst_ip]
            syn_tracking['count'] += 1
            syn_tracking['last_seen'] = timestamp

            # Check if this is a SYN flood
            if (timestamp - syn_tracking['first_seen'] <= 5 and  # 5 second window
                syn_tracking['count'] >= self.syn_flood_threshold):
                self._add_anomaly(packet, 'syn_flood',
                                 f"Potential SYN flood detected from {src_ip} to {dst_ip} ({syn_tracking['count']} SYNs)")
                # Reset tracking
                syn_tracking['count'] = 0
                syn_tracking['first_seen'] = timestamp

    def _add_anomaly(self, packet: Dict[str, Any], anomaly_type: str, description: str) -> None:
        """
        Add an anomaly.

        Args:
            packet: Packet information
            anomaly_type: Type of anomaly
            description: Description of anomaly
        """
        anomaly = {
            'timestamp': packet.get('timestamp', time.time()),
            'type': 'tcp_anomaly',
            'subtype': anomaly_type,
            'src_ip': packet.get('src_ip'),
            'dst_ip': packet.get('dst_ip'),
            'src_port': packet.get('src_port'),
            'dst_port': packet.get('dst_port'),
            'tcp_flags': packet.get('tcp_flags'),
            'description': description
        }
        self.anomalies.append(anomaly)
        logger.warning(f"TCP anomaly detected: {description}")


class UDPAnalyzer(ProtocolAnalyzerBase):
    """
    UDP protocol analyzer.
    """

    def __init__(self):
        """
        Initialize UDP analyzer.
        """
        super().__init__()
        self.connection_counts = Counter()
        self.amplification_ports = {
            53: 'DNS',
            123: 'NTP',
            161: 'SNMP',
            1900: 'SSDP',
            11211: 'Memcached'
        }

    def analyze_packet(self, packet: Dict[str, Any]) -> None:
        """
        Analyze a packet.

        Args:
            packet: Packet information
        """
        self._analyze_impl(packet)

    def _analyze_impl(self, packet: Dict[str, Any]) -> None:
        """
        Analyze UDP packet.

        Args:
            packet: Packet information
        """
        if packet.get('protocol') != 'UDP':
            return

        src_ip = packet.get('src_ip')
        dst_ip = packet.get('dst_ip')
        src_port = packet.get('src_port')
        dst_port = packet.get('dst_port')
        length = packet.get('length', 0)

        if not (src_ip and dst_ip and src_port and dst_port):
            return

        # Track connection counts
        conn_key = f"{src_ip}:{dst_ip}:{dst_port}"
        self.connection_counts[conn_key] += 1

        # Check for potential amplification attacks
        if dst_port in self.amplification_ports:
            if length < 100:  # Small request
                service = self.amplification_ports[dst_port]
                self._add_anomaly(packet, 'potential_amplification',
                                 f"Potential {service} amplification attack source detected: {src_ip} -> {dst_ip}:{dst_port}")

        # Check for large responses from amplification ports
        if src_port in self.amplification_ports and length > 1000:
            service = self.amplification_ports[src_port]
            self._add_anomaly(packet, 'amplification_response',
                             f"Large {service} response detected: {src_ip}:{src_port} -> {dst_ip} ({length} bytes)")

    def _add_anomaly(self, packet: Dict[str, Any], anomaly_type: str, description: str) -> None:
        """
        Add an anomaly.

        Args:
            packet: Packet information
            anomaly_type: Type of anomaly
            description: Description of anomaly
        """
        anomaly = {
            'timestamp': packet.get('timestamp', time.time()),
            'type': 'udp_anomaly',
            'subtype': anomaly_type,
            'src_ip': packet.get('src_ip'),
            'dst_ip': packet.get('dst_ip'),
            'src_port': packet.get('src_port'),
            'dst_port': packet.get('dst_port'),
            'length': packet.get('length'),
            'description': description
        }
        self.anomalies.append(anomaly)
        logger.warning(f"UDP anomaly detected: {description}")
