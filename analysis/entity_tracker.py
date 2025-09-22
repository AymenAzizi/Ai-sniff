"""
Entity behavior tracking for network traffic analysis.
"""
import time
import logging
import threading
import ipaddress
from collections import defaultdict, deque
from typing import Dict, List, Optional, Set, Tuple, Any, Deque

from analysis.base import EntityTrackerBase

logger = logging.getLogger('network_spy.analysis.entity')

class EntityProfile:
    """
    Profile for a network entity (host).
    """

    def __init__(self, ip: str):
        """
        Initialize entity profile.

        Args:
            ip: IP address of the entity
        """
        self.ip = ip
        self.first_seen = time.time()
        self.last_seen = time.time()

        # Connection patterns
        self.dst_ips = set()
        self.dst_ports = set()
        self.src_ports = set()
        self.protocols = set()

        # Traffic statistics
        self.bytes_sent = 0
        self.bytes_received = 0
        self.packets_sent = 0
        self.packets_received = 0

        # Service information
        self.services = {}  # {port: service_name}
        self.open_ports = set()

        # Behavioral patterns
        self.hourly_activity = [0] * 24  # Activity by hour
        self.daily_activity = [0] * 7    # Activity by day of week

        # Recent connections
        self.recent_connections = deque(maxlen=100)

        # Anomaly scores
        self.anomaly_score = 0.0
        self.anomalies = deque(maxlen=20)

    def update_sent(self, packet: Dict[str, Any]) -> None:
        """
        Update profile with sent packet.

        Args:
            packet: Packet information
        """
        self.last_seen = packet.get('timestamp', time.time())

        # Update destination
        dst_ip = packet.get('dst_ip')
        if dst_ip:
            self.dst_ips.add(dst_ip)

        # Update ports
        dst_port = packet.get('dst_port')
        if dst_port:
            self.dst_ports.add(dst_port)

        src_port = packet.get('src_port')
        if src_port:
            self.src_ports.add(src_port)

        # Update protocol
        protocol = packet.get('protocol')
        if protocol:
            self.protocols.add(protocol)

        # Update traffic stats
        length = packet.get('length', 0)
        self.bytes_sent += length
        self.packets_sent += 1

        # Update activity patterns
        timestamp = packet.get('timestamp', time.time())
        hour = time.localtime(timestamp).tm_hour
        day = time.localtime(timestamp).tm_wday

        self.hourly_activity[hour] += 1
        self.daily_activity[day] += 1

        # Add to recent connections
        if dst_ip and dst_port:
            conn = {
                'timestamp': timestamp,
                'dst_ip': dst_ip,
                'dst_port': dst_port,
                'src_port': src_port,
                'protocol': protocol,
                'length': length
            }
            self.recent_connections.append(conn)

    def update_received(self, packet: Dict[str, Any]) -> None:
        """
        Update profile with received packet.

        Args:
            packet: Packet information
        """
        self.last_seen = packet.get('timestamp', time.time())

        # Update ports
        src_port = packet.get('src_port')
        if src_port:
            # This could indicate a service running on this port
            self.open_ports.add(src_port)

            # Try to identify the service
            if src_port not in self.services:
                service = self._identify_service(src_port, packet)
                if service:
                    self.services[src_port] = service

        # Update traffic stats
        length = packet.get('length', 0)
        self.bytes_received += length
        self.packets_received += 1

    def _identify_service(self, port: int, packet: Dict[str, Any]) -> Optional[str]:
        """
        Identify service based on port and packet content.

        Args:
            port: Port number
            packet: Packet information

        Returns:
            Service name or None
        """
        # Common ports
        common_ports = {
            21: 'FTP',
            22: 'SSH',
            23: 'Telnet',
            25: 'SMTP',
            53: 'DNS',
            80: 'HTTP',
            110: 'POP3',
            143: 'IMAP',
            443: 'HTTPS',
            465: 'SMTPS',
            587: 'SMTP',
            993: 'IMAPS',
            995: 'POP3S',
            1433: 'MSSQL',
            1521: 'Oracle',
            3306: 'MySQL',
            3389: 'RDP',
            5432: 'PostgreSQL',
            5900: 'VNC',
            8080: 'HTTP-Proxy',
            8443: 'HTTPS-Alt'
        }

        if port in common_ports:
            return common_ports[port]

        # Try to identify based on packet type
        packet_type = packet.get('type')
        if packet_type == 'http_response':
            return 'HTTP'
        elif packet_type == 'dns_response':
            return 'DNS'
        elif packet_type == 'tls_handshake':
            return 'TLS'

        return None

    def add_anomaly(self, anomaly: Dict[str, Any]) -> None:
        """
        Add an anomaly to the entity profile.

        Args:
            anomaly: Anomaly information
        """
        self.anomalies.append(anomaly)
        self.anomaly_score += 1.0  # Simple increment for now

        # Decay anomaly score over time
        current_time = time.time()
        time_diff = current_time - anomaly.get('timestamp', current_time)
        if time_diff > 3600:  # 1 hour
            self.anomaly_score = max(0, self.anomaly_score - 0.1)

    def get_summary(self) -> Dict[str, Any]:
        """
        Get a summary of the entity profile.

        Returns:
            Profile summary
        """
        return {
            'ip': self.ip,
            'first_seen': self.first_seen,
            'last_seen': self.last_seen,
            'uptime': self.last_seen - self.first_seen,
            'connections': {
                'unique_dst_ips': len(self.dst_ips),
                'unique_dst_ports': len(self.dst_ports),
                'unique_src_ports': len(self.src_ports),
                'protocols': list(self.protocols)
            },
            'traffic': {
                'bytes_sent': self.bytes_sent,
                'bytes_received': self.bytes_received,
                'packets_sent': self.packets_sent,
                'packets_received': self.packets_received
            },
            'services': self.services,
            'open_ports': list(self.open_ports),
            'anomaly_score': self.anomaly_score,
            'anomalies': len(self.anomalies)
        }


class EntityBehaviorTracker(EntityTrackerBase):
    """
    Track behavior of network entities.
    """

    def __init__(self, config: Dict[str, Any]):
        """
        Initialize entity behavior tracker.

        Args:
            config: Configuration dictionary
        """
        super().__init__(config)
        self.entities = {}  # {ip: EntityProfile}
        self.lock = threading.Lock()

        # Thresholds for anomaly detection
        self.thresholds = {
            'max_dst_ips': 50,        # Max unique destination IPs in a short time
            'max_dst_ports': 30,      # Max unique destination ports in a short time
            'max_connection_rate': 20, # Max connections per second
            'max_data_rate': 10 * 1024 * 1024,  # 10 MB/s
            'max_anomaly_score': 5.0  # Max anomaly score before alerting
        }

    def analyze_packet(self, packet: Dict[str, Any]) -> None:
        """
        Analyze a packet and update entity profiles.

        Args:
            packet: Packet information
        """
        self.update(packet)

    def update(self, packet: Dict[str, Any]) -> None:
        """
        Update entity profiles with a packet.

        Args:
            packet: Packet information
        """
        src_ip = packet.get('src_ip')
        dst_ip = packet.get('dst_ip')

        if not (src_ip and dst_ip):
            return

        with self.lock:
            # Update source entity
            if src_ip not in self.entities:
                self.entities[src_ip] = EntityProfile(src_ip)

            self.entities[src_ip].update_sent(packet)

            # Update destination entity
            if dst_ip not in self.entities:
                self.entities[dst_ip] = EntityProfile(dst_ip)

            self.entities[dst_ip].update_received(packet)

            # Check for anomalies
            self._check_anomalies(src_ip, packet)

    def _check_anomalies(self, ip: str, packet: Dict[str, Any]) -> None:
        """
        Check for anomalies in entity behavior.

        Args:
            ip: IP address to check
            packet: Latest packet
        """
        entity = self.entities.get(ip)
        if not entity:
            return

        timestamp = packet.get('timestamp', time.time())

        # Check for scanning behavior
        if len(entity.dst_ips) > self.thresholds['max_dst_ips']:
            self._add_anomaly(entity, 'scanning_behavior',
                             f"Entity {ip} is connecting to many IPs ({len(entity.dst_ips)})")

        if len(entity.dst_ports) > self.thresholds['max_dst_ports']:
            self._add_anomaly(entity, 'port_scanning',
                             f"Entity {ip} is connecting to many ports ({len(entity.dst_ports)})")

        # Check for high connection rate
        recent_conns = [c for c in entity.recent_connections
                       if c.get('timestamp', 0) > timestamp - 60]  # Last minute

        if len(recent_conns) > self.thresholds['max_connection_rate'] * 60:
            self._add_anomaly(entity, 'high_connection_rate',
                             f"Entity {ip} has a high connection rate ({len(recent_conns)} in 60s)")

        # Check for high data rate
        recent_bytes = sum(c.get('length', 0) for c in recent_conns)
        if recent_bytes > self.thresholds['max_data_rate']:
            self._add_anomaly(entity, 'high_data_rate',
                             f"Entity {ip} has a high data rate ({recent_bytes/1024/1024:.2f} MB in 60s)")

        # Check overall anomaly score
        if entity.anomaly_score > self.thresholds['max_anomaly_score']:
            self._add_anomaly(entity, 'high_anomaly_score',
                             f"Entity {ip} has a high anomaly score ({entity.anomaly_score:.2f})")

    def _add_anomaly(self, entity: EntityProfile, anomaly_type: str, description: str) -> None:
        """
        Add an anomaly.

        Args:
            entity: Entity profile
            anomaly_type: Type of anomaly
            description: Description of anomaly
        """
        anomaly = {
            'timestamp': time.time(),
            'type': 'entity_anomaly',
            'subtype': anomaly_type,
            'ip': entity.ip,
            'description': description,
            'entity_summary': entity.get_summary()
        }

        # Add to entity profile
        entity.add_anomaly(anomaly)

        # Add to global anomalies
        self.anomalies.append(anomaly)

        logger.warning(f"Entity anomaly detected: {description}")

    def get_anomalies(self) -> List[Dict[str, Any]]:
        """
        Get detected anomalies.

        Returns:
            List of anomalies
        """
        with self.lock:
            return list(self.anomalies)

    def clear_anomalies(self) -> None:
        """
        Clear anomaly history.
        """
        with self.lock:
            self.anomalies.clear()

    def get_entity_profiles(self) -> Dict[str, Dict[str, Any]]:
        """
        Get all entity profiles.

        Returns:
            Dictionary mapping IP addresses to profile summaries
        """
        with self.lock:
            return {ip: entity.get_summary() for ip, entity in self.entities.items()}
