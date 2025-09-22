"""
Traffic analysis module for statistical analysis and anomaly detection.
"""
import time
import logging
import threading
import math
import statistics
import os
from collections import defaultdict, deque
from typing import Dict, List, Optional, Set, Tuple, Any, Deque

# Import will be done dynamically to avoid circular imports

logger = logging.getLogger('network_spy.analysis')

class TrafficAnalyzer:
    """
    Traffic analyzer for statistical analysis and anomaly detection.
    """

    def __init__(self, config: Dict[str, Any]):
        """
        Initialize traffic analyzer.

        Args:
            config: Configuration dictionary
        """
        self.config = config
        self.lock = threading.Lock()

        # Traffic statistics
        self.traffic_stats = {
            'total_packets': 0,
            'total_bytes': 0,
            'start_time': time.time(),
            'protocols': defaultdict(int),
            'ports': defaultdict(int),
            'hosts': defaultdict(lambda: {
                'packets_sent': 0,
                'packets_received': 0,
                'bytes_sent': 0,
                'bytes_received': 0,
                'protocols': defaultdict(int),
                'ports': defaultdict(int),
                'connections': defaultdict(int)
            })
        }

        # Time series data for anomaly detection
        self.time_window = 300  # 5 minutes
        self.time_series = {
            'packets_per_second': deque(maxlen=self.time_window),
            'bytes_per_second': deque(maxlen=self.time_window),
            'unique_ips': deque(maxlen=self.time_window),
            'unique_ports': deque(maxlen=self.time_window)
        }

        # Anomaly detection thresholds
        self.anomaly_thresholds = {
            'packets_per_second': 1000,  # Threshold for packets per second
            'bytes_per_second': 1000000,  # Threshold for bytes per second (1 MB)
            'unique_ips': 100,  # Threshold for unique IPs per second
            'unique_ports': 50,  # Threshold for unique ports per second
            'z_score': 3.0  # Z-score threshold for anomaly detection
        }

        # Detected anomalies
        self.anomalies = []

        # Analysis thread
        self.running = False
        self.analysis_thread = None

        # Initialize advanced analysis components
        try:
            # Import components dynamically to avoid circular imports
            from .ml_analyzer import MLAnalyzer
            from .protocol_analyzers import (
                HTTPAnalyzer, DNSAnalyzer, TLSAnalyzer, TCPAnalyzer, UDPAnalyzer
            )
            from .entity_tracker import EntityBehaviorTracker

            # Machine learning analyzer
            self.ml_analyzer = MLAnalyzer(config)

            # Protocol-specific analyzers
            self.protocol_analyzers = {
                'http': HTTPAnalyzer(),
                'dns': DNSAnalyzer(),
                'tls': TLSAnalyzer(),
                'tcp': TCPAnalyzer(),
                'udp': UDPAnalyzer()
            }

            # Entity behavior tracker
            self.entity_tracker = EntityBehaviorTracker(config)

            logger.info("Initialized advanced traffic analysis components")
        except Exception as e:
            logger.error(f"Error initializing advanced analysis components: {e}")
            self.ml_analyzer = None
            self.protocol_analyzers = {}
            self.entity_tracker = None

    def start(self) -> None:
        """
        Start traffic analysis.
        """
        if self.running:
            return

        self.running = True
        self.analysis_thread = threading.Thread(
            target=self._analysis_loop,
            daemon=True
        )
        self.analysis_thread.start()
        logger.info("Started traffic analysis")

        # Start advanced analysis components
        if self.ml_analyzer:
            try:
                self.ml_analyzer.start()
            except Exception as e:
                logger.error(f"Error starting ML analyzer: {e}")

    def stop(self) -> None:
        """
        Stop traffic analysis.
        """
        self.running = False
        if self.analysis_thread:
            self.analysis_thread.join(timeout=1.0)
            self.analysis_thread = None

        # Stop advanced analysis components
        if self.ml_analyzer:
            try:
                self.ml_analyzer.stop()
            except Exception as e:
                logger.error(f"Error stopping ML analyzer: {e}")

        logger.info("Stopped traffic analysis")

    def _analysis_loop(self) -> None:
        """
        Analysis loop for periodic analysis.
        """
        last_time = time.time()
        last_packets = 0
        last_bytes = 0
        unique_ips_set = set()
        unique_ports_set = set()

        while self.running:
            # Sleep for 1 second
            time.sleep(1.0)

            current_time = time.time()
            elapsed = current_time - last_time

            with self.lock:
                # Calculate rates
                current_packets = self.traffic_stats['total_packets']
                current_bytes = self.traffic_stats['total_bytes']

                packets_per_second = (current_packets - last_packets) / elapsed
                bytes_per_second = (current_bytes - last_bytes) / elapsed

                # Update time series
                self.time_series['packets_per_second'].append(packets_per_second)
                self.time_series['bytes_per_second'].append(bytes_per_second)
                self.time_series['unique_ips'].append(len(unique_ips_set))
                self.time_series['unique_ports'].append(len(unique_ports_set))

                # Reset counters
                last_time = current_time
                last_packets = current_packets
                last_bytes = current_bytes
                unique_ips_set = set()
                unique_ports_set = set()

                # Detect anomalies
                self._detect_anomalies()

    def _detect_anomalies(self) -> None:
        """
        Detect anomalies in traffic patterns.
        """
        # Check if we have enough data
        if len(self.time_series['packets_per_second']) < 10:
            return

        # Check for anomalies in each metric
        for metric, values in self.time_series.items():
            if not values:
                continue

            # Calculate statistics
            try:
                mean = statistics.mean(values)
                stdev = statistics.stdev(values)

                # Get latest value
                latest = values[-1]

                # Calculate Z-score
                if stdev > 0:
                    z_score = abs(latest - mean) / stdev
                else:
                    z_score = 0

                # Check if Z-score exceeds threshold
                if z_score > self.anomaly_thresholds['z_score']:
                    # Check if value exceeds absolute threshold
                    if latest > self.anomaly_thresholds.get(metric, 0):
                        anomaly = {
                            'timestamp': time.time(),
                            'metric': metric,
                            'value': latest,
                            'mean': mean,
                            'stdev': stdev,
                            'z_score': z_score,
                            'description': f"Anomaly detected in {metric}: {latest:.2f} (Z-score: {z_score:.2f})"
                        }

                        self.anomalies.append(anomaly)
                        logger.warning(f"Anomaly detected: {anomaly['description']}")
            except Exception as e:
                logger.error(f"Error detecting anomalies: {e}")

    def add_packet(self, packet: Dict[str, Any]) -> None:
        """
        Add packet to traffic statistics.

        Args:
            packet: Packet information
        """
        with self.lock:
            # Update total statistics
            self.traffic_stats['total_packets'] += 1
            self.traffic_stats['total_bytes'] += packet.get('length', 0)

            # Update protocol statistics
            protocol = packet.get('protocol', 'unknown')
            self.traffic_stats['protocols'][protocol] += 1

            # Update port statistics
            src_port = packet.get('src_port')
            dst_port = packet.get('dst_port')

            if src_port:
                self.traffic_stats['ports'][src_port] += 1

            if dst_port:
                self.traffic_stats['ports'][dst_port] += 1

            # Update host statistics
            src_ip = packet.get('src_ip')
            dst_ip = packet.get('dst_ip')

            if src_ip:
                host_stats = self.traffic_stats['hosts'][src_ip]
                host_stats['packets_sent'] += 1
                host_stats['bytes_sent'] += packet.get('length', 0)
                host_stats['protocols'][protocol] += 1

                if dst_port:
                    host_stats['ports'][dst_port] += 1

                if dst_ip:
                    host_stats['connections'][dst_ip] += 1

            if dst_ip:
                host_stats = self.traffic_stats['hosts'][dst_ip]
                host_stats['packets_received'] += 1
                host_stats['bytes_received'] += packet.get('length', 0)
                host_stats['protocols'][protocol] += 1

                if src_port:
                    host_stats['ports'][src_port] += 1

        # Process with advanced analysis components
        try:
            # Add timestamp if not present
            if 'timestamp' not in packet:
                packet['timestamp'] = time.time()

            # Process with ML analyzer
            if self.ml_analyzer:
                self.ml_analyzer.analyze_packet(packet)

            # Process with protocol-specific analyzers
            packet_type = packet.get('type', '')
            if packet_type.startswith('http_') and 'http' in self.protocol_analyzers:
                self.protocol_analyzers['http'].analyze_packet(packet)
            elif packet_type.startswith('dns_') and 'dns' in self.protocol_analyzers:
                self.protocol_analyzers['dns'].analyze_packet(packet)
            elif packet_type.startswith('tls_') and 'tls' in self.protocol_analyzers:
                self.protocol_analyzers['tls'].analyze_packet(packet)
            elif protocol == 'TCP' and 'tcp' in self.protocol_analyzers:
                self.protocol_analyzers['tcp'].analyze_packet(packet)
            elif protocol == 'UDP' and 'udp' in self.protocol_analyzers:
                self.protocol_analyzers['udp'].analyze_packet(packet)

            # Update entity behavior tracker
            if self.entity_tracker:
                self.entity_tracker.analyze_packet(packet)

        except Exception as e:
            logger.error(f"Error in advanced packet analysis: {e}")

    def get_statistics(self) -> Dict[str, Any]:
        """
        Get traffic statistics.

        Returns:
            Traffic statistics
        """
        with self.lock:
            # Calculate derived statistics
            stats = {
                'total_packets': self.traffic_stats['total_packets'],
                'total_bytes': self.traffic_stats['total_bytes'],
                'duration': time.time() - self.traffic_stats['start_time'],
                'packets_per_second': 0,
                'bytes_per_second': 0,
                'top_protocols': [],
                'top_ports': [],
                'top_talkers': [],
                'top_listeners': []
            }

            # Calculate rates
            if stats['duration'] > 0:
                stats['packets_per_second'] = stats['total_packets'] / stats['duration']
                stats['bytes_per_second'] = stats['total_bytes'] / stats['duration']

            # Get top protocols
            protocols = sorted(
                self.traffic_stats['protocols'].items(),
                key=lambda x: x[1],
                reverse=True
            )[:10]
            stats['top_protocols'] = [{'protocol': p, 'count': c} for p, c in protocols]

            # Get top ports
            ports = sorted(
                self.traffic_stats['ports'].items(),
                key=lambda x: x[1],
                reverse=True
            )[:10]
            stats['top_ports'] = [{'port': p, 'count': c} for p, c in ports]

            # Get top talkers (hosts sending the most traffic)
            talkers = sorted(
                self.traffic_stats['hosts'].items(),
                key=lambda x: x[1]['bytes_sent'],
                reverse=True
            )[:10]
            stats['top_talkers'] = [
                {
                    'ip': ip,
                    'bytes_sent': host['bytes_sent'],
                    'packets_sent': host['packets_sent']
                }
                for ip, host in talkers
            ]

            # Get top listeners (hosts receiving the most traffic)
            listeners = sorted(
                self.traffic_stats['hosts'].items(),
                key=lambda x: x[1]['bytes_received'],
                reverse=True
            )[:10]
            stats['top_listeners'] = [
                {
                    'ip': ip,
                    'bytes_received': host['bytes_received'],
                    'packets_received': host['packets_received']
                }
                for ip, host in listeners
            ]

            return stats

    def get_anomalies(self) -> List[Dict[str, Any]]:
        """
        Get detected anomalies.

        Returns:
            List of anomalies
        """
        all_anomalies = []

        with self.lock:
            # Get basic anomalies
            all_anomalies.extend(self.anomalies.copy())

        # Get anomalies from advanced components
        try:
            # Get ML anomalies
            if self.ml_analyzer:
                ml_anomalies = self.ml_analyzer.get_anomalies()
                all_anomalies.extend(ml_anomalies)

            # Get protocol-specific anomalies
            for protocol, analyzer in self.protocol_analyzers.items():
                protocol_anomalies = analyzer.get_anomalies()
                all_anomalies.extend(protocol_anomalies)

            # Get entity behavior anomalies
            if self.entity_tracker:
                entity_anomalies = self.entity_tracker.get_anomalies()
                all_anomalies.extend(entity_anomalies)

        except Exception as e:
            logger.error(f"Error getting anomalies from advanced components: {e}")

        # Sort by timestamp (newest first)
        all_anomalies.sort(key=lambda x: x.get('timestamp', 0), reverse=True)

        return all_anomalies

    def clear_anomalies(self) -> None:
        """
        Clear detected anomalies.
        """
        with self.lock:
            self.anomalies = []

        # Clear anomalies in advanced components
        try:
            # Clear ML anomalies
            if self.ml_analyzer:
                self.ml_analyzer.clear_anomalies()

            # Clear protocol-specific anomalies
            for protocol, analyzer in self.protocol_analyzers.items():
                analyzer.clear_anomalies()

            # Clear entity behavior anomalies
            if self.entity_tracker:
                self.entity_tracker.clear_anomalies()

        except Exception as e:
            logger.error(f"Error clearing anomalies in advanced components: {e}")
