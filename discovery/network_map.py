"""
Network mapping module for maintaining IP-MAC mappings.
"""
import time
import logging
import threading
import socket
import re
import json
import os
import subprocess
from typing import Dict, List, Optional, Set, Tuple, Any
from .arp_scan import ARPScanner
from .fingerprint import get_vendor_from_mac, fingerprint_device

logger = logging.getLogger('network_spy.discovery')

# MAC address OUI (Organizationally Unique Identifier) database
OUI_FILE = os.path.join(os.path.dirname(__file__), 'oui.json')

# Load OUI database if it exists, otherwise create an empty one
try:
    if os.path.exists(OUI_FILE):
        with open(OUI_FILE, 'r') as f:
            OUI_DATABASE = json.load(f)
    else:
        OUI_DATABASE = {}
except Exception as e:
    logger.error(f"Error loading OUI database: {e}")
    OUI_DATABASE = {}

class NetworkMap:
    """
    Network map for maintaining IP-MAC mappings.
    """

    def __init__(self, config: Dict[str, Any], scanner: ARPScanner):
        """
        Initialize network map.

        Args:
            config: Configuration dictionary
            scanner: ARP scanner instance
        """
        self.config = config
        self.scanner = scanner
        self.hosts = {}  # IP -> Host info mapping
        self.lock = threading.Lock()
        self.running = False
        self.scan_thread = None

        # Hostname resolution cache
        self.hostname_cache = {}
        self.hostname_cache_ttl = 3600  # 1 hour TTL for cached hostnames
        self.hostname_cache_timestamps = {}

    def start_scanning(self, interval: int = 60) -> None:
        """
        Start periodic scanning.

        Args:
            interval: Scan interval in seconds
        """
        if self.running:
            return

        self.running = True
        self.scan_thread = threading.Thread(
            target=self._scan_loop,
            args=(interval,),
            daemon=True
        )
        self.scan_thread.start()
        logger.info(f"Started network scanning with interval {interval}s")

    def stop_scanning(self) -> None:
        """
        Stop periodic scanning.
        """
        self.running = False
        if self.scan_thread:
            self.scan_thread.join(timeout=1.0)
            self.scan_thread = None
        logger.info("Stopped network scanning")

    def _scan_loop(self, interval: int) -> None:
        """
        Scan loop for periodic scanning.

        Args:
            interval: Scan interval in seconds
        """
        while self.running:
            self.scan()
            time.sleep(interval)

    def resolve_hostname(self, ip: str) -> str:
        """
        Resolve hostname for an IP address with caching.

        Args:
            ip: IP address

        Returns:
            Hostname or empty string if not resolved
        """
        current_time = time.time()

        # Check if hostname is in cache and not expired
        if ip in self.hostname_cache:
            cache_time = self.hostname_cache_timestamps.get(ip, 0)
            if current_time - cache_time < self.hostname_cache_ttl:
                logger.debug(f"Using cached hostname for {ip}: {self.hostname_cache[ip]}")
                return self.hostname_cache[ip]

        # Not in cache or expired, resolve hostname
        try:
            logger.debug(f"Resolving hostname for {ip}")
            hostname, _, _ = socket.gethostbyaddr(ip)

            # Cache the result
            self.hostname_cache[ip] = hostname
            self.hostname_cache_timestamps[ip] = current_time

            return hostname
        except (socket.herror, socket.gaierror):
            # Cache negative result too
            self.hostname_cache[ip] = ""
            self.hostname_cache_timestamps[ip] = current_time
            return ""
        except Exception as e:
            logger.debug(f"Error resolving hostname for {ip}: {e}")
            return ""

    def get_vendor_from_mac(self, mac: str) -> str:
        """
        Get vendor name from MAC address OUI.

        Args:
            mac: MAC address

        Returns:
            Vendor name or empty string if not found
        """
        # Use the fingerprint module to get vendor
        return get_vendor_from_mac(mac)

    def scan_ports(self, ip: str, ports: List[int] = None) -> List[int]:
        """
        Scan for open ports on a host.

        Args:
            ip: IP address
            ports: List of ports to scan (default: common ports)

        Returns:
            List of open ports
        """
        if ports is None:
            # Common ports to scan
            ports = [
                # Web services
                80, 443, 8080, 8443, 8000, 8888,
                # Remote access
                22, 23, 3389, 5900,
                # File sharing
                21, 445, 139,
                # Database
                1433, 3306, 5432, 6379, 27017,
                # Email
                25, 110, 143, 465, 587, 993, 995,
                # DNS and network
                53, 67, 68, 123, 161, 162,
                # Other common services
                111, 135, 137, 138, 1723, 1900, 5060, 5061
            ]

        open_ports = []
        logger.info(f"Scanning {len(ports)} ports on {ip}")
        start_time = time.time()

        for port in ports:
            try:
                # Create a socket
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.3)  # 300ms timeout for faster scanning

                # Try to connect
                result = s.connect_ex((ip, port))

                # If result is 0, port is open
                if result == 0:
                    open_ports.append(port)
                    logger.debug(f"Port {port} is open on {ip}")

                # Close socket
                s.close()

            except Exception as e:
                logger.debug(f"Error scanning port {port} on {ip}: {e}")

        duration = time.time() - start_time
        logger.info(f"Port scan of {ip} completed in {duration:.2f}s, found {len(open_ports)} open ports")
        return open_ports

    def scan(self) -> Dict[str, Dict[str, Any]]:
        """
        Scan network and update host information.

        Returns:
            Dictionary mapping IP addresses to host information
        """
        network_config = self.config.get('network', {})
        subnet = network_config.get('target_subnet')

        # Scan subnet
        new_hosts = self.scanner.scan(subnet)

        # Update host information
        with self.lock:
            for ip, mac in new_hosts.items():
                if ip in self.hosts:
                    # Update existing host
                    self.hosts[ip]['mac'] = mac
                    self.hosts[ip]['last_seen'] = time.time()
                else:
                    # Get hostname
                    hostname = self.resolve_hostname(ip)

                    # Fingerprint device
                    fingerprint = fingerprint_device(ip, mac, hostname)

                    # Add new host
                    self.hosts[ip] = {
                        'mac': mac,
                        'first_seen': time.time(),
                        'last_seen': time.time(),
                        'name': hostname,
                        'vendor': fingerprint['vendor'],
                        'os': fingerprint['os'],
                        'device_type': fingerprint['device_type'],
                        'open_ports': [],
                        'traffic': {
                            'bytes_sent': 0,
                            'bytes_received': 0,
                            'packets_sent': 0,
                            'packets_received': 0
                        }
                    }

                    # Scan ports in a separate thread to avoid blocking
                    threading.Thread(
                        target=self._scan_ports_thread,
                        args=(ip,),
                        daemon=True
                    ).start()

        return self.hosts

    def _scan_ports_thread(self, ip: str) -> None:
        """
        Scan ports in a separate thread.

        Args:
            ip: IP address
        """
        try:
            # Scan ports
            open_ports = self.scan_ports(ip)

            # Update host information
            with self.lock:
                if ip in self.hosts:
                    self.hosts[ip]['open_ports'] = open_ports
        except Exception as e:
            logger.error(f"Error scanning ports for {ip}: {e}")

    def get_hosts(self) -> Dict[str, Dict[str, Any]]:
        """
        Get host information.

        Returns:
            Dictionary mapping IP addresses to host information
        """
        with self.lock:
            return self.hosts.copy()

    def get_host(self, ip: str) -> Optional[Dict[str, Any]]:
        """
        Get information for a specific host.

        Args:
            ip: IP address

        Returns:
            Host information or None if not found
        """
        with self.lock:
            return self.hosts.get(ip)

    def update_host(self, ip: str, info: Dict[str, Any]) -> None:
        """
        Update information for a specific host.

        Args:
            ip: IP address
            info: Host information
        """
        with self.lock:
            if ip in self.hosts:
                self.hosts[ip].update(info)

    def update_traffic(self, ip: str, sent: int = 0, received: int = 0,
                      packets_sent: int = 0, packets_received: int = 0) -> None:
        """
        Update traffic statistics for a host.

        Args:
            ip: IP address
            sent: Bytes sent
            received: Bytes received
            packets_sent: Packets sent
            packets_received: Packets received
        """
        with self.lock:
            if ip in self.hosts:
                traffic = self.hosts[ip]['traffic']
                traffic['bytes_sent'] += sent
                traffic['bytes_received'] += received
                traffic['packets_sent'] += packets_sent
                traffic['packets_received'] += packets_received

    def remove_host(self, ip: str) -> None:
        """
        Remove a host from the network map.

        Args:
            ip: IP address
        """
        with self.lock:
            if ip in self.hosts:
                del self.hosts[ip]

    def clear_hosts(self) -> None:
        """
        Clear all hosts from the network map.
        """
        with self.lock:
            self.hosts = {}
