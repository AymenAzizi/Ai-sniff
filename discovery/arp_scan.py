"""
ARP scanning module for network discovery.
"""
import time
import logging
from typing import Dict, List, Optional, Set, Tuple
from scapy.all import ARP, Ether, srp
import ipaddress

logger = logging.getLogger('network_spy.discovery')

class ARPScanner:
    """
    ARP scanner for network discovery.
    """
    
    def __init__(self, interface: str, timeout: float = 2.0):
        """
        Initialize ARP scanner.
        
        Args:
            interface: Network interface to use
            timeout: Timeout for ARP requests in seconds
        """
        self.interface = interface
        self.timeout = timeout
        self.hosts = {}  # IP -> MAC mapping
        
    def scan(self, subnet: str) -> Dict[str, str]:
        """
        Scan subnet for live hosts using ARP.
        
        Args:
            subnet: Subnet to scan in CIDR notation (e.g., "192.168.1.0/24")
            
        Returns:
            Dictionary mapping IP addresses to MAC addresses
        """
        logger.info(f"Scanning subnet {subnet} on interface {self.interface}")
        
        # Create ARP request packet
        arp = ARP(pdst=subnet)
        ether = Ether(dst="ff:ff:ff:ff:ff:ff")  # Broadcast
        packet = ether/arp
        
        try:
            # Send packet and capture responses
            start_time = time.time()
            result, _ = srp(packet, timeout=self.timeout, iface=self.interface, verbose=0)
            scan_time = time.time() - start_time
            
            # Process responses
            hosts = {}
            for sent, received in result:
                hosts[received.psrc] = received.hwsrc
            
            logger.info(f"Scan completed in {scan_time:.2f}s, found {len(hosts)} hosts")
            self.hosts.update(hosts)
            return hosts
            
        except Exception as e:
            logger.error(f"Error during ARP scan: {e}")
            return {}
    
    def scan_multiple(self, subnets: List[str]) -> Dict[str, str]:
        """
        Scan multiple subnets for live hosts.
        
        Args:
            subnets: List of subnets in CIDR notation
            
        Returns:
            Dictionary mapping IP addresses to MAC addresses
        """
        all_hosts = {}
        for subnet in subnets:
            hosts = self.scan(subnet)
            all_hosts.update(hosts)
        return all_hosts
    
    def scan_ip_range(self, start_ip: str, end_ip: str) -> Dict[str, str]:
        """
        Scan IP range for live hosts.
        
        Args:
            start_ip: Start IP address
            end_ip: End IP address
            
        Returns:
            Dictionary mapping IP addresses to MAC addresses
        """
        # Convert IP addresses to integers
        start = int(ipaddress.IPv4Address(start_ip))
        end = int(ipaddress.IPv4Address(end_ip))
        
        # Create list of IP addresses
        ip_list = [str(ipaddress.IPv4Address(ip)) for ip in range(start, end + 1)]
        
        # Create ARP request packets
        packets = []
        for ip in ip_list:
            arp = ARP(pdst=ip)
            ether = Ether(dst="ff:ff:ff:ff:ff:ff")
            packets.append(ether/arp)
        
        try:
            # Send packets and capture responses
            start_time = time.time()
            result, _ = srp(packets, timeout=self.timeout, iface=self.interface, verbose=0)
            scan_time = time.time() - start_time
            
            # Process responses
            hosts = {}
            for sent, received in result:
                hosts[received.psrc] = received.hwsrc
            
            logger.info(f"Scan completed in {scan_time:.2f}s, found {len(hosts)} hosts")
            self.hosts.update(hosts)
            return hosts
            
        except Exception as e:
            logger.error(f"Error during ARP scan: {e}")
            return {}
    
    def get_hosts(self) -> Dict[str, str]:
        """
        Get discovered hosts.
        
        Returns:
            Dictionary mapping IP addresses to MAC addresses
        """
        return self.hosts
    
    def clear_hosts(self) -> None:
        """
        Clear discovered hosts.
        """
        self.hosts = {}
