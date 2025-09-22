"""
ARP restoration module for cleaning up after MITM attacks.
"""
import logging
from typing import Dict, List, Optional
from scapy.all import ARP, send

logger = logging.getLogger('network_spy.mitm')

class ARPRestorer:
    """
    ARP restorer for cleaning up after MITM attacks.
    """
    
    def __init__(self, interface: str):
        """
        Initialize ARP restorer.
        
        Args:
            interface: Network interface to use
        """
        self.interface = interface
    
    def restore(self, target_ip: str, target_mac: str,
               gateway_ip: str, gateway_mac: str, count: int = 5) -> None:
        """
        Restore ARP tables for a target and gateway.
        
        Args:
            target_ip: Target IP address
            target_mac: Target MAC address
            gateway_ip: Gateway IP address
            gateway_mac: Gateway MAC address
            count: Number of restoration packets to send
        """
        logger.info(f"Restoring ARP tables for {target_ip} and {gateway_ip}")
        
        # Restore target's ARP table (tell target the real gateway MAC)
        self._send_restore_packet(
            target_ip, target_mac,
            gateway_ip, gateway_mac,
            count
        )
        
        # Restore gateway's ARP table (tell gateway the real target MAC)
        self._send_restore_packet(
            gateway_ip, gateway_mac,
            target_ip, target_mac,
            count
        )
    
    def restore_multiple(self, targets: Dict[str, str],
                        gateway_ip: str, gateway_mac: str, count: int = 5) -> None:
        """
        Restore ARP tables for multiple targets and gateway.
        
        Args:
            targets: Dictionary mapping target IPs to MACs
            gateway_ip: Gateway IP address
            gateway_mac: Gateway MAC address
            count: Number of restoration packets to send
        """
        logger.info(f"Restoring ARP tables for {len(targets)} targets and gateway")
        
        for target_ip, target_mac in targets.items():
            self.restore(
                target_ip, target_mac,
                gateway_ip, gateway_mac,
                count
            )
    
    def _send_restore_packet(self, dst_ip: str, dst_mac: str,
                           src_ip: str, src_mac: str, count: int) -> None:
        """
        Send ARP restoration packet.
        
        Args:
            dst_ip: Destination IP address
            dst_mac: Destination MAC address
            src_ip: Source IP address (real IP)
            src_mac: Source MAC address (real MAC)
            count: Number of packets to send
        """
        # Create ARP packet
        arp = ARP(
            op=2,  # is-at (response)
            pdst=dst_ip,
            hwdst=dst_mac,
            psrc=src_ip,
            hwsrc=src_mac
        )
        
        # Send packet multiple times
        try:
            send(arp, count=count, verbose=0, iface=self.interface)
        except Exception as e:
            logger.error(f"Error sending ARP restoration packet: {e}")
