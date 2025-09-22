"""
TLS parser module for extracting information from TLS packets.
"""
import logging
from typing import Dict, List, Optional, Set, Tuple, Any
from scapy.all import Packet, IP, TCP, Raw

logger = logging.getLogger('network_spy.parser')

class TLSParser:
    """
    TLS parser for extracting information from TLS packets.
    """
    
    def __init__(self):
        """
        Initialize TLS parser.
        """
        self.tls_sessions = {}  # TCP stream -> TLS session info
        self.sni_domains = {}  # IP -> SNI domain
    
    def parse_packet(self, packet: Packet) -> Optional[Dict[str, Any]]:
        """
        Parse TLS packet.
        
        Args:
            packet: Packet to parse
            
        Returns:
            Dictionary with extracted information or None
        """
        # Check if packet has TCP layer
        if not packet.haslayer(TCP):
            return None
        
        # Check if packet has Raw layer (TLS data)
        if not packet.haslayer(Raw):
            return None
        
        # Get TCP stream identifier
        src_ip = packet.getlayer(IP).src if packet.haslayer(IP) else None
        dst_ip = packet.getlayer(IP).dst if packet.haslayer(IP) else None
        src_port = packet.getlayer(TCP).sport
        dst_port = packet.getlayer(TCP).dport
        stream_id = f"{src_ip}:{src_port}-{dst_ip}:{dst_port}"
        
        # Get raw data
        raw_data = packet.getlayer(Raw).load
        
        # Check if TLS handshake
        if len(raw_data) > 5 and raw_data[0] == 0x16:  # Handshake
            return self._parse_tls_handshake(raw_data, stream_id, src_ip, dst_ip)
        
        return None
    
    def _parse_tls_handshake(self, data: bytes, stream_id: str, src_ip: str, dst_ip: str) -> Optional[Dict[str, Any]]:
        """
        Parse TLS handshake.
        
        Args:
            data: TLS handshake data
            stream_id: TCP stream identifier
            src_ip: Source IP address
            dst_ip: Destination IP address
            
        Returns:
            Dictionary with extracted information or None
        """
        # Check if Client Hello
        if len(data) < 43 or data[5] != 0x01:  # Not Client Hello
            return None
        
        # Extract SNI from Client Hello
        sni = self._extract_sni(data)
        if not sni:
            return None
        
        # Create result
        result = {
            'type': 'tls_handshake',
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'stream_id': stream_id,
            'sni': sni
        }
        
        # Store session info
        self.tls_sessions[stream_id] = result
        
        # Store SNI domain for IP
        self.sni_domains[dst_ip] = sni
        
        return result
    
    def _extract_sni(self, data: bytes) -> Optional[str]:
        """
        Extract SNI from TLS Client Hello.
        
        Args:
            data: TLS handshake data
            
        Returns:
            SNI domain or None
        """
        try:
            # Skip record header (5 bytes)
            data = data[5:]
            
            # Skip handshake header (4 bytes)
            data = data[4:]
            
            # Skip client version (2 bytes)
            data = data[2:]
            
            # Skip client random (32 bytes)
            data = data[32:]
            
            # Skip session ID
            session_id_length = data[0]
            data = data[1 + session_id_length:]
            
            # Skip cipher suites
            cipher_suites_length = (data[0] << 8) | data[1]
            data = data[2 + cipher_suites_length:]
            
            # Skip compression methods
            compression_methods_length = data[0]
            data = data[1 + compression_methods_length:]
            
            # Check if we have extensions
            if len(data) < 2:
                return None
            
            # Get extensions length
            extensions_length = (data[0] << 8) | data[1]
            data = data[2:]
            
            # Parse extensions
            extensions_end = extensions_length
            pos = 0
            while pos < extensions_end:
                # Get extension type
                ext_type = (data[pos] << 8) | data[pos + 1]
                pos += 2
                
                # Get extension length
                ext_length = (data[pos] << 8) | data[pos + 1]
                pos += 2
                
                # Check if SNI extension (type 0)
                if ext_type == 0:
                    # Skip server name list length
                    pos += 2
                    
                    # Check if we have a hostname
                    if data[pos] != 0:  # Not hostname
                        pos += ext_length - 2
                        continue
                    
                    # Skip name type
                    pos += 1
                    
                    # Get hostname length
                    hostname_length = (data[pos] << 8) | data[pos + 1]
                    pos += 2
                    
                    # Get hostname
                    hostname = data[pos:pos + hostname_length].decode('utf-8')
                    return hostname
                
                # Skip to next extension
                pos += ext_length
            
        except Exception as e:
            logger.debug(f"Error extracting SNI: {e}")
        
        return None
    
    def get_sni_domains(self) -> Dict[str, str]:
        """
        Get SNI domains for IPs.
        
        Returns:
            Dictionary mapping IPs to SNI domains
        """
        return self.sni_domains
    
    def get_domain_for_ip(self, ip: str) -> Optional[str]:
        """
        Get SNI domain for IP address.
        
        Args:
            ip: IP address
            
        Returns:
            SNI domain or None
        """
        return self.sni_domains.get(ip)
    
    def clear(self) -> None:
        """
        Clear parser state.
        """
        self.tls_sessions = {}
        # Keep sni_domains for reference
