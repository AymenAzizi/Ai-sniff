"""
DNS parser module for extracting information from DNS packets.
"""
import logging
from typing import Dict, List, Optional, Set, Tuple, Any
from scapy.all import Packet, IP, UDP, DNS, DNSQR, DNSRR

logger = logging.getLogger('network_spy.parser')

class DNSParser:
    """
    DNS parser for extracting information from DNS packets.
    """
    
    def __init__(self):
        """
        Initialize DNS parser.
        """
        self.dns_queries = {}  # Query ID -> Query
        self.dns_responses = {}  # Query ID -> Response
        self.domain_ips = {}  # Domain -> List of IPs
        self.ip_domains = {}  # IP -> List of domains
    
    def parse_packet(self, packet: Packet) -> Optional[Dict[str, Any]]:
        """
        Parse DNS packet.
        
        Args:
            packet: Packet to parse
            
        Returns:
            Dictionary with extracted information or None
        """
        # Check if packet has DNS layer
        if not packet.haslayer(DNS):
            return None
        
        # Get DNS layer
        dns = packet.getlayer(DNS)
        
        # Check if query or response
        if dns.qr == 0:  # Query
            return self._parse_dns_query(packet)
        else:  # Response
            return self._parse_dns_response(packet)
    
    def _parse_dns_query(self, packet: Packet) -> Dict[str, Any]:
        """
        Parse DNS query.
        
        Args:
            packet: DNS query packet
            
        Returns:
            Dictionary with extracted information
        """
        # Get DNS layer
        dns = packet.getlayer(DNS)
        
        # Get source and destination
        src_ip = packet.getlayer(IP).src if packet.haslayer(IP) else None
        dst_ip = packet.getlayer(IP).dst if packet.haslayer(IP) else None
        
        # Get query information
        query_id = dns.id
        query_name = dns.qd.qname.decode('utf-8') if dns.qd else None
        query_type = dns.qd.qtype if dns.qd else None
        
        # Clean up domain name
        if query_name and query_name.endswith('.'):
            query_name = query_name[:-1]
        
        # Create result
        result = {
            'type': 'dns_query',
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'query_id': query_id,
            'query_name': query_name,
            'query_type': query_type
        }
        
        # Store query for later correlation with response
        self.dns_queries[query_id] = result
        
        return result
    
    def _parse_dns_response(self, packet: Packet) -> Dict[str, Any]:
        """
        Parse DNS response.
        
        Args:
            packet: DNS response packet
            
        Returns:
            Dictionary with extracted information
        """
        # Get DNS layer
        dns = packet.getlayer(DNS)
        
        # Get source and destination
        src_ip = packet.getlayer(IP).src if packet.haslayer(IP) else None
        dst_ip = packet.getlayer(IP).dst if packet.haslayer(IP) else None
        
        # Get response information
        query_id = dns.id
        query_name = dns.qd.qname.decode('utf-8') if dns.qd else None
        query_type = dns.qd.qtype if dns.qd else None
        
        # Clean up domain name
        if query_name and query_name.endswith('.'):
            query_name = query_name[:-1]
        
        # Get answers
        answers = []
        if dns.ancount > 0:
            for i in range(dns.ancount):
                rr = dns.an[i]
                answer = {
                    'name': rr.rrname.decode('utf-8') if hasattr(rr, 'rrname') else None,
                    'type': rr.type,
                    'ttl': rr.ttl,
                    'data': None
                }
                
                # Clean up name
                if answer['name'] and answer['name'].endswith('.'):
                    answer['name'] = answer['name'][:-1]
                
                # Get data based on type
                if rr.type == 1:  # A record
                    answer['data'] = rr.rdata
                    
                    # Update domain -> IP mapping
                    if answer['name'] and answer['data']:
                        if answer['name'] not in self.domain_ips:
                            self.domain_ips[answer['name']] = []
                        if answer['data'] not in self.domain_ips[answer['name']]:
                            self.domain_ips[answer['name']].append(answer['data'])
                    
                    # Update IP -> domain mapping
                    if answer['data'] and answer['name']:
                        if answer['data'] not in self.ip_domains:
                            self.ip_domains[answer['data']] = []
                        if answer['name'] not in self.ip_domains[answer['data']]:
                            self.ip_domains[answer['data']].append(answer['name'])
                
                elif rr.type == 5:  # CNAME record
                    answer['data'] = rr.rdata.decode('utf-8') if hasattr(rr, 'rdata') else None
                    
                    # Clean up data
                    if answer['data'] and answer['data'].endswith('.'):
                        answer['data'] = answer['data'][:-1]
                
                elif rr.type == 28:  # AAAA record
                    answer['data'] = rr.rdata
                
                else:
                    # Try to decode as string
                    try:
                        answer['data'] = rr.rdata.decode('utf-8') if hasattr(rr, 'rdata') else None
                    except Exception:
                        answer['data'] = str(rr.rdata) if hasattr(rr, 'rdata') else None
                
                answers.append(answer)
        
        # Create result
        result = {
            'type': 'dns_response',
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'query_id': query_id,
            'query_name': query_name,
            'query_type': query_type,
            'answers': answers,
            'query': self.dns_queries.get(query_id)
        }
        
        # Store response
        self.dns_responses[query_id] = result
        
        return result
    
    def get_domain_ips(self) -> Dict[str, List[str]]:
        """
        Get domain to IP mappings.
        
        Returns:
            Dictionary mapping domains to lists of IPs
        """
        return self.domain_ips
    
    def get_ip_domains(self) -> Dict[str, List[str]]:
        """
        Get IP to domain mappings.
        
        Returns:
            Dictionary mapping IPs to lists of domains
        """
        return self.ip_domains
    
    def get_domain_for_ip(self, ip: str) -> Optional[str]:
        """
        Get domain for IP address.
        
        Args:
            ip: IP address
            
        Returns:
            Domain name or None
        """
        if ip in self.ip_domains and self.ip_domains[ip]:
            return self.ip_domains[ip][0]
        return None
    
    def clear(self) -> None:
        """
        Clear parser state.
        """
        self.dns_queries = {}
        self.dns_responses = {}
        # Keep domain_ips and ip_domains for reference
