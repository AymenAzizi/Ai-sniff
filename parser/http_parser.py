"""
HTTP parser module for extracting information from HTTP packets.
"""
import re
import logging
import base64
from typing import Dict, List, Optional, Set, Tuple, Any
from scapy.all import Packet, TCP, Raw, IP
from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse

logger = logging.getLogger('network_spy.parser')

class HTTPParser:
    """
    HTTP parser for extracting information from HTTP packets.
    """

    def __init__(self, extract_credentials: bool = True):
        """
        Initialize HTTP parser.

        Args:
            extract_credentials: Whether to extract credentials from HTTP
        """
        self.extract_credentials = extract_credentials
        self.http_requests = {}  # TCP stream -> HTTPRequest
        self.http_responses = {}  # TCP stream -> HTTPResponse
        self.credentials = []  # List of extracted credentials

        # Regular expressions for parsing
        self.host_regex = re.compile(r'Host: ([^\r\n]+)', re.IGNORECASE)
        self.url_regex = re.compile(r'(GET|POST|PUT|DELETE|HEAD|OPTIONS) ([^ ]+)', re.IGNORECASE)
        self.auth_regex = re.compile(r'Authorization: Basic ([^\r\n]+)', re.IGNORECASE)
        self.content_type_regex = re.compile(r'Content-Type: ([^\r\n]+)', re.IGNORECASE)
        self.content_length_regex = re.compile(r'Content-Length: (\d+)', re.IGNORECASE)

        # Form data extraction
        self.form_regex = re.compile(r'username=([^&]+).*?password=([^&]+)', re.IGNORECASE)
        self.form_user_regex = re.compile(r'username=([^&]+)', re.IGNORECASE)
        self.form_pass_regex = re.compile(r'password=([^&]+)', re.IGNORECASE)

    def parse_packet(self, packet: Packet) -> Optional[Dict[str, Any]]:
        """
        Parse HTTP packet.

        Args:
            packet: Packet to parse

        Returns:
            Dictionary with extracted information or None
        """
        # Check if packet has TCP layer
        if not packet.haslayer(TCP):
            return None

        # Check if packet has Raw layer (HTTP data)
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

        try:
            # Try to decode as string
            data = raw_data.decode('utf-8', errors='ignore')

            # Check if HTTP request
            if data.startswith(('GET ', 'POST ', 'PUT ', 'DELETE ', 'HEAD ', 'OPTIONS ')):
                return self._parse_http_request(data, stream_id, src_ip, dst_ip)

            # Check if HTTP response
            if data.startswith('HTTP/'):
                return self._parse_http_response(data, stream_id, src_ip, dst_ip)

        except Exception as e:
            logger.debug(f"Error parsing HTTP packet: {e}")

        return None

    def _parse_http_request(self, data: str, stream_id: str, src_ip: str, dst_ip: str) -> Dict[str, Any]:
        """
        Parse HTTP request.

        Args:
            data: HTTP request data
            stream_id: TCP stream identifier
            src_ip: Source IP address
            dst_ip: Destination IP address

        Returns:
            Dictionary with extracted information
        """
        result = {
            'type': 'http_request',
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'stream_id': stream_id,
            'method': None,
            'url': None,
            'host': None,
            'full_url': None,
            'content_type': None,
            'content_length': None,
            'credentials': None
        }

        # Extract method and URL
        url_match = self.url_regex.search(data)
        if url_match:
            result['method'] = url_match.group(1)
            result['url'] = url_match.group(2)

        # Extract host
        host_match = self.host_regex.search(data)
        if host_match:
            result['host'] = host_match.group(1)

        # Construct full URL
        if result['host'] and result['url']:
            result['full_url'] = f"http://{result['host']}{result['url']}"

        # Extract content type and length
        content_type_match = self.content_type_regex.search(data)
        if content_type_match:
            result['content_type'] = content_type_match.group(1)

        content_length_match = self.content_length_regex.search(data)
        if content_length_match:
            result['content_length'] = int(content_length_match.group(1))

        # Extract credentials if enabled
        if self.extract_credentials:
            # Check for Basic Auth
            auth_match = self.auth_regex.search(data)
            if auth_match:
                auth_base64 = auth_match.group(1)
                try:
                    auth_decoded = base64.b64decode(auth_base64).decode('utf-8')
                    if ':' in auth_decoded:
                        username, password = auth_decoded.split(':', 1)
                        result['credentials'] = {
                            'type': 'basic_auth',
                            'username': username,
                            'password': password
                        }
                        self.credentials.append(result['credentials'])
                except Exception:
                    pass

            # Check for form data
            if result['method'] == 'POST' and result['content_type'] == 'application/x-www-form-urlencoded':
                # Look for username and password in form data
                form_match = self.form_regex.search(data)
                if form_match:
                    result['credentials'] = {
                        'type': 'form',
                        'username': form_match.group(1),
                        'password': form_match.group(2)
                    }
                    self.credentials.append(result['credentials'])
                else:
                    # Try to find username and password separately
                    user_match = self.form_user_regex.search(data)
                    pass_match = self.form_pass_regex.search(data)
                    if user_match and pass_match:
                        result['credentials'] = {
                            'type': 'form',
                            'username': user_match.group(1),
                            'password': pass_match.group(1)
                        }
                        self.credentials.append(result['credentials'])

        # Store request for later correlation with response
        self.http_requests[stream_id] = result

        return result

    def _parse_http_response(self, data: str, stream_id: str, src_ip: str, dst_ip: str) -> Dict[str, Any]:
        """
        Parse HTTP response.

        Args:
            data: HTTP response data
            stream_id: TCP stream identifier
            src_ip: Source IP address
            dst_ip: Destination IP address

        Returns:
            Dictionary with extracted information
        """
        # Extract ports from stream ID
        try:
            # Format is "src_ip:src_port-dst_ip:dst_port"
            src_part, dst_part = stream_id.split('-')
            _, src_port = src_part.split(':')
            _, dst_port = dst_part.split(':')

            # Reverse stream ID to match request
            reverse_stream_id = f"{dst_ip}:{dst_port}-{src_ip}:{src_port}"
        except Exception:
            # If we can't parse the stream ID, use a fallback
            reverse_stream_id = ""

        result = {
            'type': 'http_response',
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'stream_id': stream_id,
            'status_code': None,
            'content_type': None,
            'content_length': None,
            'request': self.http_requests.get(reverse_stream_id)
        }

        # Extract status code
        status_match = re.search(r'HTTP/\d\.\d (\d+)', data)
        if status_match:
            result['status_code'] = int(status_match.group(1))

        # Extract content type and length
        content_type_match = self.content_type_regex.search(data)
        if content_type_match:
            result['content_type'] = content_type_match.group(1)

        content_length_match = self.content_length_regex.search(data)
        if content_length_match:
            result['content_length'] = int(content_length_match.group(1))

        # Store response
        self.http_responses[stream_id] = result

        return result

    def get_credentials(self) -> List[Dict[str, Any]]:
        """
        Get extracted credentials.

        Returns:
            List of extracted credentials
        """
        return self.credentials

    def clear(self) -> None:
        """
        Clear parser state.
        """
        self.http_requests = {}
        self.http_responses = {}
        self.credentials = []
