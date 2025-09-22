"""
Common utility functions for the network sniffing tool.
"""
import os
import sys
import yaml
import logging
import logging.handlers
import socket
import struct
import subprocess
import re
from typing import Dict, List, Optional, Union, Any

# Configure logging
def setup_logging(config: Dict[str, Any]) -> logging.Logger:
    """
    Set up logging based on configuration.

    Args:
        config: Configuration dictionary

    Returns:
        Logger instance
    """
    log_config = config.get('logging', {})
    log_level = getattr(logging, log_config.get('level', 'INFO'))
    log_file = log_config.get('file', './network_spy.log')
    max_size = log_config.get('max_size', 10) * 1024 * 1024  # Convert to bytes
    backup_count = log_config.get('backup_count', 5)

    # Create logger
    logger = logging.getLogger('network_spy')
    logger.setLevel(log_level)

    # Create console handler
    console_handler = logging.StreamHandler()
    console_handler.setLevel(log_level)

    # Create file handler
    file_handler = logging.handlers.RotatingFileHandler(
        log_file, maxBytes=max_size, backupCount=backup_count
    )
    file_handler.setLevel(log_level)

    # Create formatter
    formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    console_handler.setFormatter(formatter)
    file_handler.setFormatter(formatter)

    # Add handlers to logger
    logger.addHandler(console_handler)
    logger.addHandler(file_handler)

    return logger

# Load configuration
def load_config(config_path: str = 'config.yaml') -> Dict[str, Any]:
    """
    Load configuration from YAML file.

    Args:
        config_path: Path to configuration file

    Returns:
        Configuration dictionary
    """
    try:
        with open(config_path, 'r') as f:
            config = yaml.safe_load(f)
        return config
    except Exception as e:
        print(f"Error loading configuration: {e}")
        sys.exit(1)

# Network utilities
def get_interfaces() -> List[str]:
    """
    Get list of network interfaces.

    Returns:
        List of interface names
    """
    # Windows-specific implementation
    try:
        # Use ipconfig to get interfaces
        output = subprocess.check_output(['ipconfig', '/all'], universal_newlines=True)
        # Extract adapter names
        adapters = re.findall(r'Ethernet adapter (.*?):', output)
        adapters.extend(re.findall(r'Wireless LAN adapter (.*?):', output))
        return adapters
    except Exception as e:
        print(f"Error getting interfaces: {e}")
        return []

def get_interface_info(interface: str) -> Dict[str, str]:
    """
    Get information about a network interface.

    Args:
        interface: Interface name

    Returns:
        Dictionary with interface information
    """
    info = {}
    try:
        # Use ipconfig to get interface information
        output = subprocess.check_output(['ipconfig', '/all'], universal_newlines=True)

        # Find the section for this interface
        # Look for the interface name directly
        pattern = rf'.*?{re.escape(interface)}:.*?(?=\n\n)'
        match = re.search(pattern, output, re.DOTALL)

        if match:
            section = match.group(0)

            # Extract IP address
            ip_match = re.search(r'IPv4 Address.*?: (.*?)(\(Preferred\))?$', section, re.MULTILINE)
            if ip_match:
                info['ip'] = ip_match.group(1).strip()

            # Extract subnet mask
            mask_match = re.search(r'Subnet Mask.*?: (.*?)$', section, re.MULTILINE)
            if mask_match:
                info['netmask'] = mask_match.group(1).strip()

            # Extract MAC address
            mac_match = re.search(r'Physical Address.*?: (.*?)$', section, re.MULTILINE)
            if mac_match:
                info['mac'] = mac_match.group(1).strip()

        # If we couldn't find the interface or it doesn't have an IP, try a simpler approach
        if 'ip' not in info:
            # Just use a dummy IP and MAC for testing
            info['ip'] = '127.0.0.1'
            info['netmask'] = '255.255.255.0'
            info['mac'] = '00:00:00:00:00:00'
            print(f"Using dummy network information for interface {interface}")
    except Exception as e:
        print(f"Error getting interface info: {e}")
        # Use dummy values as fallback
        info['ip'] = '127.0.0.1'
        info['netmask'] = '255.255.255.0'
        info['mac'] = '00:00:00:00:00:00'

    return info

def get_default_gateway() -> Dict[str, str]:
    """
    Get default gateway information.

    Returns:
        Dictionary with gateway information
    """
    try:
        # Use ipconfig to get default gateway
        output = subprocess.check_output(['ipconfig'], universal_newlines=True)

        # Find default gateway
        gateway_match = re.search(r'Default Gateway.*?: (.*?)$', output, re.MULTILINE)
        if gateway_match:
            gateway_ip = gateway_match.group(1).strip()

            # Find the interface for this gateway
            interface_section = re.search(rf'.*?Default Gateway.*?: {re.escape(gateway_ip)}', output, re.DOTALL)
            if interface_section:
                # Extract adapter name
                adapter_match = re.search(r'(Ethernet|Wireless LAN) adapter (.*?):', interface_section.group(0))
                if adapter_match:
                    return {
                        'ip': gateway_ip,
                        'interface': adapter_match.group(2).strip()
                    }

            # If we couldn't find the interface, just return the IP
            return {
                'ip': gateway_ip,
                'interface': None
            }
    except Exception as e:
        print(f"Error getting default gateway: {e}")

    return {}

def get_subnet(ip: str, netmask: str) -> str:
    """
    Get subnet from IP and netmask.

    Args:
        ip: IP address
        netmask: Subnet mask

    Returns:
        Subnet in CIDR notation
    """
    ip_int = struct.unpack('!I', socket.inet_aton(ip))[0]
    mask_int = struct.unpack('!I', socket.inet_aton(netmask))[0]
    network_int = ip_int & mask_int
    network = socket.inet_ntoa(struct.pack('!I', network_int))

    # Count bits in netmask
    cidr = bin(mask_int).count('1')

    return f"{network}/{cidr}"

def ensure_directory(directory: str) -> None:
    """
    Ensure directory exists.

    Args:
        directory: Directory path
    """
    if not os.path.exists(directory):
        os.makedirs(directory)
