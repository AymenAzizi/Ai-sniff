"""
Device fingerprinting module for OS detection and device identification.
"""
import re
import logging
import json
import os
import requests
import time
from typing import Dict, List, Optional, Set, Tuple, Any

logger = logging.getLogger('network_spy.discovery')

# Common TTL values for different operating systems
TTL_FINGERPRINTS = {
    64: ["Linux", "Unix", "Android", "macOS", "iOS"],
    128: ["Windows"],
    255: ["Cisco", "Network Equipment"]
}

# MAC address OUI (Organizationally Unique Identifier) database
OUI_FILE = os.path.join(os.path.dirname(__file__), 'oui.json')

# Device type patterns based on MAC OUI or hostname
DEVICE_PATTERNS = {
    'router': [
        r'router', r'gateway', r'ap', r'access.?point', r'wifi', 
        r'linksys', r'netgear', r'asus', r'tp-link', r'dlink', r'ubiquiti'
    ],
    'mobile': [
        r'iphone', r'android', r'mobile', r'phone', r'samsung', r'huawei', 
        r'xiaomi', r'oneplus', r'oppo', r'vivo'
    ],
    'iot': [
        r'camera', r'doorbell', r'thermostat', r'nest', r'ring', r'echo', 
        r'alexa', r'google.?home', r'hue', r'smartthings', r'sonos', r'roku'
    ],
    'computer': [
        r'pc', r'desktop', r'laptop', r'macbook', r'imac', r'dell', r'hp', 
        r'lenovo', r'asus', r'acer', r'microsoft'
    ],
    'gaming': [
        r'xbox', r'playstation', r'nintendo', r'switch', r'ps[45]'
    ],
    'printer': [
        r'printer', r'hp', r'canon', r'epson', r'brother', r'lexmark', r'xerox'
    ]
}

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

def detect_os_from_ttl(ttl: int) -> str:
    """
    Detect operating system from TTL value.
    
    Args:
        ttl: TTL value
        
    Returns:
        Operating system name or empty string if not detected
    """
    # Normalize TTL value (some OSes use slightly different values)
    if ttl <= 64:
        normalized_ttl = 64
    elif ttl <= 128:
        normalized_ttl = 128
    else:
        normalized_ttl = 255
    
    # Get OS list for normalized TTL
    os_list = TTL_FINGERPRINTS.get(normalized_ttl, [])
    
    if os_list:
        return os_list[0]  # Return the first (most common) OS
    
    return "Unknown"

def get_vendor_from_mac(mac: str) -> str:
    """
    Get vendor name from MAC address OUI.
    
    Args:
        mac: MAC address
        
    Returns:
        Vendor name or empty string if not found
    """
    if not mac:
        return ""
    
    # Normalize MAC address format
    mac = mac.upper().replace(':', '').replace('-', '')
    
    # Get OUI (first 6 characters)
    oui = mac[:6]
    
    # Check if OUI is in database
    if oui in OUI_DATABASE:
        return OUI_DATABASE[oui]
    
    # If not in database, try to fetch from online source
    try:
        # Use the MAC Address Lookup API (replace with your preferred API)
        url = f"https://api.macaddress.io/v1?apiKey=YOUR_API_KEY&output=json&search={oui}"
        
        # Add a delay to avoid rate limiting
        time.sleep(0.5)
        
        # Make request
        response = requests.get(url, timeout=5)
        
        if response.status_code == 200:
            data = response.json()
            vendor = data.get('vendorDetails', {}).get('companyName', '')
            
            # Update database
            if vendor:
                OUI_DATABASE[oui] = vendor
                
                # Save database
                try:
                    with open(OUI_FILE, 'w') as f:
                        json.dump(OUI_DATABASE, f)
                except Exception as e:
                    logger.error(f"Error saving OUI database: {e}")
            
            return vendor
    except Exception as e:
        logger.debug(f"Error fetching vendor for MAC {mac}: {e}")
    
    return "Unknown"

def detect_device_type(mac: str, hostname: str) -> str:
    """
    Detect device type from MAC address and hostname.
    
    Args:
        mac: MAC address
        hostname: Hostname
        
    Returns:
        Device type or "unknown" if not detected
    """
    # Get vendor from MAC
    vendor = get_vendor_from_mac(mac)
    
    # Combine vendor and hostname for pattern matching
    text = f"{vendor} {hostname}".lower()
    
    # Check patterns
    for device_type, patterns in DEVICE_PATTERNS.items():
        for pattern in patterns:
            if re.search(pattern, text, re.IGNORECASE):
                return device_type
    
    return "unknown"

def fingerprint_device(ip: str, mac: str, hostname: str, ttl: int = None) -> Dict[str, str]:
    """
    Fingerprint a device based on available information.
    
    Args:
        ip: IP address
        mac: MAC address
        hostname: Hostname
        ttl: TTL value (optional)
        
    Returns:
        Dictionary with device information
    """
    result = {
        'os': '',
        'vendor': '',
        'device_type': '',
        'name': hostname
    }
    
    # Get vendor from MAC
    if mac:
        result['vendor'] = get_vendor_from_mac(mac)
    
    # Detect OS from TTL
    if ttl:
        result['os'] = detect_os_from_ttl(ttl)
    
    # Detect device type
    result['device_type'] = detect_device_type(mac, hostname)
    
    return result
