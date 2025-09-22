#!/usr/bin/env python3
"""
Check if imports are working correctly.
"""
import os
import sys

# Add the current directory to the Python path
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

try:
    # Try to import modules
    from utils.common import load_config, setup_logging
    print("Successfully imported utils.common")
    
    from discovery.arp_scan import ARPScanner
    print("Successfully imported discovery.arp_scan")
    
    from discovery.network_map import NetworkMap
    print("Successfully imported discovery.network_map")
    
    from mitm.poison import ARPPoisoner
    print("Successfully imported mitm.poison")
    
    from mitm.restore import ARPRestorer
    print("Successfully imported mitm.restore")
    
    from capture.sniffer import PacketSniffer
    print("Successfully imported capture.sniffer")
    
    from capture.writer import PCAPWriter
    print("Successfully imported capture.writer")
    
    from parser.http_parser import HTTPParser
    print("Successfully imported parser.http_parser")
    
    from parser.dns_parser import DNSParser
    print("Successfully imported parser.dns_parser")
    
    from parser.tls_parser import TLSParser
    print("Successfully imported parser.tls_parser")
    
    from dashboard.app import Dashboard
    print("Successfully imported dashboard.app")
    
    print("\nAll imports successful!")
    
except ImportError as e:
    print(f"Import error: {e}")
    sys.exit(1)
