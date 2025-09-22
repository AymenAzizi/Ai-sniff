"""
Test script for the distributed architecture.
"""
import os
import sys
import time
import logging
import yaml
import threading
import json

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('test')

def load_config():
    """
    Load configuration from config.yaml.
    """
    try:
        with open('config.yaml', 'r') as f:
            config = yaml.safe_load(f)
        
        # Enable distributed mode for testing
        if 'distributed' not in config:
            config['distributed'] = {}
        
        config['distributed']['enabled'] = True
        
        # Configure server
        if 'server' not in config['distributed']:
            config['distributed']['server'] = {}
        
        config['distributed']['server']['enabled'] = True
        config['distributed']['server']['host'] = '127.0.0.1'
        config['distributed']['server']['port'] = 8081
        config['distributed']['server']['api_keys'] = ['test_api_key']
        
        # Configure node
        if 'node' not in config['distributed']:
            config['distributed']['node'] = {}
        
        config['distributed']['node']['server_url'] = 'http://127.0.0.1:8081'
        config['distributed']['node']['api_key'] = 'test_api_key'
        
        return config
    except Exception as e:
        logger.error(f"Error loading config: {e}")
        return {}

def test_server():
    """
    Test central server.
    """
    try:
        from distributed.server import CentralServer
        
        config = load_config()
        
        # Create server in a separate thread
        server = CentralServer(config)
        server_thread = threading.Thread(target=server.start)
        server_thread.daemon = True
        server_thread.start()
        
        # Give server time to start
        time.sleep(2)
        
        logger.info("Central server started")
        return server
    
    except Exception as e:
        logger.error(f"Error starting server: {e}")
        return None

def test_node(server):
    """
    Test capture node.
    """
    try:
        from distributed.node import CaptureNode
        
        config = load_config()
        
        # Create node
        node = CaptureNode(config)
        node.start()
        
        # Give node time to register
        time.sleep(2)
        
        # Add some test data
        test_packet = {
            'timestamp': time.time(),
            'src_ip': '192.168.1.100',
            'dst_ip': '192.168.1.1',
            'src_port': 12345,
            'dst_port': 80,
            'protocol': 'TCP',
            'length': 1024,
            'type': 'http_request'
        }
        node.add_packet(test_packet)
        
        # Add a test anomaly
        test_anomaly = {
            'timestamp': time.time(),
            'type': 'port_scan',
            'subtype': 'horizontal_scan',
            'src_ip': '192.168.1.100',
            'dst_ip': '192.168.1.1',
            'description': 'Test anomaly',
            'severity': 'medium'
        }
        node.add_anomaly(test_anomaly)
        
        # Give time for data to be sent
        time.sleep(5)
        
        # Stop node
        node.stop()
        
        logger.info("Capture node test completed")
        return True
    
    except Exception as e:
        logger.error(f"Error testing node: {e}")
        return False

def main():
    """
    Run distributed architecture tests.
    """
    logger.info("Starting distributed architecture tests")
    
    # Test server
    server = test_server()
    if not server:
        logger.error("Server test failed, cannot continue")
        return
    
    # Test node
    node_result = test_node(server)
    logger.info(f"Node test result: {'PASS' if node_result else 'FAIL'}")
    
    # Stop server (this will likely fail since it's running in a Flask app)
    try:
        server.stop()
    except:
        pass
    
    logger.info("Distributed architecture tests completed")

if __name__ == "__main__":
    main()
