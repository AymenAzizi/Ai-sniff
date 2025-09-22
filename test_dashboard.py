"""
Test script for the dashboard.
"""
import os
import sys
import time
import logging
import yaml
import threading
import json
import requests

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

        # Configure dashboard
        if 'dashboard' not in config:
            config['dashboard'] = {}

        config['dashboard']['host'] = '127.0.0.1'
        config['dashboard']['port'] = 8080

        return config
    except Exception as e:
        logger.error(f"Error loading config: {e}")
        return {}

def test_dashboard():
    """
    Test dashboard.
    """
    try:
        from dashboard.app import Dashboard

        config = load_config()

        # Create dashboard in a separate thread
        dashboard = Dashboard(config)
        dashboard_thread = threading.Thread(target=dashboard.start)
        dashboard_thread.daemon = True
        dashboard_thread.start()

        # Give dashboard time to start
        time.sleep(2)

        # Test dashboard API
        try:
            response = requests.get('http://127.0.0.1:8080/api/status')
            if response.status_code == 200:
                logger.info("Dashboard API is working")
            else:
                logger.warning(f"Dashboard API returned status code {response.status_code}")
        except Exception as e:
            logger.warning(f"Could not connect to dashboard API: {e}")

        # Add some test data
        test_traffic = {
            'id': 12345,
            'timestamp': time.time(),
            'src_ip': '192.168.1.100',
            'dst_ip': '192.168.1.1',
            'src_port': 12345,
            'dst_port': 80,
            'protocol': 'TCP',
            'length': 1024,
            'type': 'http_request'
        }
        dashboard.add_traffic(test_traffic)

        # Add a test site
        test_site = {
            'host': 'example.com',
            'url': '/index.html',
            'method': 'GET',
            'timestamp': time.time()
        }
        dashboard.add_visited_site(test_site)

        # Add a test credential
        test_credential = {
            'host': 'example.com',
            'username': 'testuser',
            'password': 'testpass',
            'protocol': 'HTTP',
            'timestamp': time.time()
        }
        dashboard.add_credential(test_credential)

        # Add a test host
        test_host = {
            'ip': '192.168.1.100',
            'mac': '00:11:22:33:44:55',
            'name': 'test-host',
            'vendor': 'Test Vendor',
            'os': 'Test OS',
            'device_type': 'Test Device'
        }
        dashboard.update_hosts({'192.168.1.100': test_host})

        # Give time for data to be processed
        time.sleep(2)

        logger.info("Dashboard test completed")
        return dashboard

    except Exception as e:
        logger.error(f"Error testing dashboard: {e}")
        return None

def main():
    """
    Run dashboard tests.
    """
    logger.info("Starting dashboard tests")

    # Test dashboard
    dashboard = test_dashboard()
    if not dashboard:
        logger.error("Dashboard test failed")
    else:
        logger.info("Dashboard test passed")

    # Stop dashboard (this will likely fail since it's running in a Flask app)
    try:
        if dashboard:
            dashboard.stop()
    except:
        pass

    logger.info("Dashboard tests completed")

if __name__ == "__main__":
    main()
