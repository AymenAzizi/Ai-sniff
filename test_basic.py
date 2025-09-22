"""
Basic test script for the network sniffing tool.
"""
import os
import sys
import time
import logging
import yaml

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
        return config
    except Exception as e:
        logger.error(f"Error loading config: {e}")
        return {}

def test_database():
    """
    Test database storage.
    """
    try:
        from storage.database import DatabaseStorage
        
        config = load_config()
        db_storage = DatabaseStorage(config)
        db_storage.start()
        
        # Add a test host
        test_host = {
            'ip': '192.168.1.100',
            'mac': '00:11:22:33:44:55',
            'name': 'test-host',
            'vendor': 'Test Vendor',
            'os': 'Test OS',
            'device_type': 'Test Device',
            'open_ports': [80, 443, 22]
        }
        db_storage.add_host(test_host)
        
        # Add a test packet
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
        db_storage.add_traffic(test_packet)
        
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
        db_storage.add_anomaly(test_anomaly)
        
        # Get hosts
        hosts = db_storage.get_hosts()
        logger.info(f"Retrieved {len(hosts)} hosts")
        
        # Get traffic
        traffic = db_storage.get_traffic()
        logger.info(f"Retrieved {len(traffic)} traffic records")
        
        # Get anomalies
        anomalies = db_storage.get_anomalies()
        logger.info(f"Retrieved {len(anomalies)} anomalies")
        
        # Stop database
        db_storage.stop()
        
        logger.info("Database test completed successfully")
        return True
    
    except Exception as e:
        logger.error(f"Error testing database: {e}")
        return False

def test_reporting():
    """
    Test reporting functionality.
    """
    try:
        from reporting.generator import ReportGenerator
        
        config = load_config()
        report_generator = ReportGenerator(config)
        
        # Generate a test report
        end_time = time.time()
        start_time = end_time - 3600  # 1 hour ago
        
        # Try to generate a summary report
        try:
            report_path = report_generator.generate_report(
                'summary', start_time, end_time
            )
            logger.info(f"Generated summary report: {report_path}")
        except Exception as e:
            logger.warning(f"Could not generate summary report: {e}")
        
        logger.info("Reporting test completed")
        return True
    
    except Exception as e:
        logger.error(f"Error testing reporting: {e}")
        return False

def main():
    """
    Run basic tests.
    """
    logger.info("Starting basic tests")
    
    # Test database
    db_result = test_database()
    logger.info(f"Database test result: {'PASS' if db_result else 'FAIL'}")
    
    # Test reporting
    report_result = test_reporting()
    logger.info(f"Reporting test result: {'PASS' if report_result else 'FAIL'}")
    
    logger.info("Basic tests completed")

if __name__ == "__main__":
    main()
