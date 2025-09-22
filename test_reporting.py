"""
Test script for the reporting module.
"""
import os
import time
import logging
import yaml
import sqlite3
from datetime import datetime, timedelta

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

def setup_test_database():
    """
    Set up a test database with sample data.
    """
    db_path = './data/test_reporting.db'

    # Ensure directory exists
    os.makedirs(os.path.dirname(db_path), exist_ok=True)

    # Create database
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    # Create tables
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS traffic (
        id INTEGER PRIMARY KEY,
        timestamp REAL,
        src_ip TEXT,
        dst_ip TEXT,
        src_port INTEGER,
        dst_port INTEGER,
        protocol TEXT,
        length INTEGER,
        type TEXT
    )
    ''')

    cursor.execute('''
    CREATE TABLE IF NOT EXISTS anomalies (
        id INTEGER PRIMARY KEY,
        timestamp REAL,
        type TEXT,
        subtype TEXT,
        src_ip TEXT,
        dst_ip TEXT,
        severity TEXT,
        description TEXT
    )
    ''')

    # Insert sample traffic data
    now = time.time()
    protocols = ['TCP', 'UDP', 'ICMP', 'HTTP', 'DNS', 'TLS']
    ips = ['192.168.1.100', '192.168.1.101', '192.168.1.102', '192.168.1.103', '192.168.1.104']

    # Generate sample traffic data for the last 24 hours
    for i in range(100):
        timestamp = now - (24 * 3600 * i / 100)  # Spread over 24 hours
        src_ip = ips[i % len(ips)]
        dst_ip = ips[(i + 1) % len(ips)]
        src_port = 1024 + (i % 1000)
        dst_port = 80 if i % 3 == 0 else (443 if i % 3 == 1 else 53)
        protocol = protocols[i % len(protocols)]
        length = 100 + (i % 1000)
        packet_type = 'http_request' if protocol == 'HTTP' else ''

        cursor.execute('''
        INSERT INTO traffic (timestamp, src_ip, dst_ip, src_port, dst_port, protocol, length, type)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ''', (timestamp, src_ip, dst_ip, src_port, dst_port, protocol, length, packet_type))

    # Insert sample anomaly data
    anomaly_types = ['port_scan', 'syn_flood', 'dns_tunneling', 'http_anomaly']
    severities = ['low', 'medium', 'high']

    for i in range(10):
        timestamp = now - (24 * 3600 * i / 10)  # Spread over 24 hours
        anomaly_type = anomaly_types[i % len(anomaly_types)]
        subtype = 'detection'
        src_ip = ips[i % len(ips)]
        dst_ip = ips[(i + 1) % len(ips)]
        severity = severities[i % len(severities)]
        description = f"Sample {anomaly_type} anomaly"

        cursor.execute('''
        INSERT INTO anomalies (timestamp, type, subtype, src_ip, dst_ip, severity, description)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (timestamp, anomaly_type, subtype, src_ip, dst_ip, severity, description))

    conn.commit()
    conn.close()

    return db_path

def test_basic_reporting():
    """
    Test basic report generation.
    """
    try:
        from reporting.basic_generator import BasicReportGenerator

        # Load config
        config = load_config()

        # Set up test database
        db_path = setup_test_database()

        # Update config with test database path
        if 'reporting' not in config:
            config['reporting'] = {}
        config['reporting']['db_path'] = db_path

        # Create basic report generator
        report_generator = BasicReportGenerator(config, db_path)

        # Generate a test report
        end_time = time.time()
        start_time = end_time - 86400  # 24 hours ago

        # Generate traffic report
        try:
            report_path = report_generator.generate_report(
                'traffic', start_time, end_time
            )
            logger.info(f"Generated traffic report: {report_path}")

            # Check if report file exists
            if os.path.exists(report_path):
                logger.info(f"Report file exists: {report_path}")

                # Check file size
                file_size = os.path.getsize(report_path)
                logger.info(f"Report file size: {file_size} bytes")

                if file_size > 0:
                    logger.info("Basic report generation test PASSED")
                    return True
                else:
                    logger.error("Report file is empty")
            else:
                logger.error("Report file does not exist")
        except Exception as e:
            logger.error(f"Error generating traffic report: {e}")

        return False

    except Exception as e:
        logger.error(f"Error testing basic reporting: {e}")
        return False

def main():
    """
    Run reporting tests.
    """
    logger.info("Starting reporting tests")

    # Test basic reporting
    basic_result = test_basic_reporting()
    logger.info(f"Basic reporting test result: {'PASS' if basic_result else 'FAIL'}")

    logger.info("Reporting tests completed")

if __name__ == "__main__":
    main()
