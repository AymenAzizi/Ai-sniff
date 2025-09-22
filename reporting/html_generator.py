"""
HTML report generator module for creating detailed network reports without PDF dependency.
"""
import os
import time
import json
import logging
import threading
import sqlite3
import smtplib
import tempfile
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.application import MIMEApplication
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any, Tuple, Set, Union
from jinja2 import Environment, FileSystemLoader
import matplotlib
matplotlib.use('Agg')  # Use non-interactive backend
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
import numpy as np

logger = logging.getLogger('network_spy.reporting.html')

class HTMLReportGenerator:
    """
    HTML report generator for creating detailed network reports without PDF dependency.
    """

    def __init__(self, config: Dict[str, Any], db_path: Optional[str] = None):
        """
        Initialize HTML report generator.

        Args:
            config: Configuration dictionary
            db_path: Path to database (optional, uses config if not provided)
        """
        self.config = config
        self.report_config = config.get('reporting', {})

        # Database connection
        self.db_path = db_path or self.report_config.get('db_path') or config.get('storage', {}).get('database', {}).get('path', './data/network_spy.db')

        # Report settings
        self.report_dir = self.report_config.get('report_dir', './reports')
        self.template_dir = self.report_config.get('template_dir', './reporting/templates')

        # Email settings
        self.email_config = self.report_config.get('email', {})
        self.smtp_server = self.email_config.get('smtp_server', '')
        self.smtp_port = self.email_config.get('smtp_port', 587)
        self.smtp_username = self.email_config.get('username', '')
        self.smtp_password = self.email_config.get('password', '')
        self.email_from = self.email_config.get('from', '')
        self.email_to = self.email_config.get('to', [])

        # Scheduled reports
        self.scheduled_reports = self.report_config.get('scheduled_reports', [])

        # Ensure directories exist
        os.makedirs(self.report_dir, exist_ok=True)

        # Initialize Jinja2 environment
        self.jinja_env = Environment(
            loader=FileSystemLoader(self.template_dir),
            autoescape=True
        )

        # Scheduled report thread
        self.running = False
        self.scheduler_thread = None
        self.check_interval = 60  # Check every minute

    def start(self) -> None:
        """
        Start report scheduler.
        """
        if self.running:
            return

        self.running = True
        self.scheduler_thread = threading.Thread(
            target=self._scheduler_loop,
            daemon=True
        )
        self.scheduler_thread.start()

        logger.info("Started report scheduler")

    def stop(self) -> None:
        """
        Stop report scheduler.
        """
        self.running = False

        if self.scheduler_thread:
            self.scheduler_thread.join(timeout=1.0)
            self.scheduler_thread = None

        logger.info("Stopped report scheduler")

    def generate_report(self, report_type: str, start_time: float, end_time: float,
                       options: Dict[str, Any] = None) -> str:
        """
        Generate an HTML report.

        Args:
            report_type: Type of report (traffic, security, summary, etc.)
            start_time: Start timestamp
            end_time: End timestamp
            options: Additional options

        Returns:
            Path to generated report file
        """
        options = options or {}

        # Create report filename
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"{report_type}_{timestamp}.html"
        report_path = os.path.join(self.report_dir, filename)

        try:
            # Generate report based on type
            if report_type == 'traffic':
                self._generate_traffic_report(report_path, start_time, end_time, options)
            elif report_type == 'security':
                self._generate_security_report(report_path, start_time, end_time, options)
            elif report_type == 'summary':
                self._generate_summary_report(report_path, start_time, end_time, options)
            elif report_type == 'host':
                self._generate_host_report(report_path, start_time, end_time, options)
            elif report_type == 'comparison':
                self._generate_comparison_report(report_path, start_time, end_time, options)
            else:
                raise ValueError(f"Unknown report type: {report_type}")

            logger.info(f"Generated {report_type} HTML report: {report_path}")
            return report_path

        except Exception as e:
            logger.error(f"Error generating {report_type} HTML report: {e}")
            raise

    def _generate_traffic_report(self, report_path: str, start_time: float, end_time: float,
                               options: Dict[str, Any]) -> None:
        """
        Generate traffic report.

        Args:
            report_path: Path to save report
            start_time: Start timestamp
            end_time: End timestamp
            options: Additional options
        """
        # Connect to database
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row

        # Get traffic data
        cursor = conn.cursor()
        cursor.execute('''
        SELECT * FROM traffic
        WHERE timestamp >= ? AND timestamp <= ?
        ORDER BY timestamp
        ''', (start_time, end_time))

        traffic_data = [dict(row) for row in cursor.fetchall()]

        # Get protocol distribution
        cursor.execute('''
        SELECT protocol, COUNT(*) as count
        FROM traffic
        WHERE timestamp >= ? AND timestamp <= ?
        GROUP BY protocol
        ORDER BY count DESC
        ''', (start_time, end_time))

        protocol_data = [dict(row) for row in cursor.fetchall()]

        # Get top talkers
        cursor.execute('''
        SELECT src_ip, COUNT(*) as packet_count, SUM(length) as total_bytes
        FROM traffic
        WHERE timestamp >= ? AND timestamp <= ?
        GROUP BY src_ip
        ORDER BY total_bytes DESC
        LIMIT 10
        ''', (start_time, end_time))

        talkers_data = [dict(row) for row in cursor.fetchall()]

        conn.close()

        # Create visualizations directory
        img_dir = os.path.join(self.report_dir, 'images')
        os.makedirs(img_dir, exist_ok=True)

        # Generate charts and save them
        chart_paths = self._generate_traffic_charts(img_dir, protocol_data, talkers_data)

        # Render HTML template
        template = self.jinja_env.get_template('traffic_report_html.html')
        html_content = template.render(
            title='Network Traffic Report',
            start_time=datetime.fromtimestamp(start_time).strftime('%Y-%m-%d %H:%M:%S'),
            end_time=datetime.fromtimestamp(end_time).strftime('%Y-%m-%d %H:%M:%S'),
            traffic_count=len(traffic_data),
            protocol_data=protocol_data,
            talkers_data=talkers_data,
            chart_paths=chart_paths
        )

        # Save HTML file
        with open(report_path, 'w', encoding='utf-8') as f:
            f.write(html_content)

    def _generate_traffic_charts(self, img_dir: str, protocol_data: List[Dict],
                               talkers_data: List[Dict]) -> Dict[str, str]:
        """
        Generate charts for traffic report.

        Args:
            img_dir: Directory to save images
            protocol_data: Protocol distribution data
            talkers_data: Top talkers data

        Returns:
            Dictionary of chart paths
        """
        chart_paths = {}

        # Protocol distribution pie chart
        if protocol_data:
            plt.figure(figsize=(8, 6))
            protocols = [row['protocol'] for row in protocol_data]
            counts = [row['count'] for row in protocol_data]
            plt.pie(counts, labels=protocols, autopct='%1.1f%%', startangle=90)
            plt.axis('equal')
            plt.title('Protocol Distribution')
            plt.tight_layout()

            chart_filename = f'protocol_distribution_{int(time.time())}.png'
            chart_path = os.path.join(img_dir, chart_filename)
            plt.savefig(chart_path)
            plt.close()

            chart_paths['protocol'] = os.path.join('images', chart_filename)

        # Top talkers bar chart
        if talkers_data:
            plt.figure(figsize=(10, 6))
            ips = [row['src_ip'] for row in talkers_data]
            bytes_sent = [row['total_bytes'] / 1024 / 1024 for row in talkers_data]  # Convert to MB
            plt.barh(ips, bytes_sent)
            plt.xlabel('Data Sent (MB)')
            plt.ylabel('IP Address')
            plt.title('Top Talkers')
            plt.tight_layout()

            chart_filename = f'top_talkers_{int(time.time())}.png'
            chart_path = os.path.join(img_dir, chart_filename)
            plt.savefig(chart_path)
            plt.close()

            chart_paths['talkers'] = os.path.join('images', chart_filename)

        return chart_paths
