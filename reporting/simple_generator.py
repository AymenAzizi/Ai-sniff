"""
Simple report generator module for creating HTML reports without external dependencies.
"""
import os
import time
import logging
import threading
import sqlite3
from datetime import datetime
from typing import Dict, List, Optional, Any
from jinja2 import Environment, FileSystemLoader
import matplotlib
matplotlib.use('Agg')  # Use non-interactive backend
import matplotlib.pyplot as plt

logger = logging.getLogger('network_spy.reporting.simple')

class SimpleReportGenerator:
    """
    Simple report generator for creating HTML reports without external dependencies.
    """

    def __init__(self, config: Dict[str, Any], db_path: Optional[str] = None):
        """
        Initialize simple report generator.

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

        # Scheduled reports
        self.scheduled_reports = self.report_config.get('scheduled_reports', [])

        # Ensure directories exist
        os.makedirs(self.report_dir, exist_ok=True)
        
        # Create images directory
        self.img_dir = os.path.join(self.report_dir, 'images')
        os.makedirs(self.img_dir, exist_ok=True)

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
            else:
                raise ValueError(f"Unknown report type: {report_type}")

            logger.info(f"Generated {report_type} HTML report: {report_path}")
            return report_path

        except Exception as e:
            logger.error(f"Error generating {report_type} HTML report: {e}")
            raise

    def _scheduler_loop(self) -> None:
        """
        Scheduler loop for periodic reports.
        """
        last_check = {}  # {report_id: last_run_time}

        while self.running:
            try:
                current_time = datetime.now()

                for report in self.scheduled_reports:
                    report_id = report.get('id')
                    if not report_id:
                        continue

                    # Check if report is enabled
                    if not report.get('enabled', True):
                        continue

                    # Check schedule
                    schedule = report.get('schedule', {})
                    frequency = schedule.get('frequency')

                    if not frequency:
                        continue

                    # Check if it's time to run the report
                    should_run = False

                    if frequency == 'daily':
                        # Check if we've run it today
                        hour = schedule.get('hour', 0)
                        minute = schedule.get('minute', 0)

                        scheduled_time = current_time.replace(
                            hour=hour, minute=minute, second=0, microsecond=0
                        )

                        # Run if scheduled time has passed and we haven't run it today
                        if current_time >= scheduled_time:
                            last_run = last_check.get(report_id, datetime.min)
                            if last_run.date() < current_time.date():
                                should_run = True

                    # Run the report if needed
                    if should_run:
                        try:
                            # Get report parameters
                            report_type = report.get('type', 'summary')
                            duration = report.get('duration', 86400)  # Default to 1 day
                            options = report.get('options', {})

                            # Calculate time range
                            end_time = time.time()
                            start_time = end_time - duration

                            # Generate report
                            self.generate_report(
                                report_type, start_time, end_time, options
                            )

                            # Update last run time
                            last_check[report_id] = current_time

                            logger.info(f"Ran scheduled report: {report_id}")

                        except Exception as e:
                            logger.error(f"Error running scheduled report {report_id}: {e}")

            except Exception as e:
                logger.error(f"Error in scheduler loop: {e}")

            # Sleep until next check
            time.sleep(self.check_interval)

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

        # Generate charts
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
            chart_path = os.path.join(self.img_dir, chart_filename)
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
            chart_path = os.path.join(self.img_dir, chart_filename)
            plt.savefig(chart_path)
            plt.close()
            
            chart_paths['talkers'] = os.path.join('images', chart_filename)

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
