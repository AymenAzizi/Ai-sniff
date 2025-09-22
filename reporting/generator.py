"""
Report generator module for creating detailed network reports.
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
import pandas as pd
from weasyprint import HTML

logger = logging.getLogger('network_spy.reporting')

class ReportGenerator:
    """
    Report generator for creating detailed network reports.
    """

    def __init__(self, config: Dict[str, Any], db_path: Optional[str] = None):
        """
        Initialize report generator.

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
        Generate a report.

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
        filename = f"{report_type}_{timestamp}.pdf"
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

            logger.info(f"Generated {report_type} report: {report_path}")
            return report_path

        except Exception as e:
            logger.error(f"Error generating {report_type} report: {e}")
            raise

    def email_report(self, report_path: str, subject: str, recipients: List[str] = None) -> bool:
        """
        Email a report.

        Args:
            report_path: Path to report file
            subject: Email subject
            recipients: List of recipients (uses config if not provided)

        Returns:
            True if successful, False otherwise
        """
        if not os.path.exists(report_path):
            logger.error(f"Report file not found: {report_path}")
            return False

        recipients = recipients or self.email_to
        if not recipients:
            logger.error("No recipients specified for email")
            return False

        if not self.smtp_server or not self.smtp_username or not self.smtp_password:
            logger.error("SMTP settings not configured")
            return False

        try:
            # Create email message
            msg = MIMEMultipart()
            msg['From'] = self.email_from
            msg['To'] = ', '.join(recipients)
            msg['Subject'] = subject

            # Add body
            body = f"Please find attached the {os.path.basename(report_path)} report."
            msg.attach(MIMEText(body, 'plain'))

            # Attach report
            with open(report_path, 'rb') as f:
                attachment = MIMEApplication(f.read(), _subtype='pdf')
                attachment.add_header('Content-Disposition', 'attachment',
                                     filename=os.path.basename(report_path))
                msg.attach(attachment)

            # Send email
            with smtplib.SMTP(self.smtp_server, self.smtp_port) as server:
                server.starttls()
                server.login(self.smtp_username, self.smtp_password)
                server.send_message(msg)

            logger.info(f"Sent report {report_path} to {len(recipients)} recipients")
            return True

        except Exception as e:
            logger.error(f"Error sending email: {e}")
            return False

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

                    elif frequency == 'weekly':
                        # Check if we've run it this week
                        day = schedule.get('day', 0)  # 0 = Monday
                        hour = schedule.get('hour', 0)
                        minute = schedule.get('minute', 0)

                        # Calculate the day of the week (0 = Monday)
                        current_day = current_time.weekday()

                        if current_day == day:
                            scheduled_time = current_time.replace(
                                hour=hour, minute=minute, second=0, microsecond=0
                            )

                            # Run if scheduled time has passed and we haven't run it this week
                            if current_time >= scheduled_time:
                                last_run = last_check.get(report_id, datetime.min)
                                last_week = (current_time - timedelta(days=7)).date()
                                if last_run.date() <= last_week:
                                    should_run = True

                    elif frequency == 'monthly':
                        # Check if we've run it this month
                        day = schedule.get('day', 1)  # Day of month
                        hour = schedule.get('hour', 0)
                        minute = schedule.get('minute', 0)

                        if current_time.day == day:
                            scheduled_time = current_time.replace(
                                hour=hour, minute=minute, second=0, microsecond=0
                            )

                            # Run if scheduled time has passed and we haven't run it this month
                            if current_time >= scheduled_time:
                                last_run = last_check.get(report_id, datetime.min)
                                if last_run.month != current_time.month or last_run.year != current_time.year:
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
                            report_path = self.generate_report(
                                report_type, start_time, end_time, options
                            )

                            # Email report if configured
                            if report.get('email', False) and report.get('recipients'):
                                subject = report.get('subject', f"{report_type.title()} Report")
                                self.email_report(report_path, subject, report.get('recipients'))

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

        # Get traffic over time
        cursor.execute('''
        SELECT
            CAST((timestamp - ?) / 3600 AS INTEGER) as hour_bucket,
            COUNT(*) as packet_count,
            SUM(length) as total_bytes
        FROM traffic
        WHERE timestamp >= ? AND timestamp <= ?
        GROUP BY hour_bucket
        ORDER BY hour_bucket
        ''', (start_time, start_time, end_time))

        time_data = [dict(row) for row in cursor.fetchall()]

        conn.close()

        # Create visualizations
        fig_dir = tempfile.mkdtemp()

        # Protocol distribution pie chart
        if protocol_data:
            plt.figure(figsize=(8, 6))
            protocols = [row['protocol'] for row in protocol_data]
            counts = [row['count'] for row in protocol_data]
            plt.pie(counts, labels=protocols, autopct='%1.1f%%', startangle=90)
            plt.axis('equal')
            plt.title('Protocol Distribution')
            plt.tight_layout()
            protocol_chart_path = os.path.join(fig_dir, 'protocol_distribution.png')
            plt.savefig(protocol_chart_path)
            plt.close()
        else:
            protocol_chart_path = None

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
            talkers_chart_path = os.path.join(fig_dir, 'top_talkers.png')
            plt.savefig(talkers_chart_path)
            plt.close()
        else:
            talkers_chart_path = None

        # Traffic over time line chart
        if time_data:
            plt.figure(figsize=(12, 6))
            hours = [row['hour_bucket'] for row in time_data]
            bytes_per_hour = [row['total_bytes'] / 1024 / 1024 for row in time_data]  # Convert to MB

            # Convert hour buckets to actual timestamps
            timestamps = [datetime.fromtimestamp(start_time + h * 3600) for h in hours]

            plt.plot(timestamps, bytes_per_hour, marker='o')
            plt.xlabel('Time')
            plt.ylabel('Data (MB)')
            plt.title('Traffic Over Time')
            plt.gcf().autofmt_xdate()
            plt.tight_layout()
            time_chart_path = os.path.join(fig_dir, 'traffic_over_time.png')
            plt.savefig(time_chart_path)
            plt.close()
        else:
            time_chart_path = None

        # Render HTML template
        template = self.jinja_env.get_template('traffic_report.html')
        html_content = template.render(
            title='Network Traffic Report',
            start_time=datetime.fromtimestamp(start_time).strftime('%Y-%m-%d %H:%M:%S'),
            end_time=datetime.fromtimestamp(end_time).strftime('%Y-%m-%d %H:%M:%S'),
            traffic_count=len(traffic_data),
            protocol_data=protocol_data,
            talkers_data=talkers_data,
            protocol_chart=protocol_chart_path,
            talkers_chart=talkers_chart_path,
            time_chart=time_chart_path
        )

        # Convert HTML to PDF
        HTML(string=html_content, base_url=fig_dir).write_pdf(report_path)

    def _generate_security_report(self, report_path: str, start_time: float, end_time: float,
                                options: Dict[str, Any]) -> None:
        """
        Generate security report.

        Args:
            report_path: Path to save report
            start_time: Start timestamp
            end_time: End timestamp
            options: Additional options
        """
        # Connect to database
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row

        # Get anomaly data
        cursor = conn.cursor()
        cursor.execute('''
        SELECT * FROM anomalies
        WHERE timestamp >= ? AND timestamp <= ?
        ORDER BY timestamp DESC
        ''', (start_time, end_time))

        anomaly_data = [dict(row) for row in cursor.fetchall()]

        # Get anomaly types distribution
        cursor.execute('''
        SELECT type, COUNT(*) as count
        FROM anomalies
        WHERE timestamp >= ? AND timestamp <= ?
        GROUP BY type
        ORDER BY count DESC
        ''', (start_time, end_time))

        anomaly_types = [dict(row) for row in cursor.fetchall()]

        # Get anomaly severity distribution
        cursor.execute('''
        SELECT severity, COUNT(*) as count
        FROM anomalies
        WHERE timestamp >= ? AND timestamp <= ?
        GROUP BY severity
        ORDER BY
            CASE severity
                WHEN 'critical' THEN 1
                WHEN 'high' THEN 2
                WHEN 'medium' THEN 3
                WHEN 'low' THEN 4
                ELSE 5
            END
        ''', (start_time, end_time))

        severity_data = [dict(row) for row in cursor.fetchall()]

        # Get top sources of anomalies
        cursor.execute('''
        SELECT src_ip, COUNT(*) as count
        FROM anomalies
        WHERE timestamp >= ? AND timestamp <= ? AND src_ip IS NOT NULL
        GROUP BY src_ip
        ORDER BY count DESC
        LIMIT 10
        ''', (start_time, end_time))

        source_data = [dict(row) for row in cursor.fetchall()]

        # Get credentials captured
        cursor.execute('''
        SELECT * FROM credentials
        WHERE timestamp >= ? AND timestamp <= ?
        ORDER BY timestamp DESC
        ''', (start_time, end_time))

        credential_data = [dict(row) for row in cursor.fetchall()]

        conn.close()

        # Create visualizations
        fig_dir = tempfile.mkdtemp()

        # Anomaly types pie chart
        if anomaly_types:
            plt.figure(figsize=(8, 6))
            types = [row['type'] for row in anomaly_types]
            counts = [row['count'] for row in anomaly_types]
            plt.pie(counts, labels=types, autopct='%1.1f%%', startangle=90)
            plt.axis('equal')
            plt.title('Anomaly Types')
            plt.tight_layout()
            types_chart_path = os.path.join(fig_dir, 'anomaly_types.png')
            plt.savefig(types_chart_path)
            plt.close()
        else:
            types_chart_path = None

        # Severity distribution bar chart
        if severity_data:
            plt.figure(figsize=(8, 6))
            severities = [row['severity'] for row in severity_data]
            counts = [row['count'] for row in severity_data]

            # Define colors for severities
            colors = {
                'critical': 'darkred',
                'high': 'red',
                'medium': 'orange',
                'low': 'yellow',
                'info': 'blue'
            }
            bar_colors = [colors.get(s, 'gray') for s in severities]

            plt.bar(severities, counts, color=bar_colors)
            plt.xlabel('Severity')
            plt.ylabel('Count')
            plt.title('Anomaly Severity Distribution')
            plt.tight_layout()
            severity_chart_path = os.path.join(fig_dir, 'severity_distribution.png')
            plt.savefig(severity_chart_path)
            plt.close()
        else:
            severity_chart_path = None

        # Top sources bar chart
        if source_data:
            plt.figure(figsize=(10, 6))
            ips = [row['src_ip'] for row in source_data]
            counts = [row['count'] for row in source_data]
            plt.barh(ips, counts)
            plt.xlabel('Anomaly Count')
            plt.ylabel('Source IP')
            plt.title('Top Sources of Anomalies')
            plt.tight_layout()
            source_chart_path = os.path.join(fig_dir, 'top_sources.png')
            plt.savefig(source_chart_path)
            plt.close()
        else:
            source_chart_path = None

        # Anomalies over time
        if anomaly_data:
            # Group anomalies by hour
            df = pd.DataFrame(anomaly_data)
            df['hour'] = pd.to_datetime(df['timestamp'], unit='s').dt.floor('H')
            hourly_counts = df.groupby('hour').size()

            plt.figure(figsize=(12, 6))
            hourly_counts.plot(kind='line', marker='o')
            plt.xlabel('Time')
            plt.ylabel('Anomaly Count')
            plt.title('Anomalies Over Time')
            plt.gcf().autofmt_xdate()
            plt.tight_layout()
            time_chart_path = os.path.join(fig_dir, 'anomalies_over_time.png')
            plt.savefig(time_chart_path)
            plt.close()
        else:
            time_chart_path = None

        # Render HTML template
        template = self.jinja_env.get_template('security_report.html')
        html_content = template.render(
            title='Network Security Report',
            start_time=datetime.fromtimestamp(start_time).strftime('%Y-%m-%d %H:%M:%S'),
            end_time=datetime.fromtimestamp(end_time).strftime('%Y-%m-%d %H:%M:%S'),
            anomaly_count=len(anomaly_data),
            credential_count=len(credential_data),
            anomaly_types=anomaly_types,
            severity_data=severity_data,
            source_data=source_data,
            anomaly_data=anomaly_data[:50],  # Limit to 50 for the report
            credential_data=credential_data,
            types_chart=types_chart_path,
            severity_chart=severity_chart_path,
            source_chart=source_chart_path,
            time_chart=time_chart_path
        )

        # Convert HTML to PDF
        HTML(string=html_content, base_url=fig_dir).write_pdf(report_path)

    def _generate_summary_report(self, report_path: str, start_time: float, end_time: float,
                               options: Dict[str, Any]) -> None:
        """
        Generate summary report.

        Args:
            report_path: Path to save report
            start_time: Start timestamp
            end_time: End timestamp
            options: Additional options
        """
        # Connect to database
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row

        # Get traffic summary
        cursor = conn.cursor()
        cursor.execute('''
        SELECT
            COUNT(*) as packet_count,
            SUM(length) as total_bytes,
            COUNT(DISTINCT src_ip) as unique_src_ips,
            COUNT(DISTINCT dst_ip) as unique_dst_ips,
            COUNT(DISTINCT protocol) as unique_protocols
        FROM traffic
        WHERE timestamp >= ? AND timestamp <= ?
        ''', (start_time, end_time))

        traffic_summary = dict(cursor.fetchone())

        # Get top protocols
        cursor.execute('''
        SELECT protocol, COUNT(*) as count
        FROM traffic
        WHERE timestamp >= ? AND timestamp <= ?
        GROUP BY protocol
        ORDER BY count DESC
        LIMIT 5
        ''', (start_time, end_time))

        top_protocols = [dict(row) for row in cursor.fetchall()]

        # Get top talkers
        cursor.execute('''
        SELECT src_ip, COUNT(*) as packet_count, SUM(length) as total_bytes
        FROM traffic
        WHERE timestamp >= ? AND timestamp <= ?
        GROUP BY src_ip
        ORDER BY total_bytes DESC
        LIMIT 5
        ''', (start_time, end_time))

        top_talkers = [dict(row) for row in cursor.fetchall()]

        # Get top destinations
        cursor.execute('''
        SELECT dst_ip, COUNT(*) as packet_count, SUM(length) as total_bytes
        FROM traffic
        WHERE timestamp >= ? AND timestamp <= ?
        GROUP BY dst_ip
        ORDER BY total_bytes DESC
        LIMIT 5
        ''', (start_time, end_time))

        top_destinations = [dict(row) for row in cursor.fetchall()]

        # Get security summary
        cursor.execute('''
        SELECT
            COUNT(*) as anomaly_count,
            COUNT(DISTINCT type) as unique_types,
            COUNT(DISTINCT src_ip) as unique_src_ips
        FROM anomalies
        WHERE timestamp >= ? AND timestamp <= ?
        ''', (start_time, end_time))

        security_summary = dict(cursor.fetchone())

        # Get severity distribution
        cursor.execute('''
        SELECT severity, COUNT(*) as count
        FROM anomalies
        WHERE timestamp >= ? AND timestamp <= ?
        GROUP BY severity
        ORDER BY
            CASE severity
                WHEN 'critical' THEN 1
                WHEN 'high' THEN 2
                WHEN 'medium' THEN 3
                WHEN 'low' THEN 4
                ELSE 5
            END
        ''', (start_time, end_time))

        severity_distribution = [dict(row) for row in cursor.fetchall()]

        # Get host summary
        cursor.execute('''
        SELECT
            COUNT(*) as host_count,
            COUNT(DISTINCT device_type) as unique_device_types,
            COUNT(DISTINCT os) as unique_os
        FROM hosts
        WHERE first_seen <= ? AND last_seen >= ?
        ''', (end_time, start_time))

        host_summary = dict(cursor.fetchone())

        # Get device type distribution
        cursor.execute('''
        SELECT device_type, COUNT(*) as count
        FROM hosts
        WHERE first_seen <= ? AND last_seen >= ? AND device_type IS NOT NULL
        GROUP BY device_type
        ORDER BY count DESC
        ''', (end_time, start_time))

        device_types = [dict(row) for row in cursor.fetchall()]

        # Get OS distribution
        cursor.execute('''
        SELECT os, COUNT(*) as count
        FROM hosts
        WHERE first_seen <= ? AND last_seen >= ? AND os IS NOT NULL
        GROUP BY os
        ORDER BY count DESC
        ''', (end_time, start_time))

        os_distribution = [dict(row) for row in cursor.fetchall()]

        # Get visited sites summary
        cursor.execute('''
        SELECT
            COUNT(*) as site_count,
            COUNT(DISTINCT host) as unique_hosts,
            COUNT(DISTINCT src_ip) as unique_src_ips
        FROM visited_sites
        WHERE timestamp >= ? AND timestamp <= ?
        ''', (start_time, end_time))

        sites_summary = dict(cursor.fetchone())

        # Get top visited hosts
        cursor.execute('''
        SELECT host, COUNT(*) as count
        FROM visited_sites
        WHERE timestamp >= ? AND timestamp <= ?
        GROUP BY host
        ORDER BY count DESC
        LIMIT 10
        ''', (start_time, end_time))

        top_hosts = [dict(row) for row in cursor.fetchall()]

        conn.close()

        # Create visualizations
        fig_dir = tempfile.mkdtemp()

        # Traffic over time
        cursor = conn.cursor()
        cursor.execute('''
        SELECT
            CAST((timestamp - ?) / 3600 AS INTEGER) as hour_bucket,
            COUNT(*) as packet_count,
            SUM(length) as total_bytes
        FROM traffic
        WHERE timestamp >= ? AND timestamp <= ?
        GROUP BY hour_bucket
        ORDER BY hour_bucket
        ''', (start_time, start_time, end_time))

        time_data = [dict(row) for row in cursor.fetchall()]

        if time_data:
            plt.figure(figsize=(12, 6))
            hours = [row['hour_bucket'] for row in time_data]
            bytes_per_hour = [row['total_bytes'] / 1024 / 1024 for row in time_data]  # Convert to MB

            # Convert hour buckets to actual timestamps
            timestamps = [datetime.fromtimestamp(start_time + h * 3600) for h in hours]

            plt.plot(timestamps, bytes_per_hour, marker='o')
            plt.xlabel('Time')
            plt.ylabel('Data (MB)')
            plt.title('Traffic Over Time')
            plt.gcf().autofmt_xdate()
            plt.tight_layout()
            traffic_chart_path = os.path.join(fig_dir, 'traffic_over_time.png')
            plt.savefig(traffic_chart_path)
            plt.close()
        else:
            traffic_chart_path = None

        # Protocol distribution pie chart
        if top_protocols:
            plt.figure(figsize=(8, 6))
            protocols = [row['protocol'] for row in top_protocols]
            counts = [row['count'] for row in top_protocols]
            plt.pie(counts, labels=protocols, autopct='%1.1f%%', startangle=90)
            plt.axis('equal')
            plt.title('Protocol Distribution')
            plt.tight_layout()
            protocol_chart_path = os.path.join(fig_dir, 'protocol_distribution.png')
            plt.savefig(protocol_chart_path)
            plt.close()
        else:
            protocol_chart_path = None

        # Device type distribution pie chart
        if device_types:
            plt.figure(figsize=(8, 6))
            types = [row['device_type'] for row in device_types]
            counts = [row['count'] for row in device_types]
            plt.pie(counts, labels=types, autopct='%1.1f%%', startangle=90)
            plt.axis('equal')
            plt.title('Device Type Distribution')
            plt.tight_layout()
            device_chart_path = os.path.join(fig_dir, 'device_distribution.png')
            plt.savefig(device_chart_path)
            plt.close()
        else:
            device_chart_path = None

        # Render HTML template
        template = self.jinja_env.get_template('summary_report.html')
        html_content = template.render(
            title='Network Summary Report',
            start_time=datetime.fromtimestamp(start_time).strftime('%Y-%m-%d %H:%M:%S'),
            end_time=datetime.fromtimestamp(end_time).strftime('%Y-%m-%d %H:%M:%S'),
            traffic_summary=traffic_summary,
            security_summary=security_summary,
            host_summary=host_summary,
            sites_summary=sites_summary,
            top_protocols=top_protocols,
            top_talkers=top_talkers,
            top_destinations=top_destinations,
            severity_distribution=severity_distribution,
            device_types=device_types,
            os_distribution=os_distribution,
            top_hosts=top_hosts,
            traffic_chart=traffic_chart_path,
            protocol_chart=protocol_chart_path,
            device_chart=device_chart_path
        )

        # Convert HTML to PDF
        HTML(string=html_content, base_url=fig_dir).write_pdf(report_path)
