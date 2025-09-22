"""
Database storage module for long-term data persistence.
"""
import os
import time
import logging
import sqlite3
import threading
import json
from typing import Dict, List, Optional, Set, Tuple, Any, Union
from datetime import datetime, timedelta

logger = logging.getLogger('network_spy.storage.database')

class DatabaseStorage:
    """
    Database storage for network data.
    """
    
    def __init__(self, config: Dict[str, Any]):
        """
        Initialize database storage.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config
        self.db_config = config.get('storage', {}).get('database', {})
        self.db_path = self.db_config.get('path', './data/network_spy.db')
        self.lock = threading.Lock()
        
        # Ensure directory exists
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        
        # Initialize database
        self._init_db()
        
        # Cleanup thread
        self.running = False
        self.cleanup_thread = None
        self.cleanup_interval = self.db_config.get('cleanup_interval', 3600)  # 1 hour
        self.retention_days = self.db_config.get('retention_days', 30)  # 30 days
    
    def start(self) -> None:
        """
        Start database storage.
        """
        if self.running:
            return
        
        self.running = True
        self.cleanup_thread = threading.Thread(
            target=self._cleanup_loop,
            daemon=True
        )
        self.cleanup_thread.start()
        logger.info("Started database storage")
    
    def stop(self) -> None:
        """
        Stop database storage.
        """
        self.running = False
        if self.cleanup_thread:
            self.cleanup_thread.join(timeout=1.0)
            self.cleanup_thread = None
        logger.info("Stopped database storage")
    
    def _init_db(self) -> None:
        """
        Initialize database schema.
        """
        try:
            with self.lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                # Create hosts table
                cursor.execute('''
                CREATE TABLE IF NOT EXISTS hosts (
                    ip TEXT PRIMARY KEY,
                    mac TEXT,
                    name TEXT,
                    vendor TEXT,
                    os TEXT,
                    device_type TEXT,
                    first_seen REAL,
                    last_seen REAL,
                    metadata TEXT
                )
                ''')
                
                # Create ports table
                cursor.execute('''
                CREATE TABLE IF NOT EXISTS ports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    host_ip TEXT,
                    port INTEGER,
                    protocol TEXT,
                    service TEXT,
                    state TEXT,
                    last_seen REAL,
                    FOREIGN KEY (host_ip) REFERENCES hosts(ip)
                )
                ''')
                
                # Create traffic table
                cursor.execute('''
                CREATE TABLE IF NOT EXISTS traffic (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL,
                    src_ip TEXT,
                    dst_ip TEXT,
                    src_port INTEGER,
                    dst_port INTEGER,
                    protocol TEXT,
                    length INTEGER,
                    type TEXT,
                    metadata TEXT
                )
                ''')
                
                # Create anomalies table
                cursor.execute('''
                CREATE TABLE IF NOT EXISTS anomalies (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL,
                    type TEXT,
                    subtype TEXT,
                    src_ip TEXT,
                    dst_ip TEXT,
                    description TEXT,
                    severity TEXT,
                    metadata TEXT
                )
                ''')
                
                # Create credentials table
                cursor.execute('''
                CREATE TABLE IF NOT EXISTS credentials (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL,
                    host TEXT,
                    username TEXT,
                    password TEXT,
                    protocol TEXT,
                    source TEXT
                )
                ''')
                
                # Create visited_sites table
                cursor.execute('''
                CREATE TABLE IF NOT EXISTS visited_sites (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL,
                    src_ip TEXT,
                    host TEXT,
                    url TEXT,
                    method TEXT,
                    status_code INTEGER
                )
                ''')
                
                # Create statistics table
                cursor.execute('''
                CREATE TABLE IF NOT EXISTS statistics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL,
                    metric TEXT,
                    value REAL,
                    metadata TEXT
                )
                ''')
                
                # Create indexes
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_traffic_timestamp ON traffic(timestamp)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_traffic_src_ip ON traffic(src_ip)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_traffic_dst_ip ON traffic(dst_ip)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_anomalies_timestamp ON anomalies(timestamp)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_anomalies_type ON anomalies(type)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_visited_sites_timestamp ON visited_sites(timestamp)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_visited_sites_src_ip ON visited_sites(src_ip)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_statistics_timestamp ON statistics(timestamp)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_statistics_metric ON statistics(metric)')
                
                conn.commit()
                conn.close()
                
                logger.info("Database initialized")
        except Exception as e:
            logger.error(f"Error initializing database: {e}")
    
    def _cleanup_loop(self) -> None:
        """
        Periodic cleanup of old data.
        """
        while self.running:
            try:
                self._cleanup_old_data()
                time.sleep(self.cleanup_interval)
            except Exception as e:
                logger.error(f"Error in database cleanup: {e}")
                time.sleep(60)  # Wait a bit before retrying
    
    def _cleanup_old_data(self) -> None:
        """
        Clean up old data based on retention policy.
        """
        try:
            with self.lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                # Calculate cutoff timestamp
                cutoff = time.time() - (self.retention_days * 24 * 60 * 60)
                
                # Delete old traffic data
                cursor.execute('DELETE FROM traffic WHERE timestamp < ?', (cutoff,))
                traffic_deleted = cursor.rowcount
                
                # Delete old anomalies
                cursor.execute('DELETE FROM anomalies WHERE timestamp < ?', (cutoff,))
                anomalies_deleted = cursor.rowcount
                
                # Delete old visited sites
                cursor.execute('DELETE FROM visited_sites WHERE timestamp < ?', (cutoff,))
                sites_deleted = cursor.rowcount
                
                # Delete old statistics
                cursor.execute('DELETE FROM statistics WHERE timestamp < ?', (cutoff,))
                stats_deleted = cursor.rowcount
                
                # Update hosts last_seen
                cursor.execute('UPDATE hosts SET last_seen = ? WHERE last_seen < ?', (cutoff, cutoff))
                
                conn.commit()
                conn.close()
                
                logger.info(f"Cleaned up old data: {traffic_deleted} traffic records, {anomalies_deleted} anomalies, {sites_deleted} visited sites, {stats_deleted} statistics")
            
        except Exception as e:
            logger.error(f"Error cleaning up old data: {e}")
    
    def add_host(self, host: Dict[str, Any]) -> None:
        """
        Add or update host information.
        
        Args:
            host: Host information
        """
        try:
            with self.lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                # Check if host exists
                cursor.execute('SELECT ip FROM hosts WHERE ip = ?', (host.get('ip'),))
                exists = cursor.fetchone()
                
                # Prepare metadata
                metadata = {k: v for k, v in host.items() if k not in ['ip', 'mac', 'name', 'vendor', 'os', 'device_type', 'first_seen', 'last_seen']}
                
                if exists:
                    # Update existing host
                    cursor.execute('''
                    UPDATE hosts SET
                        mac = COALESCE(?, mac),
                        name = COALESCE(?, name),
                        vendor = COALESCE(?, vendor),
                        os = COALESCE(?, os),
                        device_type = COALESCE(?, device_type),
                        last_seen = ?,
                        metadata = ?
                    WHERE ip = ?
                    ''', (
                        host.get('mac'),
                        host.get('name'),
                        host.get('vendor'),
                        host.get('os'),
                        host.get('device_type'),
                        host.get('last_seen', time.time()),
                        json.dumps(metadata),
                        host.get('ip')
                    ))
                else:
                    # Insert new host
                    cursor.execute('''
                    INSERT INTO hosts (ip, mac, name, vendor, os, device_type, first_seen, last_seen, metadata)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ''', (
                        host.get('ip'),
                        host.get('mac'),
                        host.get('name'),
                        host.get('vendor'),
                        host.get('os'),
                        host.get('device_type'),
                        host.get('first_seen', time.time()),
                        host.get('last_seen', time.time()),
                        json.dumps(metadata)
                    ))
                
                # Update ports if provided
                if 'open_ports' in host:
                    for port in host['open_ports']:
                        # Check if port exists
                        cursor.execute('''
                        SELECT id FROM ports WHERE host_ip = ? AND port = ?
                        ''', (host.get('ip'), port))
                        port_exists = cursor.fetchone()
                        
                        if port_exists:
                            # Update existing port
                            cursor.execute('''
                            UPDATE ports SET last_seen = ? WHERE host_ip = ? AND port = ?
                            ''', (time.time(), host.get('ip'), port))
                        else:
                            # Insert new port
                            cursor.execute('''
                            INSERT INTO ports (host_ip, port, protocol, service, state, last_seen)
                            VALUES (?, ?, ?, ?, ?, ?)
                            ''', (
                                host.get('ip'),
                                port,
                                'tcp',  # Default to TCP
                                '',     # Service unknown
                                'open',
                                time.time()
                            ))
                
                conn.commit()
                conn.close()
        
        except Exception as e:
            logger.error(f"Error adding host to database: {e}")
    
    def add_traffic(self, packet: Dict[str, Any]) -> None:
        """
        Add traffic record.
        
        Args:
            packet: Packet information
        """
        try:
            with self.lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                # Prepare metadata
                metadata = {k: v for k, v in packet.items() if k not in ['timestamp', 'src_ip', 'dst_ip', 'src_port', 'dst_port', 'protocol', 'length', 'type']}
                
                # Insert traffic record
                cursor.execute('''
                INSERT INTO traffic (timestamp, src_ip, dst_ip, src_port, dst_port, protocol, length, type, metadata)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    packet.get('timestamp', time.time()),
                    packet.get('src_ip'),
                    packet.get('dst_ip'),
                    packet.get('src_port'),
                    packet.get('dst_port'),
                    packet.get('protocol'),
                    packet.get('length'),
                    packet.get('type'),
                    json.dumps(metadata)
                ))
                
                conn.commit()
                conn.close()
        
        except Exception as e:
            logger.error(f"Error adding traffic to database: {e}")
    
    def add_anomaly(self, anomaly: Dict[str, Any]) -> None:
        """
        Add anomaly record.
        
        Args:
            anomaly: Anomaly information
        """
        try:
            with self.lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                # Prepare metadata
                metadata = {k: v for k, v in anomaly.items() if k not in ['timestamp', 'type', 'subtype', 'src_ip', 'dst_ip', 'description', 'severity']}
                
                # Insert anomaly record
                cursor.execute('''
                INSERT INTO anomalies (timestamp, type, subtype, src_ip, dst_ip, description, severity, metadata)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    anomaly.get('timestamp', time.time()),
                    anomaly.get('type'),
                    anomaly.get('subtype'),
                    anomaly.get('src_ip'),
                    anomaly.get('dst_ip'),
                    anomaly.get('description'),
                    anomaly.get('severity', 'medium'),
                    json.dumps(metadata)
                ))
                
                conn.commit()
                conn.close()
        
        except Exception as e:
            logger.error(f"Error adding anomaly to database: {e}")
    
    def add_credential(self, credential: Dict[str, Any]) -> None:
        """
        Add credential record.
        
        Args:
            credential: Credential information
        """
        try:
            with self.lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                # Insert credential record
                cursor.execute('''
                INSERT INTO credentials (timestamp, host, username, password, protocol, source)
                VALUES (?, ?, ?, ?, ?, ?)
                ''', (
                    credential.get('timestamp', time.time()),
                    credential.get('host'),
                    credential.get('username'),
                    credential.get('password'),
                    credential.get('protocol'),
                    credential.get('source')
                ))
                
                conn.commit()
                conn.close()
        
        except Exception as e:
            logger.error(f"Error adding credential to database: {e}")
    
    def add_visited_site(self, site: Dict[str, Any]) -> None:
        """
        Add visited site record.
        
        Args:
            site: Visited site information
        """
        try:
            with self.lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                # Insert visited site record
                cursor.execute('''
                INSERT INTO visited_sites (timestamp, src_ip, host, url, method, status_code)
                VALUES (?, ?, ?, ?, ?, ?)
                ''', (
                    site.get('timestamp', time.time()),
                    site.get('src_ip'),
                    site.get('host'),
                    site.get('url'),
                    site.get('method'),
                    site.get('status_code')
                ))
                
                conn.commit()
                conn.close()
        
        except Exception as e:
            logger.error(f"Error adding visited site to database: {e}")
    
    def add_statistic(self, metric: str, value: float, metadata: Dict[str, Any] = None) -> None:
        """
        Add statistic record.
        
        Args:
            metric: Metric name
            value: Metric value
            metadata: Additional metadata
        """
        try:
            with self.lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                # Insert statistic record
                cursor.execute('''
                INSERT INTO statistics (timestamp, metric, value, metadata)
                VALUES (?, ?, ?, ?)
                ''', (
                    time.time(),
                    metric,
                    value,
                    json.dumps(metadata or {})
                ))
                
                conn.commit()
                conn.close()
        
        except Exception as e:
            logger.error(f"Error adding statistic to database: {e}")
    
    def get_hosts(self, limit: int = 100) -> List[Dict[str, Any]]:
        """
        Get hosts from database.
        
        Args:
            limit: Maximum number of hosts to return
            
        Returns:
            List of hosts
        """
        try:
            with self.lock:
                conn = sqlite3.connect(self.db_path)
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                
                # Get hosts
                cursor.execute('''
                SELECT * FROM hosts ORDER BY last_seen DESC LIMIT ?
                ''', (limit,))
                
                hosts = []
                for row in cursor.fetchall():
                    host = dict(row)
                    
                    # Parse metadata
                    if host['metadata']:
                        metadata = json.loads(host['metadata'])
                        host.update(metadata)
                    
                    # Get open ports
                    cursor.execute('''
                    SELECT port FROM ports WHERE host_ip = ? AND state = 'open'
                    ''', (host['ip'],))
                    
                    host['open_ports'] = [row[0] for row in cursor.fetchall()]
                    hosts.append(host)
                
                conn.close()
                return hosts
        
        except Exception as e:
            logger.error(f"Error getting hosts from database: {e}")
            return []
    
    def get_traffic(self, limit: int = 100, **filters) -> List[Dict[str, Any]]:
        """
        Get traffic records from database.
        
        Args:
            limit: Maximum number of records to return
            **filters: Additional filters
            
        Returns:
            List of traffic records
        """
        try:
            with self.lock:
                conn = sqlite3.connect(self.db_path)
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                
                # Build query
                query = 'SELECT * FROM traffic'
                params = []
                
                # Apply filters
                if filters:
                    conditions = []
                    for key, value in filters.items():
                        if key in ['src_ip', 'dst_ip', 'protocol', 'type']:
                            conditions.append(f"{key} = ?")
                            params.append(value)
                        elif key == 'port':
                            conditions.append("(src_port = ? OR dst_port = ?)")
                            params.extend([value, value])
                    
                    if conditions:
                        query += ' WHERE ' + ' AND '.join(conditions)
                
                # Add order and limit
                query += ' ORDER BY timestamp DESC LIMIT ?'
                params.append(limit)
                
                # Execute query
                cursor.execute(query, params)
                
                traffic = []
                for row in cursor.fetchall():
                    packet = dict(row)
                    
                    # Parse metadata
                    if packet['metadata']:
                        metadata = json.loads(packet['metadata'])
                        packet.update(metadata)
                    
                    traffic.append(packet)
                
                conn.close()
                return traffic
        
        except Exception as e:
            logger.error(f"Error getting traffic from database: {e}")
            return []
    
    def get_anomalies(self, limit: int = 100, **filters) -> List[Dict[str, Any]]:
        """
        Get anomaly records from database.
        
        Args:
            limit: Maximum number of records to return
            **filters: Additional filters
            
        Returns:
            List of anomaly records
        """
        try:
            with self.lock:
                conn = sqlite3.connect(self.db_path)
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                
                # Build query
                query = 'SELECT * FROM anomalies'
                params = []
                
                # Apply filters
                if filters:
                    conditions = []
                    for key, value in filters.items():
                        if key in ['type', 'subtype', 'src_ip', 'dst_ip', 'severity']:
                            conditions.append(f"{key} = ?")
                            params.append(value)
                    
                    if conditions:
                        query += ' WHERE ' + ' AND '.join(conditions)
                
                # Add order and limit
                query += ' ORDER BY timestamp DESC LIMIT ?'
                params.append(limit)
                
                # Execute query
                cursor.execute(query, params)
                
                anomalies = []
                for row in cursor.fetchall():
                    anomaly = dict(row)
                    
                    # Parse metadata
                    if anomaly['metadata']:
                        metadata = json.loads(anomaly['metadata'])
                        anomaly.update(metadata)
                    
                    anomalies.append(anomaly)
                
                conn.close()
                return anomalies
        
        except Exception as e:
            logger.error(f"Error getting anomalies from database: {e}")
            return []
