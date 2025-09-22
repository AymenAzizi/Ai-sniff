"""
Central server module for distributed capture architecture.
"""
import os
import time
import json
import logging
import threading
import sqlite3
from typing import Dict, List, Optional, Any, Tuple, Set
from flask import Flask, request, jsonify, abort
from werkzeug.middleware.proxy_fix import ProxyFix

logger = logging.getLogger('network_spy.distributed.server')

class CentralServer:
    """
    Central server for distributed capture architecture.
    """

    def __init__(self, config: Dict[str, Any]):
        """
        Initialize central server.

        Args:
            config: Configuration dictionary
        """
        self.config = config
        self.server_config = config.get('distributed', {}).get('server', {})

        # Server settings
        self.host = self.server_config.get('host', '0.0.0.0')
        self.port = self.server_config.get('port', 8081)
        self.debug = self.server_config.get('debug', False)

        # API keys
        self.api_keys = self.server_config.get('api_keys', [])

        # Database
        self.db_path = self.server_config.get('db_path', './data/central_server.db')

        # Ensure database directory exists
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)

        # Initialize database
        self._init_db()

        # Create Flask app
        self.app = Flask(__name__)
        self.app.wsgi_app = ProxyFix(self.app.wsgi_app)

        # Register routes
        self._register_routes()

        # Node management
        self.nodes = {}  # {node_id: node_info}
        self.node_lock = threading.Lock()

        # Load balancing
        self.load_balancer = LoadBalancer(self)

        # Cleanup thread
        self.running = False
        self.cleanup_thread = None
        self.cleanup_interval = self.server_config.get('cleanup_interval', 3600)  # 1 hour
        self.node_timeout = self.server_config.get('node_timeout', 300)  # 5 minutes

    def start(self) -> None:
        """
        Start central server.
        """
        if self.running:
            return

        self.running = True

        # Start cleanup thread
        self.cleanup_thread = threading.Thread(
            target=self._cleanup_loop,
            daemon=True
        )
        self.cleanup_thread.start()

        # Start load balancer
        self.load_balancer.start()

        # Start Flask app
        logger.info(f"Starting central server on {self.host}:{self.port}")
        self.app.run(
            host=self.host,
            port=self.port,
            debug=self.debug,
            threaded=True
        )

    def stop(self) -> None:
        """
        Stop central server.
        """
        self.running = False

        # Stop load balancer
        self.load_balancer.stop()

        logger.info("Stopped central server")

    def _init_db(self) -> None:
        """
        Initialize database schema.
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            # Create nodes table
            cursor.execute('''
            CREATE TABLE IF NOT EXISTS nodes (
                node_id TEXT PRIMARY KEY,
                node_name TEXT,
                node_type TEXT,
                hostname TEXT,
                ip_address TEXT,
                first_seen REAL,
                last_seen REAL,
                status TEXT,
                metadata TEXT
            )
            ''')

            # Create packets table
            cursor.execute('''
            CREATE TABLE IF NOT EXISTS packets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_id TEXT,
                timestamp REAL,
                src_ip TEXT,
                dst_ip TEXT,
                src_port INTEGER,
                dst_port INTEGER,
                protocol TEXT,
                length INTEGER,
                type TEXT,
                metadata TEXT,
                FOREIGN KEY (node_id) REFERENCES nodes(node_id)
            )
            ''')

            # Create anomalies table
            cursor.execute('''
            CREATE TABLE IF NOT EXISTS anomalies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_id TEXT,
                timestamp REAL,
                type TEXT,
                subtype TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                description TEXT,
                severity TEXT,
                metadata TEXT,
                FOREIGN KEY (node_id) REFERENCES nodes(node_id)
            )
            ''')

            # Create credentials table
            cursor.execute('''
            CREATE TABLE IF NOT EXISTS credentials (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_id TEXT,
                timestamp REAL,
                host TEXT,
                username TEXT,
                password TEXT,
                protocol TEXT,
                source TEXT,
                FOREIGN KEY (node_id) REFERENCES nodes(node_id)
            )
            ''')

            # Create visited_sites table
            cursor.execute('''
            CREATE TABLE IF NOT EXISTS visited_sites (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_id TEXT,
                timestamp REAL,
                src_ip TEXT,
                host TEXT,
                url TEXT,
                method TEXT,
                status_code INTEGER,
                FOREIGN KEY (node_id) REFERENCES nodes(node_id)
            )
            ''')

            # Create indexes
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_packets_timestamp ON packets(timestamp)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_packets_node_id ON packets(node_id)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_anomalies_timestamp ON anomalies(timestamp)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_anomalies_node_id ON anomalies(node_id)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_credentials_timestamp ON credentials(timestamp)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_visited_sites_timestamp ON visited_sites(timestamp)')

            conn.commit()
            conn.close()

            logger.info("Database initialized")
        except Exception as e:
            logger.error(f"Error initializing database: {e}")

    def _register_routes(self) -> None:
        """
        Register Flask routes.
        """
        app = self.app

        # API key validation
        @app.before_request
        def validate_api_key():
            # Skip validation for node registration
            if request.path == '/api/nodes/register':
                return None

            # Validate API key for all other routes
            api_key = request.headers.get('X-API-Key')
            if not api_key or api_key not in self.api_keys:
                abort(401, description="Invalid API key")

        # Node registration
        @app.route('/api/nodes/register', methods=['POST'])
        def register_node():
            data = request.json

            # Validate data
            required_fields = ['node_id', 'node_name', 'node_type', 'api_key']
            for field in required_fields:
                if field not in data:
                    abort(400, description=f"Missing required field: {field}")

            # Validate API key
            if data['api_key'] not in self.api_keys:
                abort(401, description="Invalid API key")

            # Register node
            node_id = data['node_id']
            node_name = data['node_name']
            node_type = data['node_type']
            hostname = data.get('hostname', '')
            ip_address = data.get('ip_address', '')
            timestamp = data.get('timestamp', time.time())

            with self.node_lock:
                # Check if node exists
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()

                cursor.execute('SELECT node_id FROM nodes WHERE node_id = ?', (node_id,))
                exists = cursor.fetchone()

                if exists:
                    # Update existing node
                    cursor.execute('''
                    UPDATE nodes SET
                        node_name = ?,
                        node_type = ?,
                        hostname = ?,
                        ip_address = ?,
                        last_seen = ?,
                        status = ?
                    WHERE node_id = ?
                    ''', (
                        node_name,
                        node_type,
                        hostname,
                        ip_address,
                        timestamp,
                        'active',
                        node_id
                    ))
                else:
                    # Insert new node
                    cursor.execute('''
                    INSERT INTO nodes (
                        node_id, node_name, node_type, hostname, ip_address,
                        first_seen, last_seen, status, metadata
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ''', (
                        node_id,
                        node_name,
                        node_type,
                        hostname,
                        ip_address,
                        timestamp,
                        timestamp,
                        'active',
                        '{}'
                    ))

                conn.commit()
                conn.close()

                # Update in-memory node list
                self.nodes[node_id] = {
                    'node_id': node_id,
                    'node_name': node_name,
                    'node_type': node_type,
                    'hostname': hostname,
                    'ip_address': ip_address,
                    'first_seen': timestamp,
                    'last_seen': timestamp,
                    'status': 'active'
                }

            logger.info(f"Registered node: {node_id} ({node_name})")
            return jsonify({'success': True})

        # Node heartbeat
        @app.route('/api/nodes/heartbeat', methods=['POST'])
        def node_heartbeat():
            data = request.json

            # Validate data
            required_fields = ['node_id', 'timestamp']
            for field in required_fields:
                if field not in data:
                    abort(400, description=f"Missing required field: {field}")

            # Update node
            node_id = data['node_id']
            timestamp = data['timestamp']
            queue_sizes = data.get('queue_sizes', {})

            with self.node_lock:
                # Update in database
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()

                cursor.execute('''
                UPDATE nodes SET
                    last_seen = ?,
                    status = ?
                WHERE node_id = ?
                ''', (
                    timestamp,
                    'active',
                    node_id
                ))

                conn.commit()
                conn.close()

                # Update in-memory node list
                if node_id in self.nodes:
                    self.nodes[node_id]['last_seen'] = timestamp
                    self.nodes[node_id]['status'] = 'active'
                    self.nodes[node_id]['queue_sizes'] = queue_sizes

            return jsonify({'success': True})

        # Get nodes
        @app.route('/api/nodes', methods=['GET'])
        def get_nodes():
            with self.node_lock:
                return jsonify(list(self.nodes.values()))

        # Data submission endpoints
        @app.route('/api/data/packets', methods=['POST'])
        def submit_packets():
            data = request.json

            # Validate data
            if 'packets' not in data or not isinstance(data['packets'], list):
                abort(400, description="Invalid packet data")

            packets = data['packets']
            if not packets:
                return jsonify({'success': True, 'count': 0})

            # Store packets
            try:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()

                for packet in packets:
                    # Extract fields
                    node_id = packet.get('node_id', '')
                    timestamp = packet.get('timestamp', time.time())
                    src_ip = packet.get('src_ip', '')
                    dst_ip = packet.get('dst_ip', '')
                    src_port = packet.get('src_port')
                    dst_port = packet.get('dst_port')
                    protocol = packet.get('protocol', '')
                    length = packet.get('length', 0)
                    packet_type = packet.get('type', '')

                    # Prepare metadata
                    metadata = {k: v for k, v in packet.items() if k not in [
                        'node_id', 'timestamp', 'src_ip', 'dst_ip', 'src_port',
                        'dst_port', 'protocol', 'length', 'type'
                    ]}

                    # Insert packet
                    cursor.execute('''
                    INSERT INTO packets (
                        node_id, timestamp, src_ip, dst_ip, src_port, dst_port,
                        protocol, length, type, metadata
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ''', (
                        node_id,
                        timestamp,
                        src_ip,
                        dst_ip,
                        src_port,
                        dst_port,
                        protocol,
                        length,
                        packet_type,
                        json.dumps(metadata)
                    ))

                conn.commit()
                conn.close()

                logger.debug(f"Stored {len(packets)} packets")
                return jsonify({'success': True, 'count': len(packets)})

            except Exception as e:
                logger.error(f"Error storing packets: {e}")
                abort(500, description="Error storing packets")

        # Anomalies submission
        @app.route('/api/data/anomalies', methods=['POST'])
        def submit_anomalies():
            data = request.json

            # Validate data
            if 'anomalies' not in data or not isinstance(data['anomalies'], list):
                abort(400, description="Invalid anomaly data")

            anomalies = data['anomalies']
            if not anomalies:
                return jsonify({'success': True, 'count': 0})

            # Store anomalies
            try:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()

                for anomaly in anomalies:
                    # Extract fields
                    node_id = anomaly.get('node_id', '')
                    timestamp = anomaly.get('timestamp', time.time())
                    anomaly_type = anomaly.get('type', '')
                    subtype = anomaly.get('subtype', '')
                    src_ip = anomaly.get('src_ip', '')
                    dst_ip = anomaly.get('dst_ip', '')
                    description = anomaly.get('description', '')
                    severity = anomaly.get('severity', 'medium')

                    # Prepare metadata
                    metadata = {k: v for k, v in anomaly.items() if k not in [
                        'node_id', 'timestamp', 'type', 'subtype', 'src_ip',
                        'dst_ip', 'description', 'severity'
                    ]}

                    # Insert anomaly
                    cursor.execute('''
                    INSERT INTO anomalies (
                        node_id, timestamp, type, subtype, src_ip, dst_ip,
                        description, severity, metadata
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ''', (
                        node_id,
                        timestamp,
                        anomaly_type,
                        subtype,
                        src_ip,
                        dst_ip,
                        description,
                        severity,
                        json.dumps(metadata)
                    ))

                conn.commit()
                conn.close()

                logger.debug(f"Stored {len(anomalies)} anomalies")
                return jsonify({'success': True, 'count': len(anomalies)})

            except Exception as e:
                logger.error(f"Error storing anomalies: {e}")
                abort(500, description="Error storing anomalies")

        # Credentials submission
        @app.route('/api/data/credentials', methods=['POST'])
        def submit_credentials():
            data = request.json

            # Validate data
            if 'credentials' not in data or not isinstance(data['credentials'], list):
                abort(400, description="Invalid credential data")

            credentials = data['credentials']
            if not credentials:
                return jsonify({'success': True, 'count': 0})

            # Store credentials
            try:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()

                for credential in credentials:
                    # Extract fields
                    node_id = credential.get('node_id', '')
                    timestamp = credential.get('timestamp', time.time())
                    host = credential.get('host', '')
                    username = credential.get('username', '')
                    password = credential.get('password', '')
                    protocol = credential.get('protocol', '')
                    source = credential.get('source', '')

                    # Insert credential
                    cursor.execute('''
                    INSERT INTO credentials (
                        node_id, timestamp, host, username, password, protocol, source
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ''', (
                        node_id,
                        timestamp,
                        host,
                        username,
                        password,
                        protocol,
                        source
                    ))

                conn.commit()
                conn.close()

                logger.debug(f"Stored {len(credentials)} credentials")
                return jsonify({'success': True, 'count': len(credentials)})

            except Exception as e:
                logger.error(f"Error storing credentials: {e}")
                abort(500, description="Error storing credentials")

        # Sites submission
        @app.route('/api/data/sites', methods=['POST'])
        def submit_sites():
            data = request.json

            # Validate data
            if 'sites' not in data or not isinstance(data['sites'], list):
                abort(400, description="Invalid site data")

            sites = data['sites']
            if not sites:
                return jsonify({'success': True, 'count': 0})

            # Store sites
            try:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()

                for site in sites:
                    # Extract fields
                    node_id = site.get('node_id', '')
                    timestamp = site.get('timestamp', time.time())
                    src_ip = site.get('src_ip', '')
                    host = site.get('host', '')
                    url = site.get('url', '')
                    method = site.get('method', '')
                    status_code = site.get('status_code')

                    # Insert site
                    cursor.execute('''
                    INSERT INTO visited_sites (
                        node_id, timestamp, src_ip, host, url, method, status_code
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ''', (
                        node_id,
                        timestamp,
                        src_ip,
                        host,
                        url,
                        method,
                        status_code
                    ))

                conn.commit()
                conn.close()

                logger.debug(f"Stored {len(sites)} visited sites")
                return jsonify({'success': True, 'count': len(sites)})

            except Exception as e:
                logger.error(f"Error storing visited sites: {e}")
                abort(500, description="Error storing visited sites")

        # Data query endpoints
        @app.route('/api/data/packets', methods=['GET'])
        def get_packets():
            # Parse query parameters
            limit = request.args.get('limit', 100, type=int)
            offset = request.args.get('offset', 0, type=int)
            node_id = request.args.get('node_id')
            src_ip = request.args.get('src_ip')
            dst_ip = request.args.get('dst_ip')
            protocol = request.args.get('protocol')

            # Build query
            query = 'SELECT * FROM packets'
            params = []
            conditions = []

            if node_id:
                conditions.append('node_id = ?')
                params.append(node_id)

            if src_ip:
                conditions.append('src_ip = ?')
                params.append(src_ip)

            if dst_ip:
                conditions.append('dst_ip = ?')
                params.append(dst_ip)

            if protocol:
                conditions.append('protocol = ?')
                params.append(protocol)

            if conditions:
                query += ' WHERE ' + ' AND '.join(conditions)

            query += ' ORDER BY timestamp DESC LIMIT ? OFFSET ?'
            params.extend([limit, offset])

            # Execute query
            try:
                conn = sqlite3.connect(self.db_path)
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()

                cursor.execute(query, params)

                # Convert to list of dicts
                packets = []
                for row in cursor.fetchall():
                    packet = dict(row)

                    # Parse metadata
                    if packet['metadata']:
                        metadata = json.loads(packet['metadata'])
                        packet.update(metadata)
                        del packet['metadata']

                    packets.append(packet)

                conn.close()

                return jsonify(packets)

            except Exception as e:
                logger.error(f"Error querying packets: {e}")
                abort(500, description="Error querying packets")

        # Get anomalies
        @app.route('/api/data/anomalies', methods=['GET'])
        def get_anomalies():
            # Parse query parameters
            limit = request.args.get('limit', 100, type=int)
            offset = request.args.get('offset', 0, type=int)
            node_id = request.args.get('node_id')
            type = request.args.get('type')
            severity = request.args.get('severity')

            # Build query
            query = 'SELECT * FROM anomalies'
            params = []
            conditions = []

            if node_id:
                conditions.append('node_id = ?')
                params.append(node_id)

            if type:
                conditions.append('type = ?')
                params.append(type)

            if severity:
                conditions.append('severity = ?')
                params.append(severity)

            if conditions:
                query += ' WHERE ' + ' AND '.join(conditions)

            query += ' ORDER BY timestamp DESC LIMIT ? OFFSET ?'
            params.extend([limit, offset])

            # Execute query
            try:
                conn = sqlite3.connect(self.db_path)
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()

                cursor.execute(query, params)

                # Convert to list of dicts
                anomalies = []
                for row in cursor.fetchall():
                    anomaly = dict(row)

                    # Parse metadata
                    if anomaly['metadata']:
                        metadata = json.loads(anomaly['metadata'])
                        anomaly.update(metadata)
                        del anomaly['metadata']

                    anomalies.append(anomaly)

                conn.close()

                return jsonify(anomalies)

            except Exception as e:
                logger.error(f"Error querying anomalies: {e}")
                abort(500, description="Error querying anomalies")

    def _cleanup_loop(self) -> None:
        """
        Periodic cleanup of inactive nodes.
        """
        while self.running:
            try:
                self._cleanup_inactive_nodes()
                time.sleep(self.cleanup_interval)
            except Exception as e:
                logger.error(f"Error in cleanup loop: {e}")
                time.sleep(60)  # Wait a bit before retrying

    def _cleanup_inactive_nodes(self) -> None:
        """
        Mark nodes as inactive if they haven't sent a heartbeat recently.
        """
        try:
            with self.node_lock:
                # Get current time
                current_time = time.time()

                # Update in database
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()

                cursor.execute('''
                UPDATE nodes SET
                    status = ?
                WHERE last_seen < ? AND status = ?
                ''', (
                    'inactive',
                    current_time - self.node_timeout,
                    'active'
                ))

                inactive_count = cursor.rowcount

                conn.commit()
                conn.close()

                # Update in-memory node list
                for _, node in list(self.nodes.items()):
                    if node['status'] == 'active' and node['last_seen'] < current_time - self.node_timeout:
                        node['status'] = 'inactive'

                if inactive_count > 0:
                    logger.info(f"Marked {inactive_count} nodes as inactive")

        except Exception as e:
            logger.error(f"Error cleaning up inactive nodes: {e}")


class LoadBalancer:
    """
    Load balancer for distributed capture nodes.
    """

    def __init__(self, server: CentralServer):
        """
        Initialize load balancer.

        Args:
            server: Central server instance
        """
        self.server = server
        self.config = server.config.get('distributed', {}).get('load_balancer', {})

        # Load balancing settings
        self.enabled = self.config.get('enabled', True)
        self.algorithm = self.config.get('algorithm', 'round_robin')
        self.check_interval = self.config.get('check_interval', 60)  # seconds

        # Node assignments
        self.node_assignments = {}  # {target_ip: node_id}
        self.assignment_lock = threading.Lock()

        # Running state
        self.running = False
        self.balancer_thread = None

    def start(self) -> None:
        """
        Start load balancer.
        """
        if not self.enabled or self.running:
            return

        self.running = True
        self.balancer_thread = threading.Thread(
            target=self._balancer_loop,
            daemon=True
        )
        self.balancer_thread.start()

        logger.info("Started load balancer")

    def stop(self) -> None:
        """
        Stop load balancer.
        """
        self.running = False

        if self.balancer_thread:
            self.balancer_thread.join(timeout=1.0)
            self.balancer_thread = None

        logger.info("Stopped load balancer")

    def get_node_for_target(self, target_ip: str) -> Optional[str]:
        """
        Get the node ID assigned to a target IP.

        Args:
            target_ip: Target IP address

        Returns:
            Node ID or None if no node is assigned
        """
        with self.assignment_lock:
            return self.node_assignments.get(target_ip)

    def _balancer_loop(self) -> None:
        """
        Periodic load balancing.
        """
        while self.running:
            try:
                self._balance_nodes()
                time.sleep(self.check_interval)
            except Exception as e:
                logger.error(f"Error in load balancer loop: {e}")
                time.sleep(60)  # Wait a bit before retrying

    def _balance_nodes(self) -> None:
        """
        Balance load across nodes.
        """
        try:
            with self.server.node_lock, self.assignment_lock:
                # Get active capture nodes
                active_nodes = [
                    node for node in self.server.nodes.values()
                    if node['status'] == 'active' and node['node_type'] == 'capture'
                ]

                if not active_nodes:
                    logger.warning("No active capture nodes available for load balancing")
                    return

                # Get current targets
                targets = set(self.node_assignments.keys())

                # Get node loads
                node_loads = {}
                for node in active_nodes:
                    node_id = node['node_id']
                    queue_sizes = node.get('queue_sizes', {})

                    # Calculate load score (higher is more loaded)
                    packet_queue = queue_sizes.get('packet', 0)
                    anomaly_queue = queue_sizes.get('anomaly', 0)
                    credential_queue = queue_sizes.get('credential', 0)
                    site_queue = queue_sizes.get('site', 0)

                    load_score = packet_queue * 1.0 + anomaly_queue * 0.5 + credential_queue * 0.2 + site_queue * 0.3
                    node_loads[node_id] = load_score

                # Balance based on algorithm
                if self.algorithm == 'round_robin':
                    self._balance_round_robin(active_nodes, targets)
                elif self.algorithm == 'least_loaded':
                    self._balance_least_loaded(active_nodes, targets, node_loads)
                else:
                    logger.warning(f"Unknown load balancing algorithm: {self.algorithm}")

        except Exception as e:
            logger.error(f"Error balancing nodes: {e}")

    def _balance_round_robin(self, nodes: List[Dict[str, Any]], targets: Set[str]) -> None:
        """
        Balance using round-robin algorithm.

        Args:
            nodes: List of active nodes
            targets: Set of target IPs
        """
        # Assign targets to nodes in round-robin fashion
        node_ids = [node['node_id'] for node in nodes]

        for i, target in enumerate(targets):
            node_idx = i % len(node_ids)
            self.node_assignments[target] = node_ids[node_idx]

        logger.debug(f"Balanced {len(targets)} targets across {len(nodes)} nodes using round-robin")

    def _balance_least_loaded(self, nodes: List[Dict[str, Any]], targets: Set[str], node_loads: Dict[str, float]) -> None:
        """
        Balance using least-loaded algorithm.

        Args:
            nodes: List of active nodes
            targets: Set of target IPs
            node_loads: Dictionary mapping node IDs to load scores
        """
        # Sort nodes by load (least loaded first)
        sorted_nodes = sorted(nodes, key=lambda n: node_loads.get(n['node_id'], 0))
        node_ids = [node['node_id'] for node in sorted_nodes]

        # Assign targets to least loaded nodes
        for i, target in enumerate(targets):
            node_idx = i % len(node_ids)
            self.node_assignments[target] = node_ids[node_idx]

        logger.debug(f"Balanced {len(targets)} targets across {len(nodes)} nodes using least-loaded")
