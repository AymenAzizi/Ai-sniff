"""
Web dashboard application for the network sniffing tool.
"""
import os
import json
import time
import logging
import threading
from typing import Dict, List, Optional, Set, Tuple, Any
from flask import Flask, render_template, jsonify, request, Response
from flask_socketio import SocketIO

from utils.security import requires_auth
from utils.common import ensure_directory

logger = logging.getLogger('network_spy.dashboard')

class Dashboard:
    """
    Web dashboard for the network sniffing tool.
    """

    def __init__(self, config: Dict[str, Any]):
        """
        Initialize dashboard.

        Args:
            config: Configuration dictionary
        """
        self.config = config
        self.dashboard_config = config.get('dashboard', {})
        self.host = self.dashboard_config.get('host', '127.0.0.1')
        self.port = self.dashboard_config.get('port', 8080)
        self.debug = self.dashboard_config.get('debug', False)

        # Create Flask app
        self.app = Flask(__name__, static_folder='static')
        self.socketio = SocketIO(self.app, cors_allowed_origins='*')

        # Data storage
        self.hosts = {}
        self.traffic = []
        self.credentials = []
        self.dns_records = {}
        self.visited_sites = []
        self.traffic_stats = {
            'total_packets': 0,
            'total_bytes': 0,
            'packets_per_second': 0,
            'bytes_per_second': 0,
            'top_protocols': [],
            'top_ports': [],
            'top_talkers': [],
            'top_listeners': []
        }
        self.anomalies = []
        self.lock = threading.Lock()

        # Thread for stats emission
        self.stats_thread = None

        # Set up routes
        self._setup_routes()

        # Ensure extracted directory exists
        extract_dir = config.get('parser', {}).get('extract_dir', './extracted')
        ensure_directory(extract_dir)

    def _setup_routes(self) -> None:
        """
        Set up Flask routes.
        """
        app = self.app

        # Index route
        @app.route('/')
        @requires_auth(self.config)
        def index():
            # Pass data to template
            with self.lock:
                return render_template('index.html',
                                      hosts=self.hosts,
                                      traffic=self.traffic,
                                      visitedSites=self.visited_sites,
                                      credentials=self.credentials,
                                      dnsRecords=self.dns_records,
                                      config=self.config)

        # API routes
        @app.route('/api/hosts')
        @requires_auth(self.config)
        def api_hosts():
            with self.lock:
                return jsonify(self.hosts)

        @app.route('/api/traffic')
        @requires_auth(self.config)
        def api_traffic():
            limit = request.args.get('limit', 100, type=int)
            protocol = request.args.get('protocol')
            src_ip = request.args.get('src_ip')
            dst_ip = request.args.get('dst_ip')
            port = request.args.get('port')

            with self.lock:
                # Apply filters if specified
                filtered_traffic = self.traffic

                if protocol:
                    filtered_traffic = [p for p in filtered_traffic if p.get('protocol') == protocol]

                if src_ip:
                    filtered_traffic = [p for p in filtered_traffic if p.get('src_ip') == src_ip]

                if dst_ip:
                    filtered_traffic = [p for p in filtered_traffic if p.get('dst_ip') == dst_ip]

                if port:
                    port = int(port)
                    filtered_traffic = [p for p in filtered_traffic if
                                       p.get('src_port') == port or p.get('dst_port') == port]

                return jsonify(filtered_traffic[-limit:])

        @app.route('/api/credentials')
        @requires_auth(self.config)
        def api_credentials():
            with self.lock:
                return jsonify(self.credentials)

        @app.route('/api/dns')
        @requires_auth(self.config)
        def api_dns():
            with self.lock:
                return jsonify(self.dns_records)

        @app.route('/api/sites')
        @requires_auth(self.config)
        def api_sites():
            limit = request.args.get('limit', 100, type=int)
            with self.lock:
                return jsonify(self.visited_sites[-limit:])

        @app.route('/api/traffic/stats')
        @requires_auth(self.config)
        def api_traffic_stats():
            with self.lock:
                return jsonify(self.traffic_stats)

        @app.route('/api/anomalies')
        @requires_auth(self.config)
        def api_anomalies():
            limit = request.args.get('limit', 100, type=int)
            with self.lock:
                return jsonify(self.anomalies[-limit:])

        @app.route('/api/config')
        @requires_auth(self.config)
        def api_config():
            # Return safe config (without sensitive information)
            safe_config = {
                'network': self.config.get('network', {}),
                'mitm': {
                    'enabled': self.config.get('mitm', {}).get('enabled', True),
                    'interval': self.config.get('mitm', {}).get('interval', 2),
                    'targets_count': len(self.config.get('mitm', {}).get('targets', [])),
                    'exclude_count': len(self.config.get('mitm', {}).get('exclude', []))
                },
                'capture': {
                    'enabled': self.config.get('capture', {}).get('enabled', True),
                    'save_pcap': self.config.get('capture', {}).get('save_pcap', True),
                    'pcap_dir': self.config.get('capture', {}).get('pcap_dir', './pcaps'),
                    'bpf_filter': self.config.get('capture', {}).get('bpf_filter', '')
                },
                'parser': {
                    'http': self.config.get('parser', {}).get('http', True),
                    'dns': self.config.get('parser', {}).get('dns', True),
                    'tls': self.config.get('parser', {}).get('tls', True),
                    'credentials': self.config.get('parser', {}).get('credentials', True)
                },
                'dashboard': {
                    'host': self.host,
                    'port': self.port,
                    'auth_enabled': self.config.get('dashboard', {}).get('auth', {}).get('enabled', False)
                }
            }
            return jsonify(safe_config)

        # New API endpoints for interactive features
        @app.route('/api/scan', methods=['POST'])
        @requires_auth(self.config)
        def api_scan():
            try:
                # Try to get JSON data, fall back to form data
                if request.is_json:
                    data = request.json
                else:
                    data = request.form

                target_subnet = data.get('target_subnet')
                scan_timeout = float(data.get('scan_timeout', 2.0))
                scan_ports = data.get('scan_ports', False)

                if not target_subnet:
                    return jsonify({'success': False, 'message': 'Target subnet is required'})

                # Get scanner from main application
                scanner = None
                network_map = None
                for component_name, component in self.app.config.get('components', {}).items():
                    if component_name == 'scanner':
                        scanner = component
                    elif component_name == 'network_map':
                        network_map = component

                if not scanner:
                    return jsonify({'success': False, 'message': 'Scanner not available'})

                # Perform scan
                hosts = scanner.scan(target_subnet)

                # Format results
                result_hosts = []
                for ip, mac in hosts.items():
                    # Get hostname
                    hostname = ""
                    if network_map:
                        try:
                            hostname = network_map.resolve_hostname(ip)
                        except Exception as e:
                            logger.debug(f"Error resolving hostname for {ip}: {e}")

                    # Get vendor
                    vendor = ""
                    if network_map:
                        try:
                            vendor = network_map.get_vendor_from_mac(mac)
                        except Exception as e:
                            logger.debug(f"Error getting vendor for {mac}: {e}")

                    # Create host entry
                    host_entry = {
                        'ip': ip,
                        'mac': mac,
                        'name': hostname,
                        'vendor': vendor,
                        'open_ports': []
                    }

                    # Scan ports if requested
                    if scan_ports and network_map:
                        try:
                            logger.info(f"Scanning ports for {ip}")
                            open_ports = network_map.scan_ports(ip)
                            host_entry['open_ports'] = open_ports
                            logger.info(f"Found {len(open_ports)} open ports on {ip}")
                        except Exception as e:
                            logger.error(f"Error scanning ports for {ip}: {e}")

                    result_hosts.append(host_entry)

                # Update network map if available
                if network_map:
                    network_map.scan()

                # Emit update to clients
                self.socketio.emit('scan_update', {'hosts': result_hosts})

                return jsonify({
                    'success': True,
                    'hosts': result_hosts,
                    'count': len(result_hosts),
                    'subnet': target_subnet
                })

            except Exception as e:
                logger.error(f"Error during scan: {e}")
                return jsonify({'success': False, 'message': str(e)})

        @app.route('/api/mitm', methods=['POST'])
        @requires_auth(self.config)
        def api_mitm():
            try:
                # Try to get JSON data, fall back to form data
                if request.is_json:
                    data = request.json
                else:
                    data = request.form

                target_ip = data.get('target_ip')
                gateway_ip = data.get('gateway_ip')
                enable_mitm = data.get('enable_mitm', False)

                if not target_ip:
                    return jsonify({'success': False, 'message': 'Target IP is required'})

                if not gateway_ip:
                    return jsonify({'success': False, 'message': 'Gateway IP is required'})

                # Get poisoner from main application
                poisoner = None
                for component_name, component in self.app.config.get('components', {}).items():
                    if component_name == 'poisoner':
                        poisoner = component

                if not poisoner:
                    return jsonify({'success': False, 'message': 'MITM module not available'})

                # Get scanner to find MAC addresses
                scanner = None
                for component_name, component in self.app.config.get('components', {}).items():
                    if component_name == 'scanner':
                        scanner = component

                if not scanner:
                    return jsonify({'success': False, 'message': 'Scanner not available'})

                # Get MAC addresses
                target_hosts = scanner.scan(target_ip + '/32')
                gateway_hosts = scanner.scan(gateway_ip + '/32')

                target_mac = target_hosts.get(target_ip)
                gateway_mac = gateway_hosts.get(gateway_ip)

                if not target_mac:
                    return jsonify({'success': False, 'message': f'Could not find MAC address for {target_ip}'})

                if not gateway_mac:
                    return jsonify({'success': False, 'message': f'Could not find MAC address for {gateway_ip}'})

                # Set gateway
                poisoner.set_gateway(gateway_ip, gateway_mac)

                # Add target
                poisoner.add_target(target_ip, target_mac)

                # Start poisoning if enabled
                if enable_mitm:
                    poisoner.start()

                    # Emit update to clients
                    self.socketio.emit('mitm_update', {
                        'running': True,
                        'message': f'MITM attack running on {target_ip}'
                    })

                return jsonify({
                    'success': True,
                    'target_ip': target_ip,
                    'target_mac': target_mac,
                    'gateway_ip': gateway_ip,
                    'gateway_mac': gateway_mac,
                    'mitm_enabled': enable_mitm
                })

            except Exception as e:
                logger.error(f"Error during MITM setup: {e}")
                return jsonify({'success': False, 'message': str(e)})

        @app.route('/api/mitm/stop', methods=['POST'])
        @requires_auth(self.config)
        def api_mitm_stop():
            try:
                # Get poisoner from main application
                poisoner = None
                for component_name, component in self.app.config.get('components', {}).items():
                    if component_name == 'poisoner':
                        poisoner = component

                if not poisoner:
                    return jsonify({'success': False, 'message': 'MITM module not available'})

                # Stop poisoning
                poisoner.stop()

                # Get restorer
                restorer = None
                for component_name, component in self.app.config.get('components', {}).items():
                    if component_name == 'restorer':
                        restorer = component

                # Restore ARP tables if restorer is available
                if restorer and poisoner.gateway_ip and poisoner.gateway_mac:
                    with poisoner.lock:
                        targets = poisoner.targets.copy()

                    restorer.restore_multiple(
                        targets,
                        poisoner.gateway_ip,
                        poisoner.gateway_mac
                    )

                # Emit update to clients
                self.socketio.emit('mitm_update', {
                    'running': False,
                    'message': 'MITM attack stopped'
                })

                return jsonify({'success': True})

            except Exception as e:
                logger.error(f"Error stopping MITM: {e}")
                return jsonify({'success': False, 'message': str(e)})

        @app.route('/api/capture', methods=['POST'])
        @requires_auth(self.config)
        def api_capture():
            try:
                # Try to get JSON data, fall back to form data
                if request.is_json:
                    data = request.json
                else:
                    data = request.form

                bpf_filter = data.get('bpf_filter', '')
                capture_timeout = int(data.get('capture_timeout', 60))
                save_pcap = data.get('save_pcap', True)

                # Get sniffer from main application
                sniffer = None
                pcap_writer = None
                for component_name, component in self.app.config.get('components', {}).items():
                    if component_name == 'sniffer':
                        sniffer = component
                    elif component_name == 'pcap_writer':
                        pcap_writer = component

                if not sniffer:
                    return jsonify({'success': False, 'message': 'Packet sniffer not available'})

                # Set BPF filter
                if bpf_filter:
                    sniffer.set_bpf_filter(bpf_filter)

                # Start PCAP writer if enabled
                if save_pcap and pcap_writer:
                    pcap_writer.start()

                # Start sniffer
                sniffer.start()

                # Emit update to clients
                self.socketio.emit('capture_update', {
                    'running': True,
                    'message': f'Packet capture running with filter: {bpf_filter or "none"}'
                })

                return jsonify({
                    'success': True,
                    'bpf_filter': bpf_filter,
                    'save_pcap': save_pcap
                })

            except Exception as e:
                logger.error(f"Error starting packet capture: {e}")
                return jsonify({'success': False, 'message': str(e)})

        @app.route('/api/capture/stop', methods=['POST'])
        @requires_auth(self.config)
        def api_capture_stop():
            try:
                # Get sniffer from main application
                sniffer = None
                pcap_writer = None
                for component_name, component in self.app.config.get('components', {}).items():
                    if component_name == 'sniffer':
                        sniffer = component
                    elif component_name == 'pcap_writer':
                        pcap_writer = component

                if not sniffer:
                    return jsonify({'success': False, 'message': 'Packet sniffer not available'})

                # Stop sniffer
                sniffer.stop()

                # Stop PCAP writer
                if pcap_writer:
                    pcap_writer.stop()

                # Emit update to clients
                self.socketio.emit('capture_update', {
                    'running': False,
                    'message': 'Packet capture stopped'
                })

                return jsonify({'success': True})

            except Exception as e:
                logger.error(f"Error stopping packet capture: {e}")
                return jsonify({'success': False, 'message': str(e)})

        @app.route('/api/nmap', methods=['POST'])
        @requires_auth(self.config)
        def api_nmap():
            try:
                # Try to get JSON data, fall back to form data
                if request.is_json:
                    data = request.json
                else:
                    data = request.form

                target = data.get('target')
                options = data.get('options', '-sn')

                if not target:
                    return jsonify({'success': False, 'message': 'Target is required'})

                # Validate options for security
                allowed_options = ['-sn', '-sS', '-sV', '-A', '-O']
                if options not in allowed_options:
                    return jsonify({'success': False, 'message': 'Invalid nmap options'})

                # Run nmap command
                import subprocess
                cmd = ['nmap', options, target]
                process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                stdout, stderr = process.communicate()

                if process.returncode != 0:
                    return jsonify({
                        'success': False,
                        'message': f'Nmap error: {stderr.decode("utf-8")}'
                    })

                return jsonify({
                    'success': True,
                    'output': stdout.decode('utf-8'),
                    'target': target,
                    'options': options
                })

            except Exception as e:
                logger.error(f"Error running nmap: {e}")
                return jsonify({'success': False, 'message': str(e)})

        @app.route('/api/packet/<int:packet_id>', methods=['GET'])
        @requires_auth(self.config)
        def api_packet_details(packet_id):
            try:
                # Find packet by ID
                with self.lock:
                    for packet in self.traffic:
                        if packet.get('id') == packet_id:
                            return jsonify({
                                'success': True,
                                'packet': packet
                            })

                # If packet not found by ID, try to find by index
                with self.lock:
                    if 0 <= packet_id < len(self.traffic):
                        return jsonify({
                            'success': True,
                            'packet': self.traffic[packet_id]
                        })

                return jsonify({
                    'success': False,
                    'message': f'Packet with ID {packet_id} not found'
                })

            except Exception as e:
                logger.error(f"Error getting packet details: {e}")
                return jsonify({'success': False, 'message': str(e)})

        @app.route('/api/capture/filter', methods=['POST'])
        @requires_auth(self.config)
        def api_capture_filter():
            try:
                # Try to get JSON data, fall back to form data
                if request.is_json:
                    data = request.json
                else:
                    data = request.form

                bpf_filter = data.get('bpf_filter', '')

                # Get sniffer from main application
                sniffer = None
                for component_name, component in self.app.config.get('components', {}).items():
                    if component_name == 'sniffer':
                        sniffer = component

                if not sniffer:
                    return jsonify({'success': False, 'message': 'Packet sniffer not available'})

                # Set BPF filter
                if bpf_filter:
                    sniffer.set_bpf_filter(bpf_filter)
                    return jsonify({
                        'success': True,
                        'message': f'Filter applied: {bpf_filter}'
                    })
                else:
                    return jsonify({
                        'success': False,
                        'message': 'No filter specified'
                    })

            except Exception as e:
                logger.error(f"Error setting capture filter: {e}")
                return jsonify({'success': False, 'message': str(e)})

    def calculate_traffic_stats(self) -> dict:
        """
        Calculate traffic statistics.

        Returns:
            Dictionary with traffic statistics
        """
        with self.lock:
            # Protocol distribution
            protocols = {
                'http': 0,
                'dns': 0,
                'tls': 0,
                'other': 0
            }

            # Top talkers
            ip_counts = {}

            # Traffic over time (last 10 minutes)
            now = time.time()
            traffic_over_time = []

            for i in range(10):
                start_time = now - (i + 1) * 60
                end_time = now - i * 60
                time_label = time.strftime('%H:%M', time.localtime(end_time))

                traffic_over_time.append({
                    'time': time_label,
                    'count': 0
                })

            # Process traffic
            for packet in self.traffic:
                # Protocol distribution
                if packet.get('type') == 'http_request':
                    protocols['http'] += 1
                elif packet.get('type') == 'dns_query':
                    protocols['dns'] += 1
                elif packet.get('type') == 'tls_handshake':
                    protocols['tls'] += 1
                else:
                    protocols['other'] += 1

                # Top talkers
                src_ip = packet.get('src_ip')
                if src_ip:
                    ip_counts[src_ip] = ip_counts.get(src_ip, 0) + 1

                # Traffic over time
                timestamp = packet.get('timestamp')
                if timestamp:
                    for i in range(10):
                        start_time = now - (i + 1) * 60
                        end_time = now - i * 60

                        if start_time <= timestamp < end_time:
                            traffic_over_time[i]['count'] += 1
                            break

            # Sort top talkers
            top_talkers = []
            for ip, count in sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:5]:
                top_talkers.append({
                    'ip': ip,
                    'count': count
                })

            return {
                'protocols': protocols,
                'top_talkers': top_talkers,
                'traffic_over_time': list(reversed(traffic_over_time))
            }

    def emit_traffic_stats(self) -> None:
        """
        Calculate and emit traffic statistics.
        """
        stats = self.calculate_traffic_stats()
        self.socketio.emit('traffic_stats_update', stats)

    def _stats_emission_loop(self) -> None:
        """
        Loop for emitting traffic statistics.
        """
        while True:
            try:
                self.emit_traffic_stats()
            except Exception as e:
                logger.error(f"Error emitting traffic stats: {e}")

            # Sleep for 10 seconds
            time.sleep(10)

    def start(self) -> None:
        """
        Start dashboard.
        """
        # Start stats emission thread
        self.stats_thread = threading.Thread(
            target=self._stats_emission_loop,
            daemon=True
        )
        self.stats_thread.start()

        # Check if SSL is enabled
        ssl_enabled = self.dashboard_config.get('ssl', {}).get('enabled', False)
        ssl_context = None

        if ssl_enabled:
            from utils.security import ensure_ssl_cert

            # Get certificate directory
            cert_dir = self.dashboard_config.get('ssl', {}).get('cert_dir', './certs')

            # Ensure SSL certificate exists
            cert_file, key_file = ensure_ssl_cert(cert_dir)

            if cert_file and key_file:
                ssl_context = (cert_file, key_file)
                logger.info(f"Using SSL certificate: {cert_file}")
                logger.info(f"Starting dashboard on https://{self.host}:{self.port}")
            else:
                logger.warning("Failed to generate SSL certificate, falling back to HTTP")
                logger.info(f"Starting dashboard on http://{self.host}:{self.port}")
        else:
            logger.info(f"Starting dashboard on http://{self.host}:{self.port}")

        # Start Flask app
        self.socketio.run(
            self.app,
            host=self.host,
            port=self.port,
            debug=self.debug,
            ssl_context=ssl_context
        )

    def update_hosts(self, hosts: Dict[str, Dict[str, Any]]) -> None:
        """
        Update host information.

        Args:
            hosts: Dictionary mapping IP addresses to host information
        """
        with self.lock:
            self.hosts = hosts

        # Emit update to clients
        self.socketio.emit('hosts_update', hosts)

    def add_traffic(self, traffic_item: Dict[str, Any]) -> None:
        """
        Add traffic item.

        Args:
            traffic_item: Traffic item to add
        """
        with self.lock:
            self.traffic.append(traffic_item)

            # Limit traffic history
            max_items = 1000
            if len(self.traffic) > max_items:
                self.traffic = self.traffic[-max_items:]

        # Emit update to clients
        self.socketio.emit('traffic_update', traffic_item)

    def add_credential(self, credential: Dict[str, Any]) -> None:
        """
        Add credential.

        Args:
            credential: Credential to add
        """
        with self.lock:
            # Check if credential already exists
            for existing in self.credentials:
                if (existing.get('type') == credential.get('type') and
                    existing.get('username') == credential.get('username') and
                    existing.get('password') == credential.get('password')):
                    return

            # Add timestamp
            credential['timestamp'] = time.time()

            # Add credential
            self.credentials.append(credential)

        # Emit update to clients
        self.socketio.emit('credential_update', credential)

    def update_dns_records(self, dns_records: Dict[str, List[str]]) -> None:
        """
        Update DNS records.

        Args:
            dns_records: Dictionary mapping domains to lists of IPs
        """
        with self.lock:
            self.dns_records = dns_records

        # Emit update to clients
        self.socketio.emit('dns_update', dns_records)

    def add_visited_site(self, site: Dict[str, Any]) -> None:
        """
        Add visited site.

        Args:
            site: Site information to add
        """
        with self.lock:
            # Check if site already exists
            for existing in self.visited_sites:
                if existing.get('url') == site.get('url'):
                    # Update existing site
                    existing['timestamp'] = site.get('timestamp', time.time())
                    existing['count'] = existing.get('count', 1) + 1

                    # Emit update to clients
                    self.socketio.emit('site_update', existing)
                    return

            # Add timestamp and count
            if 'timestamp' not in site:
                site['timestamp'] = time.time()
            site['count'] = 1

            # Add site
            self.visited_sites.append(site)

            # Limit sites history
            max_items = 1000
            if len(self.visited_sites) > max_items:
                self.visited_sites = self.visited_sites[-max_items:]

        # Emit update to clients
        self.socketio.emit('site_update', site)

    def update_traffic_stats(self, stats: Dict[str, Any]) -> None:
        """
        Update traffic statistics.

        Args:
            stats: Traffic statistics
        """
        with self.lock:
            self.traffic_stats = stats

        # Emit update to clients
        self.socketio.emit('traffic_stats_update', stats)

    def update_anomalies(self, anomalies: List[Dict[str, Any]]) -> None:
        """
        Update traffic anomalies.

        Args:
            anomalies: List of anomalies
        """
        with self.lock:
            # Add new anomalies
            for anomaly in anomalies:
                self.anomalies.append(anomaly)

            # Limit anomalies history
            max_items = 100
            if len(self.anomalies) > max_items:
                self.anomalies = self.anomalies[-max_items:]

        # Emit update to clients
        self.socketio.emit('anomaly_update', anomalies)
