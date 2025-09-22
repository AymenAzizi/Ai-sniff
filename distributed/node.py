"""
Distributed capture node module for high-traffic networks.
"""
import os
import time
import json
import uuid
import socket
import logging
import threading
import requests
from typing import Dict, List, Optional, Any, Callable
from queue import Queue, Empty

logger = logging.getLogger('network_spy.distributed.node')

class CaptureNode:
    """
    Distributed capture node for high-traffic networks.
    """

    def __init__(self, config: Dict[str, Any]):
        """
        Initialize capture node.

        Args:
            config: Configuration dictionary
        """
        self.config = config
        self.node_config = config.get('distributed', {}).get('node', {})

        # Node identification
        self.node_id = self.node_config.get('id', str(uuid.uuid4()))
        self.node_name = self.node_config.get('name', socket.gethostname())
        self.node_type = self.node_config.get('type', 'capture')

        # Central server connection
        self.server_url = self.node_config.get('server_url', 'http://localhost:8081')
        self.api_key = self.node_config.get('api_key', '')
        self.heartbeat_interval = self.node_config.get('heartbeat_interval', 30)  # seconds

        # Data queues
        self.packet_queue = Queue(maxsize=self.node_config.get('queue_size', 10000))
        self.anomaly_queue = Queue(maxsize=self.node_config.get('queue_size', 1000))
        self.credential_queue = Queue(maxsize=self.node_config.get('queue_size', 100))
        self.site_queue = Queue(maxsize=self.node_config.get('queue_size', 1000))

        # Batch processing
        self.batch_size = self.node_config.get('batch_size', 100)
        self.batch_timeout = self.node_config.get('batch_timeout', 5)  # seconds

        # Local storage for offline operation
        self.offline_storage_enabled = self.node_config.get('offline_storage', True)
        self.offline_storage_dir = self.node_config.get('offline_storage_dir', './offline_data')
        self.max_offline_files = self.node_config.get('max_offline_files', 100)

        # Ensure offline storage directory exists
        if self.offline_storage_enabled:
            os.makedirs(self.offline_storage_dir, exist_ok=True)

        # Threads
        self.running = False
        self.threads = []

        # Callbacks
        self.packet_callback = None
        self.anomaly_callback = None
        self.credential_callback = None
        self.site_callback = None

        # Register with central server
        self._register_node()

    def start(self) -> None:
        """
        Start capture node.
        """
        if self.running:
            return

        self.running = True

        # Start heartbeat thread
        heartbeat_thread = threading.Thread(
            target=self._heartbeat_loop,
            daemon=True
        )
        heartbeat_thread.start()
        self.threads.append(heartbeat_thread)

        # Start packet sender thread
        packet_thread = threading.Thread(
            target=self._packet_sender_loop,
            daemon=True
        )
        packet_thread.start()
        self.threads.append(packet_thread)

        # Start anomaly sender thread
        anomaly_thread = threading.Thread(
            target=self._anomaly_sender_loop,
            daemon=True
        )
        anomaly_thread.start()
        self.threads.append(anomaly_thread)

        # Start credential sender thread
        credential_thread = threading.Thread(
            target=self._credential_sender_loop,
            daemon=True
        )
        credential_thread.start()
        self.threads.append(credential_thread)

        # Start site sender thread
        site_thread = threading.Thread(
            target=self._site_sender_loop,
            daemon=True
        )
        site_thread.start()
        self.threads.append(site_thread)

        logger.info(f"Started capture node {self.node_id} ({self.node_name})")

    def stop(self) -> None:
        """
        Stop capture node.
        """
        self.running = False

        # Wait for threads to finish
        for thread in self.threads:
            thread.join(timeout=1.0)

        # Flush queues
        self._flush_queues()

        logger.info(f"Stopped capture node {self.node_id}")

    def add_packet(self, packet: Dict[str, Any]) -> None:
        """
        Add packet to queue.

        Args:
            packet: Packet information
        """
        try:
            # Add node information
            packet['node_id'] = self.node_id
            packet['node_name'] = self.node_name

            # Add to queue
            self.packet_queue.put(packet, block=False)

            # Call callback if registered
            if self.packet_callback:
                self.packet_callback(packet)
        except Exception as e:
            logger.error(f"Error adding packet to queue: {e}")

    def add_anomaly(self, anomaly: Dict[str, Any]) -> None:
        """
        Add anomaly to queue.

        Args:
            anomaly: Anomaly information
        """
        try:
            # Add node information
            anomaly['node_id'] = self.node_id
            anomaly['node_name'] = self.node_name

            # Add to queue
            self.anomaly_queue.put(anomaly, block=False)

            # Call callback if registered
            if self.anomaly_callback:
                self.anomaly_callback(anomaly)
        except Exception as e:
            logger.error(f"Error adding anomaly to queue: {e}")

    def add_credential(self, credential: Dict[str, Any]) -> None:
        """
        Add credential to queue.

        Args:
            credential: Credential information
        """
        try:
            # Add node information
            credential['node_id'] = self.node_id
            credential['node_name'] = self.node_name

            # Add to queue
            self.credential_queue.put(credential, block=False)

            # Call callback if registered
            if self.credential_callback:
                self.credential_callback(credential)
        except Exception as e:
            logger.error(f"Error adding credential to queue: {e}")

    def add_site(self, site: Dict[str, Any]) -> None:
        """
        Add visited site to queue.

        Args:
            site: Visited site information
        """
        try:
            # Add node information
            site['node_id'] = self.node_id
            site['node_name'] = self.node_name

            # Add to queue
            self.site_queue.put(site, block=False)

            # Call callback if registered
            if self.site_callback:
                self.site_callback(site)
        except Exception as e:
            logger.error(f"Error adding site to queue: {e}")

    def set_packet_callback(self, callback: Callable[[Dict[str, Any]], None]) -> None:
        """
        Set packet callback.

        Args:
            callback: Callback function
        """
        self.packet_callback = callback

    def set_anomaly_callback(self, callback: Callable[[Dict[str, Any]], None]) -> None:
        """
        Set anomaly callback.

        Args:
            callback: Callback function
        """
        self.anomaly_callback = callback

    def set_credential_callback(self, callback: Callable[[Dict[str, Any]], None]) -> None:
        """
        Set credential callback.

        Args:
            callback: Callback function
        """
        self.credential_callback = callback

    def set_site_callback(self, callback: Callable[[Dict[str, Any]], None]) -> None:
        """
        Set site callback.

        Args:
            callback: Callback function
        """
        self.site_callback = callback

    def _register_node(self) -> bool:
        """
        Register node with central server.

        Returns:
            True if successful, False otherwise
        """
        try:
            # Prepare registration data
            data = {
                'node_id': self.node_id,
                'node_name': self.node_name,
                'node_type': self.node_type,
                'api_key': self.api_key,
                'hostname': socket.gethostname(),
                'ip_address': socket.gethostbyname(socket.gethostname()),
                'timestamp': time.time()
            }

            # Send registration request
            response = requests.post(
                f"{self.server_url}/api/nodes/register",
                json=data,
                headers={'Content-Type': 'application/json'},
                timeout=5
            )

            if response.status_code == 200:
                logger.info(f"Registered node {self.node_id} with central server")
                return True
            else:
                logger.error(f"Failed to register node: {response.status_code} {response.text}")
                return False

        except Exception as e:
            logger.error(f"Error registering node: {e}")
            return False

    def _heartbeat_loop(self) -> None:
        """
        Send periodic heartbeats to central server.
        """
        while self.running:
            try:
                # Prepare heartbeat data
                data = {
                    'node_id': self.node_id,
                    'node_name': self.node_name,
                    'timestamp': time.time(),
                    'queue_sizes': {
                        'packet': self.packet_queue.qsize(),
                        'anomaly': self.anomaly_queue.qsize(),
                        'credential': self.credential_queue.qsize(),
                        'site': self.site_queue.qsize()
                    }
                }

                # Send heartbeat
                response = requests.post(
                    f"{self.server_url}/api/nodes/heartbeat",
                    json=data,
                    headers={'Content-Type': 'application/json', 'X-API-Key': self.api_key},
                    timeout=5
                )

                if response.status_code != 200:
                    logger.warning(f"Heartbeat failed: {response.status_code} {response.text}")

            except Exception as e:
                logger.warning(f"Error sending heartbeat: {e}")

            # Sleep until next heartbeat
            time.sleep(self.heartbeat_interval)

    def _packet_sender_loop(self) -> None:
        """
        Send packets to central server in batches.
        """
        while self.running:
            try:
                # Collect batch of packets
                packets = []
                start_time = time.time()

                while len(packets) < self.batch_size and time.time() - start_time < self.batch_timeout:
                    try:
                        packet = self.packet_queue.get(timeout=0.1)
                        packets.append(packet)
                        self.packet_queue.task_done()
                    except Empty:
                        break

                if not packets:
                    time.sleep(0.1)
                    continue

                # Send batch to server
                response = requests.post(
                    f"{self.server_url}/api/data/packets",
                    json={'packets': packets},
                    headers={'Content-Type': 'application/json', 'X-API-Key': self.api_key},
                    timeout=10
                )

                if response.status_code != 200:
                    logger.warning(f"Failed to send packets: {response.status_code} {response.text}")

                    # Store offline if enabled
                    if self.offline_storage_enabled:
                        self._store_offline('packets', packets)

                else:
                    logger.debug(f"Sent {len(packets)} packets to central server")

            except Exception as e:
                logger.error(f"Error in packet sender loop: {e}")
                time.sleep(1)

    def _anomaly_sender_loop(self) -> None:
        """
        Send anomalies to central server in batches.
        """
        while self.running:
            try:
                # Collect batch of anomalies
                anomalies = []
                start_time = time.time()

                while len(anomalies) < self.batch_size and time.time() - start_time < self.batch_timeout:
                    try:
                        anomaly = self.anomaly_queue.get(timeout=0.1)
                        anomalies.append(anomaly)
                        self.anomaly_queue.task_done()
                    except Empty:
                        break

                if not anomalies:
                    time.sleep(0.1)
                    continue

                # Send batch to server
                response = requests.post(
                    f"{self.server_url}/api/data/anomalies",
                    json={'anomalies': anomalies},
                    headers={'Content-Type': 'application/json', 'X-API-Key': self.api_key},
                    timeout=10
                )

                if response.status_code != 200:
                    logger.warning(f"Failed to send anomalies: {response.status_code} {response.text}")

                    # Store offline if enabled
                    if self.offline_storage_enabled:
                        self._store_offline('anomalies', anomalies)

                else:
                    logger.debug(f"Sent {len(anomalies)} anomalies to central server")

            except Exception as e:
                logger.error(f"Error in anomaly sender loop: {e}")
                time.sleep(1)

    def _credential_sender_loop(self) -> None:
        """
        Send credentials to central server in batches.
        """
        while self.running:
            try:
                # Collect batch of credentials
                credentials = []
                start_time = time.time()

                while len(credentials) < self.batch_size and time.time() - start_time < self.batch_timeout:
                    try:
                        credential = self.credential_queue.get(timeout=0.1)
                        credentials.append(credential)
                        self.credential_queue.task_done()
                    except Empty:
                        break

                if not credentials:
                    time.sleep(0.1)
                    continue

                # Send batch to server
                response = requests.post(
                    f"{self.server_url}/api/data/credentials",
                    json={'credentials': credentials},
                    headers={'Content-Type': 'application/json', 'X-API-Key': self.api_key},
                    timeout=10
                )

                if response.status_code != 200:
                    logger.warning(f"Failed to send credentials: {response.status_code} {response.text}")

                    # Store offline if enabled
                    if self.offline_storage_enabled:
                        self._store_offline('credentials', credentials)

                else:
                    logger.debug(f"Sent {len(credentials)} credentials to central server")

            except Exception as e:
                logger.error(f"Error in credential sender loop: {e}")
                time.sleep(1)

    def _site_sender_loop(self) -> None:
        """
        Send visited sites to central server in batches.
        """
        while self.running:
            try:
                # Collect batch of sites
                sites = []
                start_time = time.time()

                while len(sites) < self.batch_size and time.time() - start_time < self.batch_timeout:
                    try:
                        site = self.site_queue.get(timeout=0.1)
                        sites.append(site)
                        self.site_queue.task_done()
                    except Empty:
                        break

                if not sites:
                    time.sleep(0.1)
                    continue

                # Send batch to server
                response = requests.post(
                    f"{self.server_url}/api/data/sites",
                    json={'sites': sites},
                    headers={'Content-Type': 'application/json', 'X-API-Key': self.api_key},
                    timeout=10
                )

                if response.status_code != 200:
                    logger.warning(f"Failed to send sites: {response.status_code} {response.text}")

                    # Store offline if enabled
                    if self.offline_storage_enabled:
                        self._store_offline('sites', sites)

                else:
                    logger.debug(f"Sent {len(sites)} sites to central server")

            except Exception as e:
                logger.error(f"Error in site sender loop: {e}")
                time.sleep(1)

    def _store_offline(self, data_type: str, data: List[Dict[str, Any]]) -> None:
        """
        Store data offline for later transmission.

        Args:
            data_type: Type of data (packets, anomalies, etc.)
            data: List of data items
        """
        try:
            # Create filename with timestamp
            timestamp = int(time.time())
            filename = f"{data_type}_{timestamp}_{self.node_id}.json"
            filepath = os.path.join(self.offline_storage_dir, filename)

            # Write data to file
            with open(filepath, 'w') as f:
                json.dump(data, f)

            logger.debug(f"Stored {len(data)} {data_type} offline: {filename}")

            # Clean up old files if needed
            self._cleanup_offline_files(data_type)

        except Exception as e:
            logger.error(f"Error storing {data_type} offline: {e}")

    def _cleanup_offline_files(self, data_type: str) -> None:
        """
        Clean up old offline files.

        Args:
            data_type: Type of data (packets, anomalies, etc.)
        """
        try:
            # Get all offline files for this data type
            files = [f for f in os.listdir(self.offline_storage_dir)
                    if f.startswith(f"{data_type}_") and f.endswith(".json")]

            # Sort by timestamp (oldest first)
            files.sort()

            # Remove oldest files if we have too many
            if len(files) > self.max_offline_files:
                files_to_remove = files[:len(files) - self.max_offline_files]

                for file in files_to_remove:
                    os.remove(os.path.join(self.offline_storage_dir, file))

                logger.debug(f"Cleaned up {len(files_to_remove)} old {data_type} offline files")

        except Exception as e:
            logger.error(f"Error cleaning up offline files: {e}")

    def _flush_queues(self) -> None:
        """
        Flush all queues to offline storage.
        """
        if not self.offline_storage_enabled:
            return

        # Flush packet queue
        packets = []
        while not self.packet_queue.empty():
            try:
                packet = self.packet_queue.get(block=False)
                packets.append(packet)
                self.packet_queue.task_done()
            except Empty:
                break

        if packets:
            self._store_offline('packets', packets)
            logger.info(f"Flushed {len(packets)} packets to offline storage")

        # Flush anomaly queue
        anomalies = []
        while not self.anomaly_queue.empty():
            try:
                anomaly = self.anomaly_queue.get(block=False)
                anomalies.append(anomaly)
                self.anomaly_queue.task_done()
            except Empty:
                break

        if anomalies:
            self._store_offline('anomalies', anomalies)
            logger.info(f"Flushed {len(anomalies)} anomalies to offline storage")

        # Flush credential queue
        credentials = []
        while not self.credential_queue.empty():
            try:
                credential = self.credential_queue.get(block=False)
                credentials.append(credential)
                self.credential_queue.task_done()
            except Empty:
                break

        if credentials:
            self._store_offline('credentials', credentials)
            logger.info(f"Flushed {len(credentials)} credentials to offline storage")

        # Flush site queue
        sites = []
        while not self.site_queue.empty():
            try:
                site = self.site_queue.get(block=False)
                sites.append(site)
                self.site_queue.task_done()
            except Empty:
                break

        if sites:
            self._store_offline('sites', sites)
            logger.info(f"Flushed {len(sites)} sites to offline storage")
