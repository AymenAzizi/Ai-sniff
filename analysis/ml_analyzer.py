"""
Machine learning-based traffic analyzer for advanced anomaly detection.
"""
import time
import logging
import threading
import numpy as np
import pickle
import os
from collections import deque
from typing import Dict, List, Optional, Set, Tuple, Any, Deque
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from analysis.base import MLAnalyzerBase

logger = logging.getLogger('network_spy.analysis.ml')

class MLAnalyzer(MLAnalyzerBase):
    """
    Machine learning-based traffic analyzer for advanced anomaly detection.
    """

    def __init__(self, config: Dict[str, Any]):
        """
        Initialize ML analyzer.

        Args:
            config: Configuration dictionary
        """
        super().__init__(config)
        self.ml_config = config.get('analysis', {}).get('ml', {})
        self.lock = threading.Lock()
        self.running = False
        self.analysis_thread = None

        # Feature extraction settings
        self.window_size = self.ml_config.get('window_size', 60)  # 1 minute window
        self.min_samples = self.ml_config.get('min_samples', 100)  # Minimum samples for training

        # Data storage
        self.packet_history = deque(maxlen=10000)  # Store recent packets
        self.feature_history = deque(maxlen=1000)  # Store extracted features
        self.anomaly_history = deque(maxlen=100)   # Store detected anomalies

        # ML models
        self.models = {}
        self.scalers = {}
        self.model_dir = self.ml_config.get('model_dir', './models')

        # Ensure model directory exists
        os.makedirs(self.model_dir, exist_ok=True)

        # Load existing models if available
        self._load_models()

        # Initialize empty analyzers
        self.protocol_analyzers = {}
        self.entity_tracker = None

        # We'll initialize these later to avoid circular imports

    def start(self) -> None:
        """
        Start ML analyzer.
        """
        if self.running:
            return

        self.running = True
        self.analysis_thread = threading.Thread(
            target=self._analysis_loop,
            daemon=True
        )
        self.analysis_thread.start()
        logger.info("Started ML-based traffic analysis")

    def stop(self) -> None:
        """
        Stop ML analyzer.
        """
        self.running = False
        if self.analysis_thread:
            self.analysis_thread.join(timeout=1.0)
            self.analysis_thread = None

        # Save models
        self._save_models()

        logger.info("Stopped ML-based traffic analysis")

    def analyze_packet(self, packet: Dict[str, Any]) -> None:
        """
        Analyze a packet.

        Args:
            packet: Packet information
        """
        self.add_packet(packet)

    def add_packet(self, packet: Dict[str, Any]) -> None:
        """
        Add packet to analysis queue.

        Args:
            packet: Packet information
        """
        with self.lock:
            # Add timestamp if not present
            if 'timestamp' not in packet:
                packet['timestamp'] = time.time()

            # Add to packet history
            self.packet_history.append(packet)

            # Process with protocol-specific analyzer
            protocol = self._determine_protocol(packet)
            if protocol in self.protocol_analyzers:
                self.protocol_analyzers[protocol].analyze_packet(packet)

            # Update entity behavior
            if self.entity_tracker:
                self.entity_tracker.analyze_packet(packet)

    def _determine_protocol(self, packet: Dict[str, Any]) -> str:
        """
        Determine the protocol of a packet.

        Args:
            packet: Packet information

        Returns:
            Protocol name
        """
        if packet.get('type') == 'http_request' or packet.get('type') == 'http_response':
            return 'http'
        elif packet.get('type') == 'dns_query' or packet.get('type') == 'dns_response':
            return 'dns'
        elif packet.get('type') == 'tls_handshake' or packet.get('type') == 'tls_application_data':
            return 'tls'
        elif packet.get('protocol') == 'TCP':
            return 'tcp'
        elif packet.get('protocol') == 'UDP':
            return 'udp'
        else:
            return 'other'

    def _analysis_loop(self) -> None:
        """
        Main analysis loop.
        """
        while self.running:
            try:
                # Extract features from recent packets
                features = self._extract_features()

                if features:
                    # Add to feature history
                    with self.lock:
                        self.feature_history.append(features)

                    # Detect anomalies
                    anomalies = self._detect_anomalies(features)

                    if anomalies:
                        logger.info(f"Detected {len(anomalies)} anomalies")

                        # Add to anomaly history
                        with self.lock:
                            for anomaly in anomalies:
                                self.anomaly_history.append(anomaly)

                # Train/update models periodically
                if len(self.feature_history) >= self.min_samples:
                    self._train_models()

            except Exception as e:
                logger.error(f"Error in ML analysis loop: {e}")

            # Sleep for a short time
            time.sleep(5)

    def _extract_features(self) -> Optional[Dict[str, float]]:
        """
        Extract features from recent packets.

        Returns:
            Dictionary of features or None if not enough data
        """
        with self.lock:
            # Get packets in the current window
            current_time = time.time()
            window_start = current_time - self.window_size

            window_packets = [p for p in self.packet_history
                             if p.get('timestamp', 0) >= window_start]

            if len(window_packets) < 10:  # Need at least 10 packets for meaningful features
                return None

            # Basic traffic features
            packet_count = len(window_packets)
            byte_count = sum(p.get('length', 0) for p in window_packets)

            # Protocol distribution
            protocols = {}
            for p in window_packets:
                proto = self._determine_protocol(p)
                protocols[proto] = protocols.get(proto, 0) + 1

            # Port distribution
            src_ports = {}
            dst_ports = {}
            for p in window_packets:
                src_port = p.get('src_port')
                dst_port = p.get('dst_port')

                if src_port:
                    src_ports[src_port] = src_ports.get(src_port, 0) + 1
                if dst_port:
                    dst_ports[dst_port] = dst_ports.get(dst_port, 0) + 1

            # IP distribution
            src_ips = {}
            dst_ips = {}
            for p in window_packets:
                src_ip = p.get('src_ip')
                dst_ip = p.get('dst_ip')

                if src_ip:
                    src_ips[src_ip] = src_ips.get(src_ip, 0) + 1
                if dst_ip:
                    dst_ips[dst_ip] = dst_ips.get(dst_ip, 0) + 1

            # Calculate features
            features = {
                'timestamp': current_time,
                'packet_rate': packet_count / self.window_size,
                'byte_rate': byte_count / self.window_size,
                'avg_packet_size': byte_count / packet_count if packet_count > 0 else 0,
                'unique_src_ips': len(src_ips),
                'unique_dst_ips': len(dst_ips),
                'unique_src_ports': len(src_ports),
                'unique_dst_ports': len(dst_ports),
                'max_src_ip_freq': max(src_ips.values()) if src_ips else 0,
                'max_dst_ip_freq': max(dst_ips.values()) if dst_ips else 0,
                'max_src_port_freq': max(src_ports.values()) if src_ports else 0,
                'max_dst_port_freq': max(dst_ports.values()) if dst_ports else 0,
            }

            # Add protocol features
            for proto in ['http', 'dns', 'tls', 'tcp', 'udp', 'other']:
                features[f'{proto}_ratio'] = protocols.get(proto, 0) / packet_count if packet_count > 0 else 0

            return features

    def _detect_anomalies(self, features: Dict[str, float]) -> List[Dict[str, Any]]:
        """
        Detect anomalies in the current features.

        Args:
            features: Current feature vector

        Returns:
            List of detected anomalies
        """
        anomalies = []

        # Skip if no models are available
        if not self.models:
            return anomalies

        # Prepare feature vector (exclude timestamp)
        feature_names = [k for k in features.keys() if k != 'timestamp']
        X = np.array([features[k] for k in feature_names]).reshape(1, -1)

        # Scale features
        if 'main' in self.scalers:
            X_scaled = self.scalers['main'].transform(X)
        else:
            return anomalies

        # Detect anomalies with Isolation Forest
        if 'isolation_forest' in self.models:
            model = self.models['isolation_forest']
            score = model.score_samples(X_scaled)[0]

            # Lower score means more anomalous
            threshold = self.ml_config.get('anomaly_threshold', -0.5)

            if score < threshold:
                anomaly = {
                    'timestamp': features['timestamp'],
                    'type': 'ml_anomaly',
                    'model': 'isolation_forest',
                    'score': score,
                    'threshold': threshold,
                    'features': features,
                    'description': f"ML anomaly detected (score: {score:.4f})"
                }
                anomalies.append(anomaly)

        return anomalies

    def _train_models(self) -> None:
        """
        Train or update ML models.
        """
        with self.lock:
            # Skip if not enough data
            if len(self.feature_history) < self.min_samples:
                return

            logger.info(f"Training ML models with {len(self.feature_history)} samples")

            # Prepare training data
            feature_names = [k for k in self.feature_history[0].keys() if k != 'timestamp']
            X = np.array([[f[k] for k in feature_names] for f in self.feature_history])

            # Scale features
            scaler = StandardScaler()
            X_scaled = scaler.fit_transform(X)
            self.scalers['main'] = scaler

            # Train Isolation Forest
            model = IsolationForest(
                n_estimators=100,
                max_samples='auto',
                contamination=0.05,  # Expect 5% anomalies
                random_state=42
            )
            model.fit(X_scaled)
            self.models['isolation_forest'] = model

            logger.info("ML models trained successfully")

    def _save_models(self) -> None:
        """
        Save ML models to disk.
        """
        try:
            # Save models
            for name, model in self.models.items():
                model_path = os.path.join(self.model_dir, f"{name}.pkl")
                with open(model_path, 'wb') as f:
                    pickle.dump(model, f)

            # Save scalers
            for name, scaler in self.scalers.items():
                scaler_path = os.path.join(self.model_dir, f"{name}_scaler.pkl")
                with open(scaler_path, 'wb') as f:
                    pickle.dump(scaler, f)

            logger.info("ML models saved successfully")
        except Exception as e:
            logger.error(f"Error saving ML models: {e}")

    def _load_models(self) -> None:
        """
        Load ML models from disk.
        """
        try:
            # Load models
            for model_name in ['isolation_forest']:
                model_path = os.path.join(self.model_dir, f"{model_name}.pkl")
                if os.path.exists(model_path):
                    with open(model_path, 'rb') as f:
                        self.models[model_name] = pickle.load(f)

            # Load scalers
            for scaler_name in ['main']:
                scaler_path = os.path.join(self.model_dir, f"{scaler_name}_scaler.pkl")
                if os.path.exists(scaler_path):
                    with open(scaler_path, 'rb') as f:
                        self.scalers[scaler_name] = pickle.load(f)

            if self.models:
                logger.info(f"Loaded {len(self.models)} ML models from disk")
        except Exception as e:
            logger.error(f"Error loading ML models: {e}")

    def get_anomalies(self) -> List[Dict[str, Any]]:
        """
        Get detected anomalies.

        Returns:
            List of anomalies
        """
        with self.lock:
            return list(self.anomaly_history)

    def clear_anomalies(self) -> None:
        """
        Clear anomaly history.
        """
        with self.lock:
            self.anomaly_history.clear()
