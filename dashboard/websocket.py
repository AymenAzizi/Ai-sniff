"""
WebSocket module for real-time updates in the dashboard.
"""
import time
import logging
import threading
from typing import Dict, List, Optional, Set, Tuple, Any, Callable
from flask_socketio import SocketIO

logger = logging.getLogger('network_spy.dashboard')

class WebSocketManager:
    """
    WebSocket manager for real-time updates.
    """
    
    def __init__(self, socketio: SocketIO):
        """
        Initialize WebSocket manager.
        
        Args:
            socketio: SocketIO instance
        """
        self.socketio = socketio
        self.clients = set()
        self.lock = threading.Lock()
        
        # Set up event handlers
        self._setup_handlers()
    
    def _setup_handlers(self) -> None:
        """
        Set up SocketIO event handlers.
        """
        socketio = self.socketio
        
        @socketio.on('connect')
        def handle_connect():
            """
            Handle client connection.
            """
            client_id = request.sid
            with self.lock:
                self.clients.add(client_id)
            logger.info(f"Client connected: {client_id}")
        
        @socketio.on('disconnect')
        def handle_disconnect():
            """
            Handle client disconnection.
            """
            client_id = request.sid
            with self.lock:
                if client_id in self.clients:
                    self.clients.remove(client_id)
            logger.info(f"Client disconnected: {client_id}")
    
    def emit(self, event: str, data: Any, room: Optional[str] = None) -> None:
        """
        Emit event to clients.
        
        Args:
            event: Event name
            data: Event data
            room: Room to emit to (None for all clients)
        """
        try:
            self.socketio.emit(event, data, room=room)
        except Exception as e:
            logger.error(f"Error emitting event: {e}")
    
    def get_client_count(self) -> int:
        """
        Get number of connected clients.
        
        Returns:
            Number of connected clients
        """
        with self.lock:
            return len(self.clients)
    
    def start_heartbeat(self, interval: float = 10.0) -> None:
        """
        Start heartbeat thread.
        
        Args:
            interval: Heartbeat interval in seconds
        """
        def heartbeat_loop():
            """
            Heartbeat loop.
            """
            while True:
                try:
                    # Emit heartbeat event
                    self.emit('heartbeat', {
                        'timestamp': time.time(),
                        'clients': self.get_client_count()
                    })
                    
                    # Sleep for interval
                    time.sleep(interval)
                    
                except Exception as e:
                    logger.error(f"Error in heartbeat loop: {e}")
                    time.sleep(1.0)
        
        # Start heartbeat thread
        thread = threading.Thread(target=heartbeat_loop, daemon=True)
        thread.start()
        logger.info(f"Started heartbeat with interval {interval}s")
