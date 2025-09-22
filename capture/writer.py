"""
PCAP writer module for saving captured packets.
"""
import os
import time
import logging
import threading
from typing import Dict, List, Optional, Set, Tuple, Any
from datetime import datetime
from scapy.all import Packet, wrpcap
from queue import Queue

from utils.common import ensure_directory

logger = logging.getLogger('network_spy.capture')

class PCAPWriter:
    """
    PCAP writer for saving captured packets.
    """
    
    def __init__(self, output_dir: str, rotate_interval: int = 3600, max_files: int = 24):
        """
        Initialize PCAP writer.
        
        Args:
            output_dir: Output directory for PCAP files
            rotate_interval: Interval for rotating PCAP files in seconds
            max_files: Maximum number of PCAP files to keep
        """
        self.output_dir = output_dir
        self.rotate_interval = rotate_interval
        self.max_files = max_files
        self.packet_queue = Queue(maxsize=10000)
        self.running = False
        self.writer_thread = None
        self.current_file = None
        self.current_file_packets = 0
        self.last_rotate_time = 0
        
        # Create output directory
        ensure_directory(output_dir)
    
    def start(self) -> None:
        """
        Start PCAP writer.
        """
        if self.running:
            return
        
        self.running = True
        self.last_rotate_time = time.time()
        
        # Start writer thread
        self.writer_thread = threading.Thread(
            target=self._write_packets,
            daemon=True
        )
        self.writer_thread.start()
        
        logger.info(f"Started PCAP writer, output directory: {self.output_dir}")
    
    def stop(self) -> None:
        """
        Stop PCAP writer.
        """
        if not self.running:
            return
        
        self.running = False
        
        # Wait for thread to finish
        if self.writer_thread:
            self.writer_thread.join(timeout=5.0)
            self.writer_thread = None
        
        logger.info(f"Stopped PCAP writer, wrote {self.current_file_packets} packets "
                   f"to {self.current_file}")
    
    def write_packet(self, packet: Packet) -> None:
        """
        Write packet to PCAP file.
        
        Args:
            packet: Packet to write
        """
        if not self.running:
            return
        
        # Add packet to queue
        try:
            self.packet_queue.put(packet, block=False)
        except Exception:
            # Queue is full, drop packet
            pass
    
    def _write_packets(self) -> None:
        """
        Write packets from the queue to PCAP file.
        """
        packets = []
        last_write_time = time.time()
        
        while self.running or not self.packet_queue.empty():
            try:
                # Get packet from queue
                packet = self.packet_queue.get(timeout=0.1)
                packets.append(packet)
                self.packet_queue.task_done()
                
                # Check if we need to rotate file
                current_time = time.time()
                if current_time - self.last_rotate_time >= self.rotate_interval:
                    self._rotate_file()
                
                # Write packets to file if we have enough or enough time has passed
                if len(packets) >= 100 or current_time - last_write_time >= 1.0:
                    self._write_packets_to_file(packets)
                    packets = []
                    last_write_time = current_time
                
            except Exception:
                # Timeout or other error, continue
                # Write any remaining packets
                if packets:
                    current_time = time.time()
                    if current_time - last_write_time >= 1.0:
                        self._write_packets_to_file(packets)
                        packets = []
                        last_write_time = current_time
        
        # Write any remaining packets
        if packets:
            self._write_packets_to_file(packets)
    
    def _write_packets_to_file(self, packets: List[Packet]) -> None:
        """
        Write packets to PCAP file.
        
        Args:
            packets: List of packets to write
        """
        if not packets:
            return
        
        # Create file if needed
        if not self.current_file:
            self._rotate_file()
        
        # Write packets to file
        try:
            wrpcap(self.current_file, packets, append=True)
            self.current_file_packets += len(packets)
        except Exception as e:
            logger.error(f"Error writing packets to file: {e}")
    
    def _rotate_file(self) -> None:
        """
        Rotate PCAP file.
        """
        # Create new file
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"capture_{timestamp}.pcap"
        self.current_file = os.path.join(self.output_dir, filename)
        self.current_file_packets = 0
        self.last_rotate_time = time.time()
        
        logger.info(f"Rotated PCAP file, new file: {self.current_file}")
        
        # Clean up old files
        self._cleanup_old_files()
    
    def _cleanup_old_files(self) -> None:
        """
        Clean up old PCAP files.
        """
        try:
            # Get list of PCAP files
            files = []
            for filename in os.listdir(self.output_dir):
                if filename.endswith(".pcap"):
                    filepath = os.path.join(self.output_dir, filename)
                    files.append((filepath, os.path.getmtime(filepath)))
            
            # Sort by modification time (oldest first)
            files.sort(key=lambda x: x[1])
            
            # Remove oldest files if we have too many
            while len(files) > self.max_files:
                filepath, _ = files.pop(0)
                os.remove(filepath)
                logger.info(f"Removed old PCAP file: {filepath}")
                
        except Exception as e:
            logger.error(f"Error cleaning up old PCAP files: {e}")
