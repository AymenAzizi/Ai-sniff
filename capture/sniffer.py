"""
Packet sniffer module for capturing network traffic.
"""
import time
import logging
import threading
from typing import Dict, List, Optional, Set, Tuple, Any, Callable
from scapy.all import sniff, Packet, IP, TCP, UDP
from queue import Queue

logger = logging.getLogger('network_spy.capture')

class PacketSniffer:
    """
    Packet sniffer for capturing network traffic.
    """

    def __init__(self, interface: str, packet_callback: Optional[Callable[[Packet], None]] = None):
        """
        Initialize packet sniffer.

        Args:
            interface: Network interface to use
            packet_callback: Callback function for captured packets
        """
        self.interface = interface
        self.packet_callback = packet_callback
        self.packet_queue = Queue(maxsize=1000)
        self.running = False
        self.sniffer_thread = None
        self.processor_thread = None
        self.bpf_filter = ""
        self.packet_count = 0
        self.start_time = 0

    def set_bpf_filter(self, bpf_filter: str) -> None:
        """
        Set Berkeley Packet Filter.

        Args:
            bpf_filter: BPF filter string
        """
        self.bpf_filter = bpf_filter
        logger.info(f"Set BPF filter: {bpf_filter}")

    def set_packet_callback(self, callback: Callable[[Packet], None]) -> None:
        """
        Set packet callback function.

        Args:
            callback: Callback function for captured packets
        """
        self.packet_callback = callback

    def start(self) -> None:
        """
        Start packet sniffing.
        """
        if self.running:
            return

        self.running = True
        self.packet_count = 0
        self.start_time = time.time()

        # Start packet processor thread
        self.processor_thread = threading.Thread(
            target=self._process_packets,
            daemon=True
        )
        self.processor_thread.start()

        # Start sniffer thread
        self.sniffer_thread = threading.Thread(
            target=self._sniff_packets,
            daemon=True
        )
        self.sniffer_thread.start()

        logger.info(f"Started packet sniffing on interface {self.interface}")

    def stop(self) -> None:
        """
        Stop packet sniffing.
        """
        if not self.running:
            return

        self.running = False

        # Wait for threads to finish
        if self.sniffer_thread:
            self.sniffer_thread.join(timeout=1.0)
            self.sniffer_thread = None

        if self.processor_thread:
            self.processor_thread.join(timeout=1.0)
            self.processor_thread = None

        # Calculate statistics
        duration = time.time() - self.start_time
        pps = self.packet_count / duration if duration > 0 else 0

        logger.info(f"Stopped packet sniffing, captured {self.packet_count} packets "
                   f"in {duration:.2f}s ({pps:.2f} packets/s)")

    def _sniff_packets(self) -> None:
        """
        Sniff packets and add them to the queue.
        """
        try:
            sniff(
                iface=self.interface,
                filter=self.bpf_filter if self.bpf_filter else None,
                prn=self._packet_handler,
                store=False,
                stop_filter=lambda _: not self.running
            )
        except Exception as e:
            logger.error(f"Error during packet sniffing: {e}")
            self.running = False

    def _packet_handler(self, packet: Packet) -> None:
        """
        Handle captured packet.

        Args:
            packet: Captured packet
        """
        if not self.running:
            return

        # Log packet details (only every 1000th packet to avoid flooding logs)
        if self.packet_count % 1000 == 0:
            try:
                # Extract basic packet info
                summary = ""
                if packet.haslayer(IP):
                    src_ip = packet[IP].src
                    dst_ip = packet[IP].dst
                    proto = packet[IP].proto
                    summary = f"IP {src_ip} -> {dst_ip} (proto: {proto})"

                    # TCP details
                    if packet.haslayer(TCP):
                        src_port = packet[TCP].sport
                        dst_port = packet[TCP].dport
                        summary += f", TCP {src_port} -> {dst_port}"

                        # HTTP details
                        if dst_port == 80 or src_port == 80:
                            summary += " (HTTP)"
                        # HTTPS details
                        elif dst_port == 443 or src_port == 443:
                            summary += " (HTTPS)"

                    # UDP details
                    elif packet.haslayer(UDP):
                        src_port = packet[UDP].sport
                        dst_port = packet[UDP].dport
                        summary += f", UDP {src_port} -> {dst_port}"

                        # DNS details
                        if dst_port == 53 or src_port == 53:
                            summary += " (DNS)"

                if summary:
                    logger.debug(f"Captured packet #{self.packet_count}: {summary}")
            except Exception as e:
                logger.debug(f"Error extracting packet info: {e}")

        # Add packet to queue
        try:
            self.packet_queue.put(packet, block=False)
            self.packet_count += 1
        except Exception:
            # Queue is full, drop packet
            pass

    def _process_packets(self) -> None:
        """
        Process packets from the queue.
        """
        while self.running or not self.packet_queue.empty():
            try:
                # Get packet from queue
                packet = self.packet_queue.get(timeout=0.1)

                # Process packet
                if self.packet_callback:
                    try:
                        self.packet_callback(packet)
                    except Exception as e:
                        logger.error(f"Error in packet callback: {e}")

                # Mark task as done
                self.packet_queue.task_done()

            except Exception:
                # Timeout or other error, continue
                pass
