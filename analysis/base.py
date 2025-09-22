"""
Base classes and interfaces for analysis components.
"""
import logging
from abc import ABC, abstractmethod
from typing import Dict, List, Optional, Any, Set, Tuple

logger = logging.getLogger('network_spy.analysis.base')

class AnalyzerInterface(ABC):
    """
    Interface for all analyzers.
    """
    
    @abstractmethod
    def analyze_packet(self, packet: Dict[str, Any]) -> None:
        """
        Analyze a packet.
        
        Args:
            packet: Packet to analyze
        """
        pass
    
    @abstractmethod
    def get_anomalies(self) -> List[Dict[str, Any]]:
        """
        Get detected anomalies.
        
        Returns:
            List of anomalies
        """
        pass
    
    @abstractmethod
    def clear_anomalies(self) -> None:
        """
        Clear detected anomalies.
        """
        pass

class ProtocolAnalyzerBase(AnalyzerInterface):
    """
    Base class for protocol-specific analyzers.
    """
    
    def __init__(self):
        """
        Initialize protocol analyzer.
        """
        self.anomalies = []
    
    def get_anomalies(self) -> List[Dict[str, Any]]:
        """
        Get detected anomalies.
        
        Returns:
            List of anomalies
        """
        return self.anomalies.copy()
    
    def clear_anomalies(self) -> None:
        """
        Clear detected anomalies.
        """
        self.anomalies = []

class EntityTrackerBase(AnalyzerInterface):
    """
    Base class for entity behavior tracking.
    """
    
    def __init__(self, config: Dict[str, Any]):
        """
        Initialize entity tracker.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config
        self.anomalies = []
    
    def get_anomalies(self) -> List[Dict[str, Any]]:
        """
        Get detected anomalies.
        
        Returns:
            List of anomalies
        """
        return self.anomalies.copy()
    
    def clear_anomalies(self) -> None:
        """
        Clear detected anomalies.
        """
        self.anomalies = []

class MLAnalyzerBase(AnalyzerInterface):
    """
    Base class for machine learning analyzer.
    """
    
    def __init__(self, config: Dict[str, Any]):
        """
        Initialize ML analyzer.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config
        self.anomalies = []
    
    def get_anomalies(self) -> List[Dict[str, Any]]:
        """
        Get detected anomalies.
        
        Returns:
            List of anomalies
        """
        return self.anomalies.copy()
    
    def clear_anomalies(self) -> None:
        """
        Clear detected anomalies.
        """
        self.anomalies = []
