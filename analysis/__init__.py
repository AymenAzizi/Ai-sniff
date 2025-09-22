"""
Analysis package for traffic analysis and anomaly detection.
"""
# Import only the main analyzer to avoid circular imports
from .traffic_analyzer import TrafficAnalyzer

__all__ = ['TrafficAnalyzer']
