#!/usr/bin/env python3
"""
Network Sniffing Tool - Runner Script

This script adds the current directory to the Python path and runs the main application.
"""
import os
import sys

# Add the current directory to the Python path
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

# Import and run the main function
from network_spy import main

if __name__ == "__main__":
    sys.exit(main())
