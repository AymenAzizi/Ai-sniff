from setuptools import setup, find_packages

setup(
    name="network_spy",
    version="0.1.0",
    packages=find_packages(),
    install_requires=[
        "scapy>=2.5.0",
        "flask>=2.3.0",
        "flask-socketio>=5.3.0",
        "pyyaml>=6.0",
        "netifaces>=0.11.0",
        "python-dotenv>=1.0.0",
        "colorama>=0.4.6",
        "psutil>=5.9.0",
    ],
    entry_points={
        "console_scripts": [
            "network-spy=main:main",
        ],
    },
)
