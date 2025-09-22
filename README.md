# Network Sniffing Tool

A modular network sniffing tool for network discovery, ARP poisoning, packet capture, and traffic analysis with a web dashboard.

## Features

- **Network Discovery**: Find live hosts on the network
- **ARP Poisoning**: Perform Man-in-the-Middle attacks
- **Packet Capture**: Capture and store network packets
- **Traffic Analysis**: Extract HTTP, DNS, and TLS information
- **Web Dashboard**: View captured data in real-time

## Project Structure

```
network-spy/
├── discovery/       # Network discovery module
├── mitm/            # ARP poisoning module
├── capture/         # Packet capture module
├── parser/          # Traffic parsing module
├── dashboard/       # Web dashboard
├── utils/           # Utility functions
├── tests/           # Unit tests
├── config.yaml      # Configuration file
└── main.py          # Main application
```

## Installation

1. Clone the repository
2. Install the required dependencies:
   ```
   pip install -r requirements.txt
   ```

## Usage

1. Run the main application:
   ```
   python main.py
   ```
2. Access the web dashboard at http://localhost:8080

## Disclaimer

This tool is for educational purposes only. Use responsibly and only on networks you have permission to monitor.

## License

MIT
