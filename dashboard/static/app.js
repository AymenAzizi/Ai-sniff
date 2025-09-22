// Network Sniffing Tool - Dashboard JavaScript

document.addEventListener('DOMContentLoaded', function() {
    // Initialize forms
    initializeForms();

    // Initialize socket connection
    initializeSocket();

    // Initialize packet capture UI
    initializePacketCapture();

    // Initialize traffic analysis charts
    initializeCharts();
});

// Initialize form submissions
function initializeForms() {
    // Network Scan Form
    const scanForm = document.getElementById('scanForm');
    if (scanForm) {
        scanForm.addEventListener('submit', function(e) {
            e.preventDefault();
            const formData = new FormData(scanForm);
            const targetSubnet = formData.get('target_subnet');
            const scanTimeout = formData.get('scan_timeout');

            // Show spinner
            document.getElementById('scanSpinner').classList.remove('d-none');

            // Update results area
            document.getElementById('scanResults').innerHTML = '<p>Scanning subnet ' + targetSubnet + '...</p>';

            // Send AJAX request
            fetch('/api/scan', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Accept': 'application/json'
                },
                body: JSON.stringify({
                    target_subnet: targetSubnet,
                    scan_timeout: scanTimeout
                }),
            })
            .then(response => response.json())
            .then(data => {
                // Hide spinner
                document.getElementById('scanSpinner').classList.add('d-none');

                // Update results
                displayScanResults(data);
            })
            .catch(error => {
                // Hide spinner
                document.getElementById('scanSpinner').classList.add('d-none');

                // Show error
                document.getElementById('scanResults').innerHTML = '<p class="text-danger">Error: ' + error.message + '</p>';
            });
        });
    }

    // MITM Form
    const mitmForm = document.getElementById('mitmForm');
    if (mitmForm) {
        mitmForm.addEventListener('submit', function(e) {
            e.preventDefault();
            const formData = new FormData(mitmForm);
            const targetIP = formData.get('target_ip');
            const gatewayIP = formData.get('gateway_ip');
            const enableMitm = formData.get('enable_mitm') === 'on';

            // Update status area
            document.getElementById('mitmStatus').innerHTML = '<p>Starting MITM attack...</p>';

            // Send AJAX request
            fetch('/api/mitm', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({
                    target_ip: targetIP,
                    gateway_ip: gatewayIP,
                    enable_mitm: enableMitm
                }),
            })
            .then(response => response.json())
            .then(data => {
                // Update status
                if (data.success) {
                    document.getElementById('mitmStatus').innerHTML = '<p class="text-success">MITM attack started successfully</p>';
                } else {
                    document.getElementById('mitmStatus').innerHTML = '<p class="text-danger">Error: ' + data.message + '</p>';
                }
            })
            .catch(error => {
                // Show error
                document.getElementById('mitmStatus').innerHTML = '<p class="text-danger">Error: ' + error.message + '</p>';
            });
        });

        // Stop MITM button
        const stopMitmBtn = document.getElementById('stopMitm');
        if (stopMitmBtn) {
            stopMitmBtn.addEventListener('click', function() {
                fetch('/api/mitm/stop', {
                    method: 'POST',
                })
                .then(response => response.json())
                .then(data => {
                    if (data.success) {
                        document.getElementById('mitmStatus').innerHTML = '<p class="text-success">MITM attack stopped</p>';
                    } else {
                        document.getElementById('mitmStatus').innerHTML = '<p class="text-danger">Error: ' + data.message + '</p>';
                    }
                })
                .catch(error => {
                    document.getElementById('mitmStatus').innerHTML = '<p class="text-danger">Error: ' + error.message + '</p>';
                });
            });
        }
    }

    // Packet Capture Form
    const captureForm = document.getElementById('captureForm');
    if (captureForm) {
        captureForm.addEventListener('submit', function(e) {
            e.preventDefault();
            const formData = new FormData(captureForm);
            const bpfFilter = formData.get('bpf_filter');
            const captureTimeout = formData.get('capture_timeout');
            const savePcap = formData.get('save_pcap') === 'on';

            // Update status area
            document.getElementById('captureStatus').innerHTML = '<p>Starting packet capture...</p>';

            // Send AJAX request
            fetch('/api/capture', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({
                    bpf_filter: bpfFilter,
                    capture_timeout: captureTimeout,
                    save_pcap: savePcap
                }),
            })
            .then(response => response.json())
            .then(data => {
                // Update status
                if (data.success) {
                    document.getElementById('captureStatus').innerHTML = '<p class="text-success">Packet capture started successfully</p>';
                } else {
                    document.getElementById('captureStatus').innerHTML = '<p class="text-danger">Error: ' + data.message + '</p>';
                }
            })
            .catch(error => {
                // Show error
                document.getElementById('captureStatus').innerHTML = '<p class="text-danger">Error: ' + error.message + '</p>';
            });
        });

        // Stop Capture button
        const stopCaptureBtn = document.getElementById('stopCapture');
        if (stopCaptureBtn) {
            stopCaptureBtn.addEventListener('click', function() {
                fetch('/api/capture/stop', {
                    method: 'POST',
                })
                .then(response => response.json())
                .then(data => {
                    if (data.success) {
                        document.getElementById('captureStatus').innerHTML = '<p class="text-success">Packet capture stopped</p>';
                    } else {
                        document.getElementById('captureStatus').innerHTML = '<p class="text-danger">Error: ' + data.message + '</p>';
                    }
                })
                .catch(error => {
                    document.getElementById('captureStatus').innerHTML = '<p class="text-danger">Error: ' + error.message + '</p>';
                });
            });
        }
    }

    // Nmap Form
    const nmapForm = document.getElementById('nmapForm');
    if (nmapForm) {
        nmapForm.addEventListener('submit', function(e) {
            e.preventDefault();
            const formData = new FormData(nmapForm);
            const target = formData.get('target');
            const options = formData.get('options');

            // Update results area
            document.getElementById('nmapResults').innerHTML = '<p>Running nmap scan on ' + target + '...</p>';

            // Send AJAX request
            fetch('/api/nmap', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({
                    target: target,
                    options: options
                }),
            })
            .then(response => response.json())
            .then(data => {
                // Update results
                if (data.success) {
                    document.getElementById('nmapResults').innerHTML = '<pre>' + data.output + '</pre>';
                } else {
                    document.getElementById('nmapResults').innerHTML = '<p class="text-danger">Error: ' + data.message + '</p>';
                }
            })
            .catch(error => {
                // Show error
                document.getElementById('nmapResults').innerHTML = '<p class="text-danger">Error: ' + error.message + '</p>';
            });
        });
    }
}

// Initialize socket connection for real-time updates
function initializeSocket() {
    // Check if socket.io is available
    if (typeof io !== 'undefined') {
        const socket = io();

        // Connection events
        socket.on('connect', function() {
            console.log('Connected to server');
        });

        socket.on('disconnect', function() {
            console.log('Disconnected from server');
        });

        // Data update events
        socket.on('scan_update', function(data) {
            displayScanResults(data);
        });

        socket.on('mitm_update', function(data) {
            document.getElementById('mitmStatus').innerHTML = '<p class="text-' + (data.running ? 'warning' : 'success') + '">' + data.message + '</p>';
        });

        socket.on('capture_update', function(data) {
            document.getElementById('captureStatus').innerHTML = '<p class="text-' + (data.running ? 'warning' : 'success') + '">' + data.message + '</p>';
        });

        // Packet update event
        socket.on('packet_update', function(packet) {
            // Add packet to table
            addPacketToTable(packet);

            // Update traffic analysis charts
            if (window.trafficData) {
                window.trafficData.push(packet);
                // Keep only the last 1000 packets
                if (window.trafficData.length > 1000) {
                    window.trafficData.shift();
                }
                updateCharts(window.trafficData);
            } else {
                window.trafficData = [packet];
                updateCharts(window.trafficData);
            }
        });

        // Traffic stats update event
        socket.on('traffic_stats_update', function(stats) {
            // Update traffic stats in the UI
            updateTrafficStats(stats);
        });
    }
}

// Add packet to table
function addPacketToTable(packet) {
    const packetTableBody = document.getElementById('packetTableBody');
    if (!packetTableBody) return;

    // Remove "no packets" row if present
    const noPacketsRow = packetTableBody.querySelector('tr td[colspan="7"]');
    if (noPacketsRow) {
        packetTableBody.innerHTML = '';
    }

    // Create new row
    const row = document.createElement('tr');
    row.className = 'packet-row';
    row.dataset.packetId = packet.id || Date.now();

    // Add cells
    row.innerHTML = `
        <td>${row.dataset.packetId}</td>
        <td>${formatTime(packet.timestamp)}</td>
        <td>${packet.src_ip || '-'}</td>
        <td>${packet.dst_ip || '-'}</td>
        <td>${getProtocolName(packet.type)}</td>
        <td>${packet.length || '-'}</td>
        <td>${getPacketInfo(packet)}</td>
    `;

    // Add row to table
    packetTableBody.insertBefore(row, packetTableBody.firstChild);

    // Limit table size
    const maxRows = 100;
    while (packetTableBody.children.length > maxRows) {
        packetTableBody.removeChild(packetTableBody.lastChild);
    }
}

// Get protocol name from packet type
function getProtocolName(type) {
    if (type === 'http_request') return 'HTTP';
    if (type === 'dns_query') return 'DNS';
    if (type === 'tls_handshake') return 'TLS';
    return type || '-';
}

// Get packet info based on type
function getPacketInfo(packet) {
    if (packet.type === 'http_request') {
        return `${packet.method} ${packet.host}${packet.url}`;
    } else if (packet.type === 'dns_query') {
        return `Query: ${packet.query_name}`;
    } else if (packet.type === 'tls_handshake') {
        return `SNI: ${packet.sni}`;
    }
    return '-';
}

// Update traffic stats in the UI
function updateTrafficStats(stats) {
    // Update protocol counts
    if (stats.protocols) {
        if (window.protocolChart) {
            window.protocolChart.data.datasets[0].data = [
                stats.protocols.http || 0,
                stats.protocols.dns || 0,
                stats.protocols.tls || 0,
                stats.protocols.other || 0
            ];
            window.protocolChart.update();
        }
    }

    // Update top talkers
    if (stats.top_talkers) {
        if (window.talkersChart) {
            window.talkersChart.data.labels = stats.top_talkers.map(entry => entry.ip);
            window.talkersChart.data.datasets[0].data = stats.top_talkers.map(entry => entry.count);
            window.talkersChart.update();
        }
    }

    // Update traffic over time
    if (stats.traffic_over_time) {
        if (window.trafficTimeChart) {
            window.trafficTimeChart.data.labels = stats.traffic_over_time.map(entry => entry.time);
            window.trafficTimeChart.data.datasets[0].data = stats.traffic_over_time.map(entry => entry.count);
            window.trafficTimeChart.update();
        }
    }
}

// Display scan results
function displayScanResults(data) {
    if (!data.hosts || data.hosts.length === 0) {
        document.getElementById('scanResults').innerHTML = '<p>No hosts found</p>';
        return;
    }

    let html = '<table class="table table-striped">';
    html += '<thead><tr><th>IP Address</th><th>MAC Address</th><th>Hostname</th></tr></thead>';
    html += '<tbody>';

    for (const host of data.hosts) {
        html += '<tr>';
        html += '<td>' + host.ip + '</td>';
        html += '<td>' + host.mac + '</td>';
        html += '<td>' + (host.name || 'Unknown') + '</td>';
        html += '</tr>';
    }

    html += '</tbody></table>';
    document.getElementById('scanResults').innerHTML = html;
}

// Format timestamp
function formatTime(timestamp) {
    if (!timestamp) return 'N/A';

    const date = new Date(timestamp * 1000);
    return date.toLocaleString();
}

// Format bytes
function formatBytes(bytes) {
    if (!bytes) return '0 B';

    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let value = bytes;
    let unitIndex = 0;

    while (value >= 1024 && unitIndex < units.length - 1) {
        value /= 1024;
        unitIndex++;
    }

    return `${value.toFixed(2)} ${units[unitIndex]}`;
}

// Initialize packet capture UI
function initializePacketCapture() {
    // Get elements
    const startCaptureBtn = document.getElementById('startCapture');
    const stopCaptureBtn = document.getElementById('stopCapture');
    const clearCaptureBtn = document.getElementById('clearCapture');
    const applyFilterBtn = document.getElementById('applyFilter');
    const packetFilterInput = document.getElementById('packetFilter');
    const packetTableBody = document.getElementById('packetTableBody');
    const packetDetails = document.getElementById('packetDetails');

    // Start capture button
    if (startCaptureBtn) {
        startCaptureBtn.addEventListener('click', function() {
            const filter = packetFilterInput.value;

            fetch('/api/capture', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({
                    bpf_filter: filter,
                    capture_timeout: 3600,  // 1 hour
                    save_pcap: true
                }),
            })
            .then(response => response.json())
            .then(data => {
                if (data.success) {
                    alert('Packet capture started');
                } else {
                    alert('Error: ' + data.message);
                }
            })
            .catch(error => {
                alert('Error: ' + error.message);
            });
        });
    }

    // Stop capture button
    if (stopCaptureBtn) {
        stopCaptureBtn.addEventListener('click', function() {
            fetch('/api/capture/stop', {
                method: 'POST',
            })
            .then(response => response.json())
            .then(data => {
                if (data.success) {
                    alert('Packet capture stopped');
                } else {
                    alert('Error: ' + data.message);
                }
            })
            .catch(error => {
                alert('Error: ' + error.message);
            });
        });
    }

    // Clear capture button
    if (clearCaptureBtn) {
        clearCaptureBtn.addEventListener('click', function() {
            if (packetTableBody) {
                packetTableBody.innerHTML = '<tr><td colspan="7" class="text-center">No packets captured yet</td></tr>';
            }
            if (packetDetails) {
                packetDetails.textContent = 'Select a packet to view details';
            }
        });
    }

    // Apply filter button
    if (applyFilterBtn) {
        applyFilterBtn.addEventListener('click', function() {
            const filter = packetFilterInput.value;

            fetch('/api/capture/filter', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({
                    bpf_filter: filter
                }),
            })
            .then(response => response.json())
            .then(data => {
                if (data.success) {
                    alert('Filter applied: ' + filter);
                } else {
                    alert('Error: ' + data.message);
                }
            })
            .catch(error => {
                alert('Error: ' + error.message);
            });
        });
    }

    // Packet row click event
    document.addEventListener('click', function(e) {
        if (e.target.closest('.packet-row')) {
            const row = e.target.closest('.packet-row');
            const packetId = row.dataset.packetId;

            // Highlight selected row
            document.querySelectorAll('.packet-row').forEach(row => {
                row.classList.remove('table-primary');
            });
            row.classList.add('table-primary');

            // Show packet details
            fetch('/api/packet/' + packetId)
                .then(response => response.json())
                .then(data => {
                    if (data.success) {
                        packetDetails.textContent = JSON.stringify(data.packet, null, 2);
                    } else {
                        packetDetails.textContent = 'Error: ' + data.message;
                    }
                })
                .catch(error => {
                    packetDetails.textContent = 'Error: ' + error.message;
                });
        }
    });
}

// Initialize traffic analysis charts
function initializeCharts() {
    // Protocol distribution chart
    const protocolChartCtx = document.getElementById('protocolChart');
    if (protocolChartCtx) {
        const protocolChart = new Chart(protocolChartCtx, {
            type: 'pie',
            data: {
                labels: ['HTTP', 'DNS', 'TLS', 'Other'],
                datasets: [{
                    label: 'Protocol Distribution',
                    data: [0, 0, 0, 0],
                    backgroundColor: [
                        'rgba(255, 99, 132, 0.7)',
                        'rgba(54, 162, 235, 0.7)',
                        'rgba(255, 206, 86, 0.7)',
                        'rgba(75, 192, 192, 0.7)'
                    ],
                    borderColor: [
                        'rgba(255, 99, 132, 1)',
                        'rgba(54, 162, 235, 1)',
                        'rgba(255, 206, 86, 1)',
                        'rgba(75, 192, 192, 1)'
                    ],
                    borderWidth: 1
                }]
            },
            options: {
                responsive: true,
                plugins: {
                    legend: {
                        position: 'top',
                    },
                    title: {
                        display: true,
                        text: 'Protocol Distribution'
                    }
                }
            }
        });

        // Store chart in window object for later updates
        window.protocolChart = protocolChart;
    }

    // Top talkers chart
    const talkersChartCtx = document.getElementById('talkersChart');
    if (talkersChartCtx) {
        const talkersChart = new Chart(talkersChartCtx, {
            type: 'bar',
            data: {
                labels: ['192.168.1.1', '192.168.1.2', '192.168.1.3', '192.168.1.4', '192.168.1.5'],
                datasets: [{
                    label: 'Packets',
                    data: [0, 0, 0, 0, 0],
                    backgroundColor: 'rgba(54, 162, 235, 0.7)',
                    borderColor: 'rgba(54, 162, 235, 1)',
                    borderWidth: 1
                }]
            },
            options: {
                responsive: true,
                plugins: {
                    legend: {
                        position: 'top',
                    },
                    title: {
                        display: true,
                        text: 'Top Talkers'
                    }
                },
                scales: {
                    y: {
                        beginAtZero: true
                    }
                }
            }
        });

        // Store chart in window object for later updates
        window.talkersChart = talkersChart;
    }

    // Traffic over time chart
    const trafficTimeChartCtx = document.getElementById('trafficTimeChart');
    if (trafficTimeChartCtx) {
        const trafficTimeChart = new Chart(trafficTimeChartCtx, {
            type: 'line',
            data: {
                labels: Array.from({length: 10}, (_, i) => i.toString()),
                datasets: [{
                    label: 'Packets',
                    data: Array(10).fill(0),
                    backgroundColor: 'rgba(75, 192, 192, 0.2)',
                    borderColor: 'rgba(75, 192, 192, 1)',
                    borderWidth: 2,
                    tension: 0.4
                }]
            },
            options: {
                responsive: true,
                plugins: {
                    legend: {
                        position: 'top',
                    },
                    title: {
                        display: true,
                        text: 'Traffic Over Time'
                    }
                },
                scales: {
                    y: {
                        beginAtZero: true
                    }
                }
            }
        });

        // Store chart in window object for later updates
        window.trafficTimeChart = trafficTimeChart;
    }
}

// Update traffic analysis charts
function updateCharts(traffic) {
    // Update protocol distribution chart
    if (window.protocolChart) {
        // Count packets by protocol
        const protocolCounts = {
            'http': 0,
            'dns': 0,
            'tls': 0,
            'other': 0
        };

        traffic.forEach(packet => {
            if (packet.type === 'http_request') {
                protocolCounts.http++;
            } else if (packet.type === 'dns_query') {
                protocolCounts.dns++;
            } else if (packet.type === 'tls_handshake') {
                protocolCounts.tls++;
            } else {
                protocolCounts.other++;
            }
        });

        // Update chart data
        window.protocolChart.data.datasets[0].data = [
            protocolCounts.http,
            protocolCounts.dns,
            protocolCounts.tls,
            protocolCounts.other
        ];

        // Update chart
        window.protocolChart.update();
    }

    // Update top talkers chart
    if (window.talkersChart) {
        // Count packets by IP
        const ipCounts = {};

        traffic.forEach(packet => {
            if (packet.src_ip) {
                ipCounts[packet.src_ip] = (ipCounts[packet.src_ip] || 0) + 1;
            }
        });

        // Sort IPs by packet count
        const sortedIPs = Object.entries(ipCounts)
            .sort((a, b) => b[1] - a[1])
            .slice(0, 5);

        // Update chart data
        window.talkersChart.data.labels = sortedIPs.map(entry => entry[0]);
        window.talkersChart.data.datasets[0].data = sortedIPs.map(entry => entry[1]);

        // Update chart
        window.talkersChart.update();
    }

    // Update traffic over time chart
    if (window.trafficTimeChart) {
        // Group packets by time (last 10 minutes)
        const now = Math.floor(Date.now() / 1000);
        const timeLabels = [];
        const packetCounts = [];

        for (let i = 9; i >= 0; i--) {
            const startTime = now - (i + 1) * 60;
            const endTime = now - i * 60;

            // Format time label
            const timeLabel = new Date(endTime * 1000).toLocaleTimeString([], {hour: '2-digit', minute:'2-digit'});
            timeLabels.push(timeLabel);

            // Count packets in this time range
            const count = traffic.filter(packet => {
                return packet.timestamp >= startTime && packet.timestamp < endTime;
            }).length;

            packetCounts.push(count);
        }

        // Update chart data
        window.trafficTimeChart.data.labels = timeLabels;
        window.trafficTimeChart.data.datasets[0].data = packetCounts;

        // Update chart
        window.trafficTimeChart.update();
    }
}
