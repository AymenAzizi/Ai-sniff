// Network Sniffing Tool - Dashboard JavaScript

document.addEventListener('DOMContentLoaded', function() {
    // Connect to Socket.IO server
    const socket = io();

    // Socket.IO event handlers
    socket.on('connect', function() {
        console.log('Connected to server');
    });

    socket.on('disconnect', function() {
        console.log('Disconnected from server');
    });

    // Handle scan updates
    socket.on('scan_update', function(data) {
        updateScanResults(data.hosts);
        updateHostsTable(data.hosts);
    });

    // Handle packet updates
    socket.on('packet_update', function(data) {
        addPacketToTable(data);
    });

    // Handle site updates
    socket.on('site_update', function(data) {
        // Update visited sites
        console.log('Site visited:', data);
    });

    // Handle credential updates
    socket.on('credential_update', function(data) {
        // Update credentials
        console.log('Credential found:', data);
    });

    // Handle traffic statistics updates
    socket.on('traffic_stats_update', function(data) {
        updateTrafficStats(data);
        updateTrafficCharts(data);
    });

    // Handle anomaly updates
    socket.on('anomaly_update', function(data) {
        updateAnomalyAlerts(data);
    });

    // Network Scan Form
    const scanForm = document.getElementById('scanForm');
    if (scanForm) {
        scanForm.addEventListener('submit', function(e) {
            e.preventDefault();

            // Show spinner
            const spinner = document.getElementById('scanSpinner');
            spinner.classList.remove('d-none');

            // Get form data
            const formData = new FormData(scanForm);
            const scanPorts = document.getElementById('scanPorts').checked;
            formData.append('scan_ports', scanPorts);

            // Send request
            fetch('/api/scan', {
                method: 'POST',
                body: formData
            })
            .then(response => response.json())
            .then(data => {
                // Hide spinner
                spinner.classList.add('d-none');

                // Update results
                if (data.success) {
                    updateScanResults(data.hosts);
                } else {
                    showError('Scan failed: ' + data.message);
                }
            })
            .catch(error => {
                // Hide spinner
                spinner.classList.add('d-none');
                showError('Error: ' + error);
            });
        });
    }

    // MITM Form
    const mitmForm = document.getElementById('mitmForm');
    if (mitmForm) {
        mitmForm.addEventListener('submit', function(e) {
            e.preventDefault();

            // Get form data
            const formData = new FormData(mitmForm);

            // Send request
            fetch('/api/mitm', {
                method: 'POST',
                body: formData
            })
            .then(response => response.json())
            .then(data => {
                // Update status
                if (data.success) {
                    document.getElementById('mitmStatus').innerHTML =
                        `<p class="text-danger">MITM attack running against ${data.target_ip}</p>`;
                } else {
                    showError('MITM failed: ' + data.message);
                }
            })
            .catch(error => {
                showError('Error: ' + error);
            });
        });

        // Stop MITM button
        const stopMitmBtn = document.getElementById('stopMitm');
        if (stopMitmBtn) {
            stopMitmBtn.addEventListener('click', function() {
                fetch('/api/mitm/stop', {
                    method: 'POST'
                })
                .then(response => response.json())
                .then(data => {
                    if (data.success) {
                        document.getElementById('mitmStatus').innerHTML =
                            '<p class="text-success">MITM attack stopped</p>';
                    } else {
                        showError('Failed to stop MITM: ' + data.message);
                    }
                })
                .catch(error => {
                    showError('Error: ' + error);
                });
            });
        }
    }

    // Capture Form
    const captureForm = document.getElementById('captureForm');
    if (captureForm) {
        captureForm.addEventListener('submit', function(e) {
            e.preventDefault();

            // Get form data
            const formData = new FormData(captureForm);

            // Send request
            fetch('/api/capture', {
                method: 'POST',
                body: formData
            })
            .then(response => response.json())
            .then(data => {
                // Update status
                if (data.success) {
                    document.getElementById('captureStatus').innerHTML =
                        `<p class="text-primary">Packet capture running with filter: ${data.filter || 'none'}</p>`;
                } else {
                    showError('Capture failed: ' + data.message);
                }
            })
            .catch(error => {
                showError('Error: ' + error);
            });
        });

        // Stop Capture button
        const stopCaptureBtn = document.getElementById('stopCapture');
        if (stopCaptureBtn) {
            stopCaptureBtn.addEventListener('click', function() {
                fetch('/api/capture/stop', {
                    method: 'POST'
                })
                .then(response => response.json())
                .then(data => {
                    if (data.success) {
                        document.getElementById('captureStatus').innerHTML =
                            '<p class="text-muted">Packet capture stopped</p>';
                    } else {
                        showError('Failed to stop capture: ' + data.message);
                    }
                })
                .catch(error => {
                    showError('Error: ' + error);
                });
            });
        }
    }

    // Nmap Form
    const nmapForm = document.getElementById('nmapForm');
    if (nmapForm) {
        nmapForm.addEventListener('submit', function(e) {
            e.preventDefault();

            // Get form data
            const formData = new FormData(nmapForm);

            // Send request
            fetch('/api/nmap', {
                method: 'POST',
                body: formData
            })
            .then(response => response.json())
            .then(data => {
                // Update results
                if (data.success) {
                    document.getElementById('nmapResults').innerHTML =
                        `<pre>${data.output}</pre>`;
                } else {
                    showError('Nmap failed: ' + data.message);
                }
            })
            .catch(error => {
                showError('Error: ' + error);
            });
        });
    }

    // Packet table row click handler
    const packetTable = document.getElementById('packetTable');
    if (packetTable) {
        packetTable.addEventListener('click', function(e) {
            const row = e.target.closest('tr');
            if (row && row.classList.contains('packet-row')) {
                const packetId = row.dataset.packetId;

                // Highlight selected row
                document.querySelectorAll('.packet-row').forEach(r => r.classList.remove('table-primary'));
                row.classList.add('table-primary');

                // Fetch packet details
                fetch(`/api/packet/${packetId}`)
                .then(response => response.json())
                .then(data => {
                    if (data.success) {
                        document.getElementById('packetDetails').textContent =
                            JSON.stringify(data.packet, null, 2);
                    } else {
                        document.getElementById('packetDetails').textContent =
                            'Error: ' + data.message;
                    }
                })
                .catch(error => {
                    document.getElementById('packetDetails').textContent =
                        'Error: ' + error;
                });
            }
        });
    }

    // Advanced packet filtering
    const packetFilter = document.getElementById('packetFilter');
    const applyFilterBtn = document.getElementById('applyFilter');

    if (packetFilter && applyFilterBtn) {
        applyFilterBtn.addEventListener('click', function() {
            const filterValue = packetFilter.value.trim();

            // Build filter URL
            let url = '/api/traffic?limit=100';

            // Parse filter string (format: key:value key:value)
            const filterParts = filterValue.match(/(\w+):([^\s]+)/g) || [];

            filterParts.forEach(part => {
                const [key, value] = part.split(':');
                if (key && value) {
                    url += `&${encodeURIComponent(key)}=${encodeURIComponent(value)}`;
                }
            });

            // Fetch filtered packets
            fetch(url)
            .then(response => response.json())
            .then(data => {
                // Clear packet table
                const tableBody = document.getElementById('packetTableBody');
                if (tableBody) {
                    tableBody.innerHTML = '';

                    if (data.length === 0) {
                        tableBody.innerHTML = '<tr><td colspan="7" class="text-center">No packets match the filter</td></tr>';
                        return;
                    }

                    // Add packets to table
                    data.forEach((packet, index) => {
                        const row = document.createElement('tr');
                        row.classList.add('packet-row');
                        row.dataset.packetId = packet.id || Date.now() + index;

                        // Format packet info
                        let protocol = packet.type;
                        if (packet.type === 'http_request') protocol = 'HTTP';
                        else if (packet.type === 'dns_query') protocol = 'DNS';
                        else if (packet.type === 'tls_handshake') protocol = 'TLS';
                        else if (packet.protocol) protocol = packet.protocol;

                        let info = '-';
                        if (packet.type === 'http_request' && packet.host && packet.url) {
                            info = `${packet.method} ${packet.host}${packet.url}`;
                        } else if (packet.type === 'dns_query' && packet.query_name) {
                            info = `Query: ${packet.query_name}`;
                        } else if (packet.type === 'tls_handshake' && packet.sni) {
                            info = `SNI: ${packet.sni}`;
                        } else if (packet.service) {
                            info = packet.service;
                        }

                        // Add cells
                        row.innerHTML = `
                            <td>${index + 1}</td>
                            <td>${new Date(packet.timestamp * 1000).toLocaleTimeString()}</td>
                            <td>${packet.src_ip}${packet.src_port ? ':' + packet.src_port : ''}</td>
                            <td>${packet.dst_ip}${packet.dst_port ? ':' + packet.dst_port : ''}</td>
                            <td>${protocol}</td>
                            <td>${packet.length || '-'}</td>
                            <td>${info}</td>
                        `;

                        tableBody.appendChild(row);
                    });
                }
            })
            .catch(error => {
                showError('Error applying filter: ' + error);
            });
        });

        // Add filter help tooltip
        const filterHelp = document.createElement('div');
        filterHelp.className = 'form-text text-muted small';
        filterHelp.innerHTML = 'Filter format: <code>protocol:TCP src_ip:192.168.1.1 dst_ip:8.8.8.8 port:80</code>';
        packetFilter.parentNode.appendChild(filterHelp);
    }

    // Dashboard customization
    const dashboardSettings = document.getElementById('dashboardSettings');
    if (dashboardSettings) {
        dashboardSettings.addEventListener('change', function(e) {
            const target = e.target;
            if (target.type === 'checkbox' && target.dataset.panel) {
                const panel = document.getElementById(target.dataset.panel);
                if (panel) {
                    if (target.checked) {
                        panel.classList.remove('d-none');
                    } else {
                        panel.classList.add('d-none');
                    }

                    // Save preferences to localStorage
                    localStorage.setItem(`dashboard_panel_${target.dataset.panel}`, target.checked);
                }
            }
        });

        // Load saved preferences
        document.querySelectorAll('#dashboardSettings input[type="checkbox"][data-panel]').forEach(checkbox => {
            const panelId = checkbox.dataset.panel;
            const savedValue = localStorage.getItem(`dashboard_panel_${panelId}`);

            if (savedValue !== null) {
                checkbox.checked = savedValue === 'true';
                const panel = document.getElementById(panelId);
                if (panel) {
                    if (checkbox.checked) {
                        panel.classList.remove('d-none');
                    } else {
                        panel.classList.add('d-none');
                    }
                }
            }
        });
    }

    // Helper functions
    function updateScanResults(hosts) {
        const resultsDiv = document.getElementById('scanResults');
        if (!resultsDiv) return;

        if (hosts.length === 0) {
            resultsDiv.innerHTML = '<p class="text-muted">No hosts found</p>';
            return;
        }

        let html = '<div class="table-responsive"><table class="table table-sm table-striped">';
        html += '<thead><tr><th>IP Address</th><th>MAC Address</th><th>Hostname</th><th>Vendor</th><th>Open Ports</th></tr></thead>';
        html += '<tbody>';

        hosts.forEach(host => {
            html += `<tr>
                <td>${host.ip}</td>
                <td>${host.mac}</td>
                <td>${host.name || 'Unknown'}</td>
                <td>${host.vendor || 'Unknown'}</td>
                <td>`;

            if (host.open_ports && host.open_ports.length > 0) {
                html += `<button class="btn btn-sm btn-info" type="button" data-bs-toggle="collapse"
                        data-bs-target="#scan-ports-${host.ip.replace(/\./g, '-')}" aria-expanded="false">
                    Show ${host.open_ports.length} ports
                </button>
                <div class="collapse mt-2" id="scan-ports-${host.ip.replace(/\./g, '-')}">
                    <div class="card card-body">
                        <ul class="list-unstyled mb-0">`;

                host.open_ports.forEach(port => {
                    let service = '';
                    if (port === 21) service = ' (FTP)';
                    else if (port === 22) service = ' (SSH)';
                    else if (port === 23) service = ' (Telnet)';
                    else if (port === 25) service = ' (SMTP)';
                    else if (port === 53) service = ' (DNS)';
                    else if (port === 80) service = ' (HTTP)';
                    else if (port === 443) service = ' (HTTPS)';
                    else if (port === 3389) service = ' (RDP)';

                    html += `<li>${port}${service}</li>`;
                });

                html += `</ul>
                    </div>
                </div>`;
            } else {
                html += 'No open ports';
            }

            html += '</td></tr>';
        });

        html += '</tbody></table></div>';
        resultsDiv.innerHTML = html;
    }

    function updateHostsTable(hosts) {
        // Update the main hosts table if it exists
        const hostsTable = document.querySelector('table.table-striped tbody');
        if (!hostsTable) return;

        if (hosts.length === 0) {
            hostsTable.innerHTML = '<tr><td colspan="6" class="text-center">No hosts discovered yet</td></tr>';
            return;
        }

        let html = '';
        hosts.forEach(host => {
            html += `<tr>
                <td>${host.ip}</td>
                <td>${host.name || 'Unknown'}</td>
                <td>${host.mac}</td>
                <td>${host.vendor || 'Unknown'}</td>
                <td>`;

            if (host.open_ports && host.open_ports.length > 0) {
                html += `<button class="btn btn-sm btn-info" type="button" data-bs-toggle="collapse"
                        data-bs-target="#ports-${host.ip.replace(/\./g, '-')}" aria-expanded="false">
                    Show ${host.open_ports.length} ports
                </button>
                <div class="collapse mt-2" id="ports-${host.ip.replace(/\./g, '-')}">
                    <div class="card card-body">
                        <ul class="list-unstyled mb-0">`;

                host.open_ports.forEach(port => {
                    let service = '';
                    if (port === 21) service = ' (FTP)';
                    else if (port === 22) service = ' (SSH)';
                    else if (port === 23) service = ' (Telnet)';
                    else if (port === 25) service = ' (SMTP)';
                    else if (port === 53) service = ' (DNS)';
                    else if (port === 80) service = ' (HTTP)';
                    else if (port === 443) service = ' (HTTPS)';
                    else if (port === 3389) service = ' (RDP)';

                    html += `<li>${port}${service}</li>`;
                });

                html += `</ul>
                    </div>
                </div>`;
            } else {
                html += 'No open ports';
            }

            html += `</td>
                <td>${new Date().toLocaleTimeString()}</td>
            </tr>`;
        });

        hostsTable.innerHTML = html;
    }

    function addPacketToTable(packet) {
        const tableBody = document.getElementById('packetTableBody');
        if (!tableBody) return;

        // Remove "no packets" row if present
        const noPacketsRow = tableBody.querySelector('tr td[colspan="7"]');
        if (noPacketsRow) {
            tableBody.innerHTML = '';
        }

        // Limit table to 100 rows
        const rows = tableBody.querySelectorAll('tr');
        if (rows.length >= 100) {
            tableBody.removeChild(rows[0]);
        }

        // Create new row
        const row = document.createElement('tr');
        row.classList.add('packet-row');
        row.dataset.packetId = packet.id || Date.now();

        // Format packet info
        let protocol = packet.type;
        if (packet.type === 'http_request') protocol = 'HTTP';
        else if (packet.type === 'dns_query') protocol = 'DNS';
        else if (packet.type === 'tls_handshake') protocol = 'TLS';
        else if (packet.protocol) protocol = packet.protocol;

        let info = '-';
        if (packet.type === 'http_request' && packet.host && packet.url) {
            info = `${packet.method} ${packet.host}${packet.url}`;
        } else if (packet.type === 'dns_query' && packet.query_name) {
            info = `Query: ${packet.query_name}`;
        } else if (packet.type === 'tls_handshake' && packet.sni) {
            info = `SNI: ${packet.sni}`;
        } else if (packet.service) {
            info = packet.service;
        }

        // Add cells
        row.innerHTML = `
            <td>${rows.length + 1}</td>
            <td>${new Date(packet.timestamp * 1000).toLocaleTimeString()}</td>
            <td>${packet.src_ip}${packet.src_port ? ':' + packet.src_port : ''}</td>
            <td>${packet.dst_ip}${packet.dst_port ? ':' + packet.dst_port : ''}</td>
            <td>${protocol}</td>
            <td>${packet.length || '-'}</td>
            <td>${info}</td>
        `;

        // Add to table
        tableBody.appendChild(row);
    }

    function showError(message) {
        console.error(message);
        alert(message);
    }

    function updateTrafficStats(stats) {
        // Update traffic statistics in the dashboard
        document.getElementById('totalPackets').textContent = stats.total_packets.toLocaleString();
        document.getElementById('totalBytes').textContent = formatBytes(stats.total_bytes);
        document.getElementById('packetsPerSecond').textContent = stats.packets_per_second.toFixed(2);
        document.getElementById('bytesPerSecond').textContent = formatBytes(stats.bytes_per_second) + '/s';

        // Update top ports
        const topPortsDiv = document.getElementById('topPorts');
        if (stats.top_ports && stats.top_ports.length > 0) {
            let html = '<ul class="list-group">';
            stats.top_ports.forEach(port => {
                let service = '';
                if (port.port === 21) service = ' (FTP)';
                else if (port.port === 22) service = ' (SSH)';
                else if (port.port === 23) service = ' (Telnet)';
                else if (port.port === 25) service = ' (SMTP)';
                else if (port.port === 53) service = ' (DNS)';
                else if (port.port === 80) service = ' (HTTP)';
                else if (port.port === 443) service = ' (HTTPS)';
                else if (port.port === 3389) service = ' (RDP)';

                html += `<li class="list-group-item d-flex justify-content-between align-items-center">
                    Port ${port.port}${service}
                    <span class="badge bg-primary rounded-pill">${port.count}</span>
                </li>`;
            });
            html += '</ul>';
            topPortsDiv.innerHTML = html;
        } else {
            topPortsDiv.innerHTML = '<p class="text-muted">No port data available yet.</p>';
        }
    }

    function updateTrafficCharts(stats) {
        // Update protocol distribution chart
        if (window.protocolChart) {
            window.protocolChart.destroy();
        }

        if (stats.top_protocols && stats.top_protocols.length > 0) {
            const protocolCtx = document.getElementById('protocolChart').getContext('2d');
            const labels = stats.top_protocols.map(p => p.protocol);
            const data = stats.top_protocols.map(p => p.count);

            window.protocolChart = new Chart(protocolCtx, {
                type: 'pie',
                data: {
                    labels: labels,
                    datasets: [{
                        data: data,
                        backgroundColor: [
                            '#FF6384', '#36A2EB', '#FFCE56', '#4BC0C0', '#9966FF',
                            '#FF9F40', '#8AC249', '#EA526F', '#23B5D3', '#279AF1'
                        ]
                    }]
                },
                options: {
                    responsive: true,
                    plugins: {
                        legend: {
                            position: 'right'
                        }
                    }
                }
            });
        }

        // Update top talkers chart
        if (window.talkersChart) {
            window.talkersChart.destroy();
        }

        if (stats.top_talkers && stats.top_talkers.length > 0) {
            const talkersCtx = document.getElementById('talkersChart').getContext('2d');
            const labels = stats.top_talkers.map(t => t.ip);
            const data = stats.top_talkers.map(t => t.bytes_sent);

            window.talkersChart = new Chart(talkersCtx, {
                type: 'bar',
                data: {
                    labels: labels,
                    datasets: [{
                        label: 'Bytes Sent',
                        data: data,
                        backgroundColor: '#36A2EB'
                    }]
                },
                options: {
                    responsive: true,
                    scales: {
                        y: {
                            beginAtZero: true
                        }
                    }
                }
            });
        }
    }

    function updateAnomalyAlerts(anomalies) {
        if (!anomalies || anomalies.length === 0) {
            return;
        }

        const anomalyAlertsDiv = document.getElementById('anomalyAlerts');
        let html = '';

        anomalies.forEach(anomaly => {
            const timestamp = new Date(anomaly.timestamp * 1000).toLocaleTimeString();

            // Determine alert severity
            let alertClass = 'alert-warning';
            let severity = 'Warning';

            if (anomaly.type && anomaly.type.includes('_anomaly')) {
                alertClass = 'alert-danger';
                severity = 'Critical';
            } else if (anomaly.z_score && anomaly.z_score > 5) {
                alertClass = 'alert-danger';
                severity = 'Critical';
            } else if (anomaly.subtype && (
                anomaly.subtype.includes('scan') ||
                anomaly.subtype.includes('flood') ||
                anomaly.subtype.includes('injection')
            )) {
                alertClass = 'alert-danger';
                severity = 'Critical';
            }

            // Create alert HTML
            html += `<div class="alert ${alertClass} alert-dismissible fade show" role="alert">
                <div class="d-flex align-items-center">
                    <div class="me-2">
                        <span class="badge bg-${alertClass === 'alert-danger' ? 'danger' : 'warning'}">${severity}</span>
                    </div>
                    <div>
                        <strong>${anomaly.metric || anomaly.type || anomaly.subtype || 'Anomaly'}:</strong>
                        ${anomaly.description} (${timestamp})
                    </div>
                </div>
                <button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button>
            </div>`;

            // Show desktop notification if enabled
            if (window.notificationsEnabled && Notification.permission === 'granted') {
                const notificationTitle = `${severity}: ${anomaly.metric || anomaly.type || 'Anomaly'}`;
                const notification = new Notification(notificationTitle, {
                    body: anomaly.description,
                    icon: '/static/img/alert-icon.png'
                });

                // Close notification after 5 seconds
                setTimeout(() => notification.close(), 5000);
            }
        });

        // Add new alerts to the top
        anomalyAlertsDiv.innerHTML = html + anomalyAlertsDiv.innerHTML;

        // Limit the number of alerts shown
        const maxAlerts = 10;
        const alerts = anomalyAlertsDiv.querySelectorAll('.alert');
        if (alerts.length > maxAlerts) {
            for (let i = maxAlerts; i < alerts.length; i++) {
                alerts[i].remove();
            }
        }

        // Update alert counter in navbar
        const alertCounter = document.getElementById('alertCounter');
        if (alertCounter) {
            const currentCount = parseInt(alertCounter.textContent || '0');
            alertCounter.textContent = currentCount + anomalies.length;
            alertCounter.classList.remove('d-none');
        }

        // Play alert sound if enabled
        if (window.soundAlertsEnabled) {
            const alertSound = document.getElementById('alertSound');
            if (alertSound) {
                alertSound.play().catch(e => console.error('Error playing alert sound:', e));
            }
        }
    }

    // Setup desktop notifications
    function setupNotifications() {
        // Check if browser supports notifications
        if (!('Notification' in window)) {
            console.log('This browser does not support desktop notifications');
            return;
        }

        // Check if permission is already granted
        if (Notification.permission === 'granted') {
            window.notificationsEnabled = true;
            return;
        }

        // Request permission
        const enableNotificationsBtn = document.getElementById('enableNotifications');
        if (enableNotificationsBtn) {
            enableNotificationsBtn.addEventListener('click', function() {
                Notification.requestPermission().then(permission => {
                    if (permission === 'granted') {
                        window.notificationsEnabled = true;
                        enableNotificationsBtn.classList.add('btn-success');
                        enableNotificationsBtn.classList.remove('btn-outline-secondary');
                        enableNotificationsBtn.textContent = 'Notifications Enabled';

                        // Show test notification
                        const notification = new Notification('Notifications Enabled', {
                            body: 'You will now receive alerts for important events',
                            icon: '/static/img/alert-icon.png'
                        });

                        // Close notification after 3 seconds
                        setTimeout(() => notification.close(), 3000);
                    }
                });
            });
        }
    }

    // Setup sound alerts
    function setupSoundAlerts() {
        const enableSoundBtn = document.getElementById('enableSound');
        if (enableSoundBtn) {
            // Check if sound alerts are enabled in localStorage
            window.soundAlertsEnabled = localStorage.getItem('sound_alerts_enabled') === 'true';

            // Update button state
            if (window.soundAlertsEnabled) {
                enableSoundBtn.classList.add('btn-success');
                enableSoundBtn.classList.remove('btn-outline-secondary');
                enableSoundBtn.textContent = 'Sound Alerts Enabled';
            }

            // Add event listener
            enableSoundBtn.addEventListener('click', function() {
                window.soundAlertsEnabled = !window.soundAlertsEnabled;
                localStorage.setItem('sound_alerts_enabled', window.soundAlertsEnabled);

                if (window.soundAlertsEnabled) {
                    enableSoundBtn.classList.add('btn-success');
                    enableSoundBtn.classList.remove('btn-outline-secondary');
                    enableSoundBtn.textContent = 'Sound Alerts Enabled';

                    // Play test sound
                    const alertSound = document.getElementById('alertSound');
                    if (alertSound) {
                        alertSound.play().catch(e => console.error('Error playing alert sound:', e));
                    }
                } else {
                    enableSoundBtn.classList.remove('btn-success');
                    enableSoundBtn.classList.add('btn-outline-secondary');
                    enableSoundBtn.textContent = 'Enable Sound Alerts';
                }
            });
        }
    }

    // Initialize notification systems
    setupNotifications();
    setupSoundAlerts();

    function formatBytes(bytes, decimals = 2) {
        if (bytes === 0) return '0 Bytes';

        const k = 1024;
        const dm = decimals < 0 ? 0 : decimals;
        const sizes = ['Bytes', 'KB', 'MB', 'GB', 'TB', 'PB', 'EB', 'ZB', 'YB'];

        const i = Math.floor(Math.log(bytes) / Math.log(k));

        return parseFloat((bytes / Math.pow(k, i)).toFixed(dm)) + ' ' + sizes[i];
    }
});
