#!/usr/bin/env python3
"""
PortGuard: Standalone Complete GUI Version
Main application entry point using standalone_complete.html
"""

import os
import sys
import threading
import time
import json
from flask import Flask, render_template_string, send_from_directory, jsonify, request
from flask_socketio import SocketIO
from core.monitor import PortMonitor
from core.detect import MaliciousDetector
from core.logger import ForensicLogger

# Create Flask app for standalone mode
app = Flask(__name__, static_folder='.', template_folder='.')
app.config['SECRET_KEY'] = 'portguard_standalone_key_2024'

# Initialize SocketIO
socketio = SocketIO(app, cors_allowed_origins="*")

# Initialize core components
port_monitor = PortMonitor()
detector = MaliciousDetector()
logger = ForensicLogger()

# Global state for monitoring
monitoring_active = False
monitoring_thread = None

def monitoring_loop():
    """Main monitoring loop that runs in background"""
    global monitoring_active
    
    while monitoring_active:
        try:
            # Get current port and connection data
            ports_data = port_monitor.scan_ports()
            connections_data = port_monitor.get_active_connections()
            
            # Run detection on the data
            flagged_connections = []
            for conn in connections_data:
                threat_level = detector.analyze_connection(conn)
                if threat_level > 0:
                    conn['threat_level'] = threat_level
                    conn['threat_reason'] = detector.get_threat_reason(conn)
                    flagged_connections.append(conn)
                    
                    # Log suspicious activity
                    logger.log_incident(conn, threat_level)
            
            # Emit real-time updates via SocketIO
            socketio.emit('ports_update', ports_data)
            socketio.emit('connections_update', connections_data)
            if flagged_connections:
                socketio.emit('threats_detected', flagged_connections)
            
            time.sleep(2)  # Update every 2 seconds
            
        except Exception as e:
            logger.log_error(f"Monitoring loop error: {str(e)}")
            time.sleep(5)

def start_monitoring():
    """Start the monitoring thread"""
    global monitoring_active, monitoring_thread
    
    if not monitoring_active:
        monitoring_active = True
        monitoring_thread = threading.Thread(target=monitoring_loop, daemon=True)
        monitoring_thread.start()
        logger.log_system_event("PortGuard standalone monitoring started")

def stop_monitoring():
    """Stop the monitoring thread"""
    global monitoring_active
    monitoring_active = False
    logger.log_system_event("PortGuard standalone monitoring stopped")

# Routes for standalone mode
@app.route('/')
def standalone_dashboard():
    """Serve the standalone real HTML file"""
    try:
        with open('portguard_standalone_real.html', 'r', encoding='utf-8') as f:
            content = f.read()
        return content
    except FileNotFoundError:
        return """
        <html>
        <head><title>PortGuard - File Not Found</title></head>
        <body>
            <h1>PortGuard Standalone Real File Not Found</h1>
            <p>Please ensure portguard_standalone_real.html exists in the current directory.</p>
        </body>
        </html>
        """, 404

@app.route('/api/ports')
def api_ports():
    """API endpoint for port data"""
    try:
        ports_data = port_monitor.scan_ports()
        return jsonify(ports_data)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/connections')
def api_connections():
    """API endpoint for connection data"""
    try:
        connections_data = port_monitor.get_active_connections()
        
        # Add threat analysis to each connection
        for conn in connections_data:
            threat_level = detector.analyze_connection(conn)
            conn['threat_level'] = threat_level
            
        return jsonify(connections_data)
    except Exception as e:
        return jsonify({'error': str(e)}), 500
def api_connections():
    """API endpoint for connection data"""
    try:
        connections_data = port_monitor.get_active_connections()
        return jsonify(connections_data)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/threats')
def api_threats():
    """API endpoint for threat summary"""
    try:
        threat_summary = detector.get_threat_summary()
        return jsonify(threat_summary)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/network-stats')
def api_network_stats():
    """API endpoint for network statistics"""
    try:
        stats = port_monitor.get_network_stats()
        return jsonify(stats)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/whitelist', methods=['POST'])
def add_to_whitelist():
    """Add IP to whitelist"""
    try:
        data = request.get_json()
        ip = data.get('ip')
        if ip:
            success = detector.add_to_whitelist(ip)
            return jsonify({'success': success})
        return jsonify({'error': 'IP address required'}), 400
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/whitelist/<ip>', methods=['DELETE'])
def remove_from_whitelist(ip):
    """Remove IP from whitelist"""
    try:
        success = detector.remove_from_whitelist(ip)
        return jsonify({'success': success})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/process/<int:port>')
def get_process_info(port):
    """Get process information for a specific port"""
    try:
        process_info = port_monitor.get_process_by_port(port)
        return jsonify(process_info)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/kill-process/<int:port>', methods=['POST'])
def kill_process(port):
    """Kill process using a specific port"""
    try:
        success = port_monitor.kill_process_by_port(port)
        return jsonify({'success': success})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# SocketIO event handlers
@socketio.on('connect')
def handle_connect():
    """Handle client connection"""
    print("Client connected to PortGuard standalone dashboard")

@socketio.on('disconnect')
def handle_disconnect():
    """Handle client disconnection"""
    print("Client disconnected from PortGuard standalone dashboard")

@socketio.on('start_monitoring')
def handle_start_monitoring():
    """Start monitoring when requested by client"""
    start_monitoring()
    socketio.emit('monitoring_status', {'status': 'started'})

@socketio.on('stop_monitoring')
def handle_stop_monitoring():
    """Stop monitoring when requested by client"""
    stop_monitoring()
    socketio.emit('monitoring_status', {'status': 'stopped'})

if __name__ == '__main__':
    # Ensure directories exist
    os.makedirs('data', exist_ok=True)
    os.makedirs('core', exist_ok=True)
    
    print("=" * 60)
    print("🛡️  PortGuard: Standalone Complete GUI")
    print("=" * 60)
    print("Starting PortGuard standalone dashboard...")
    print("Access the dashboard at: http://localhost:5000")
    print("Press Ctrl+C to stop")
    print("=" * 60)
    
    try:
        # Start monitoring automatically
        start_monitoring()
        
        # Run the Flask-SocketIO app
        socketio.run(app, host='0.0.0.0', port=5001, debug=False)
    except KeyboardInterrupt:
        print("\nShutting down PortGuard...")
        stop_monitoring()
        sys.exit(0)
    except Exception as e:
        print(f"Error starting PortGuard: {e}")
        sys.exit(1)
