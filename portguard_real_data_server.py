#!/usr/bin/env python3
"""
PortGuard Real Data Server
Complete standalone server providing real network security monitoring
"""

import os
import sys
import json
import threading
import time
from datetime import datetime
from flask import Flask, jsonify, request
from flask_socketio import SocketIO
import psutil
import socket

# Import core modules
from core.monitor import PortMonitor
from core.detect import MaliciousDetector

# Create Flask app
app = Flask(__name__)
app.config['SECRET_KEY'] = 'portguard_real_data_2024'
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

# Initialize core components
port_monitor = PortMonitor()
detector = MaliciousDetector()

# Global monitoring state
monitoring_active = False
monitoring_thread = None

def monitoring_loop():
    """Real-time monitoring loop providing live data"""
    global monitoring_active
    
    while monitoring_active:
        try:
            # Get real-time port data
            ports_data = port_monitor.scan_ports()
            
            # Get real-time connection data
            connections_data = port_monitor.get_active_connections()
            
            # Analyze connections for threats
            for conn in connections_data:
                threat_level = detector.analyze_connection(conn)
                conn['threat_level'] = threat_level
                conn['threat_reason'] = detector.get_threat_reason(conn)
            
            # Emit real-time updates
            socketio.emit('real_data_update', {
                'ports': ports_data,
                'connections': connections_data,
                'timestamp': datetime.now().isoformat()
            })
            
            # Emit threats if detected
            threats = [conn for conn in connections_data if conn.get('threat_level', 0) > 0]
            if threats:
                socketio.emit('threats_detected', threats)
            
            time.sleep(2)  # Update every 2 seconds
            
        except Exception as e:
            print(f"Monitoring error: {e}")
            time.sleep(5)

# Serve the dashboard
@app.route('/')
def dashboard():
    """Serve the real data dashboard"""
    try:
        with open('portguard_real_data_dashboard.html', 'r', encoding='utf-8') as f:
            return f.read()
    except FileNotFoundError:
        return """
        <html>
        <head><title>PortGuard - Dashboard Not Found</title></head>
        <body>
            <h1>PortGuard Dashboard Not Found</h1>
            <p>Please ensure portguard_real_data_dashboard.html exists in the current directory.</p>
        </body>
        </html>
        """, 404

# API Routes for Real Data
@app.route('/api/real/ports')
def api_real_ports():
    """Get real open ports data"""
    try:
        ports = port_monitor.scan_ports()
        return jsonify({
            'data': ports,
            'count': len(ports),
            'timestamp': datetime.now().isoformat()
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/real/connections')
def api_real_connections():
    """Get real active connections"""
    try:
        connections = port_monitor.get_active_connections()
        
        # Add threat analysis
        for conn in connections:
            threat_level = detector.analyze_connection(conn)
            conn['threat_level'] = threat_level
            
        return jsonify({
            'data': connections,
            'count': len(connections),
            'timestamp': datetime.now().isoformat()
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/real/threats')
def api_real_threats():
    """Get detected threats"""
    try:
        connections = port_monitor.get_active_connections()
        threats = [conn for conn in connections if detector.analyze_connection(conn) > 0]
        
        return jsonify({
            'data': threats,
            'count': len(threats),
            'timestamp': datetime.now().isoformat()
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/real/stats')
def api_real_stats():
    """Get real-time network statistics"""
    try:
        stats = port_monitor.get_network_stats()
        return jsonify({
            'data': stats,
            'timestamp': datetime.now().isoformat()
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/block-ip', methods=['POST'])
def block_ip():
    """Block an IP address"""
    try:
        data = request.get_json()
        ip = data.get('ip')
        
        if not ip:
            return jsonify({'error': 'IP address required'}), 400
            
        success = detector.add_to_whitelist(ip)
        return jsonify({'success': success, 'ip': ip})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/kill-process', methods=['POST'])
def kill_process():
    """Kill process by port"""
    try:
        data = request.get_json()
        port = data.get('port')
        
        if not port:
            return jsonify({'error': 'Port required'}), 400
            
        success = port_monitor.kill_process_by_port(port)
        return jsonify({'success': success, 'port': port})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/block-port', methods=['POST'])
def block_port():
    """Block a specific port"""
    try:
        data = request.get_json()
        port = data.get('port')
        protocol = data.get('protocol', 'tcp')
        process_name = data.get('process_name', 'Unknown')
        
        if not port:
            return jsonify({'error': 'Port required'}), 400
            
        # Add to blocked ports list
        success = detector.add_to_blocked_ports(port, protocol)
        
        if success:
            print(f"🔒 Blocked port {port}/{protocol} (Process: {process_name})")
            return jsonify({
                'success': True, 
                'port': port, 
                'protocol': protocol,
                'message': f'Port {port}/{protocol} blocked successfully'
            })
        else:
            return jsonify({
                'success': False, 
                'port': port, 
                'message': 'Failed to block port'
            })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# WebSocket Events
@socketio.on('connect')
def handle_connect():
    """Handle client connection"""
    print(f"Client connected: {request.sid}")
    if monitoring_active:
        socketio.emit('monitoring_status', {'status': 'active'})

@socketio.on('disconnect')
def handle_disconnect():
    """Handle client disconnection"""
    print(f"Client disconnected: {request.sid}")

@socketio.on('start_monitoring')
def handle_start_monitoring():
    """Start real-time monitoring"""
    global monitoring_active
    
    if not monitoring_active:
        monitoring_active = True
        thread = threading.Thread(target=monitoring_loop, daemon=True)
        thread.start()
        
    socketio.emit('monitoring_status', {'status': 'started'})

@socketio.on('stop_monitoring')
def handle_stop_monitoring():
    """Stop real-time monitoring"""
    global monitoring_active
    
    monitoring_active = False
    socketio.emit('monitoring_status', {'status': 'stopped'})

if __name__ == '__main__':
    print("=" * 70)
    print("🛡️  PortGuard Real Data Server")
    print("=" * 70)
    print("Starting real-time network security monitoring...")
    print("Dashboard: http://localhost:5000")
    print("API Endpoints:")
    print("  - GET /api/real/ports")
    print("  - GET /api/real/connections")
    print("  - GET /api/real/threats")
    print("  - GET /api/real/stats")
    print("=" * 70)
    
    # Ensure data directory exists
    os.makedirs('data', exist_ok=True)
    
    # Start monitoring
    monitoring_active = True
    thread = threading.Thread(target=monitoring_loop, daemon=True)
    thread.start()
    
    # Run server
    socketio.run(app, host='0.0.0.0', port=5000, debug=False)
