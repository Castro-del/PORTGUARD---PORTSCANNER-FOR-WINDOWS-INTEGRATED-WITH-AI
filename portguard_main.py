#!/usr/bin/env python3
"""
PortGuard: Real-Time Port Monitoring with Malicious Detection
Main application entry point
"""

import os
import sys
import threading
import time
from flask import Flask
from flask_socketio import SocketIO
from core.monitor import PortMonitor
from core.detect import MaliciousDetector
from core.logger import ForensicLogger
from web.routes import create_routes
from web.sockets import create_socket_handlers

# Create Flask app
app = Flask(__name__, 
            template_folder='web/templates',
            static_folder='web/static')
app.config['SECRET_KEY'] = 'portguard_secret_key_2024'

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
        logger.log_system_event("PortGuard monitoring started")

def stop_monitoring():
    """Stop the monitoring thread"""
    global monitoring_active
    monitoring_active = False
    logger.log_system_event("PortGuard monitoring stopped")

# Create routes and socket handlers
create_routes(app, port_monitor, detector, logger)
create_socket_handlers(socketio, port_monitor, detector, logger)

# SocketIO event handlers
@socketio.on('connect')
def handle_connect():
    """Handle client connection"""
    print("Client connected to PortGuard dashboard")

@socketio.on('disconnect')
def handle_disconnect():
    """Handle client disconnection"""
    print("Client disconnected from PortGuard dashboard")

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
    os.makedirs('web/templates', exist_ok=True)
    os.makedirs('web/static/css', exist_ok=True)
    os.makedirs('web/static/js', exist_ok=True)
    os.makedirs('core', exist_ok=True)
    os.makedirs('tests', exist_ok=True)
    
    print("=" * 60)
    print("🛡️  PortGuard: Real-Time Port Monitoring System")
    print("=" * 60)
    print("Starting PortGuard dashboard...")
    print("Access the dashboard at: http://localhost:5000")
    print("Press Ctrl+C to stop")
    print("=" * 60)
    
    try:
        # Start monitoring automatically
        start_monitoring()
        
        # Run the Flask-SocketIO app
        socketio.run(app, host='0.0.0.0', port=5000, debug=False)
    except KeyboardInterrupt:
        print("\nShutting down PortGuard...")
        stop_monitoring()
        sys.exit(0)
    except Exception as e:
        print(f"Error starting PortGuard: {e}")
        sys.exit(1)