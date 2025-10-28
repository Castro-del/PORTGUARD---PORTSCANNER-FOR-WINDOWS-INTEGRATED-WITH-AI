#!/usr/bin/env python3
"""
PortGuard Real Data Monitor - Quick Start Script
"""

import os
import sys
import subprocess
import webbrowser
import time

def check_dependencies():
    """Check if required dependencies are installed"""
    required_packages = ['flask', 'flask_socketio', 'psutil']
    
    try:
        import flask
        import flask_socketio
        import psutil
        print("✅ All dependencies are installed")
        return True
    except ImportError as e:
        print(f"❌ Missing dependency: {e}")
        print("Installing required packages...")
        
        try:
            subprocess.check_call([sys.executable, '-m', 'pip', 'install'] + required_packages)
            print("✅ Dependencies installed successfully")
            return True
        except subprocess.CalledProcessError:
            print("❌ Failed to install dependencies")
            return False

def start_monitor():
    """Start the real data monitoring system"""
    print("🛡️ Starting PortGuard Real Data Monitor...")
    
    # Check if server file exists
    if not os.path.exists('portguard_real_data_server.py'):
        print("❌ Server file not found!")
        return
    
    # Start the server
    try:
        print("📡 Starting real-time data server...")
        print("🌐 Dashboard: http://localhost:5000")
        print("🔍 Monitoring your actual network in real-time...")
        print("=" * 60)
        
        # Open browser after a short delay
        time.sleep(2)
        webbrowser.open('http://localhost:5000')
        
        # Run the server
        subprocess.run([sys.executable, 'portguard_real_data_server.py'])
        
    except KeyboardInterrupt:
        print("\n⏹️ Shutting down PortGuard...")
    except Exception as e:
        print(f"❌ Error starting monitor: {e}")

if __name__ == '__main__':
    print("=" * 60)
    print("🛡️ PortGuard Real Data Monitor")
    print("=" * 60)
    
    if check_dependencies():
        start_monitor()
    else:
        print("❌ Please install required dependencies manually:")
        print("pip install flask flask-socketio psutil")
        sys.exit(1)
