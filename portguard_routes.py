#!/usr/bin/env python3
"""
PortGuard Flask Routes
Web interface routes and API endpoints
"""

from flask import render_template, jsonify, request, send_file
from datetime import datetime
import os

def create_routes(app, port_monitor, detector, logger):
    """Create Flask routes"""
    
    @app.route('/')
    def dashboard():
        """Main dashboard page"""
        return render_template('dashboard.html')
    
    @app.route('/logs')
    def logs_page():
        """Forensic logs page"""