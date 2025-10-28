#!/usr/bin/env python3
"""
PortGuard SocketIO Handlers
Real-time communication between backend and frontend
"""

def create_socket_handlers(socketio, port_monitor, detector, logger):
    """Create SocketIO event handlers"""
    
    @socketio.on('request_ports')
    def handle_request_ports():
        """Handle request for current ports data"""
        try:
            ports_data = port_monitor.scan_ports()
            socketio.emit('ports_update', ports_data)
        except Exception as e:
            socketio.emit('error', {'message': f'Error getting ports: {str(e)}'})
    
    @socketio.on('request_connections')
    def handle_request_connections():
        """Handle request for current connections data"""
        try:
            connections_data = port_monitor.get_active_connections()
            
            # Analyze each connection for threats
            flagged_connections = []
            for conn in connections_data:
                threat_level = detector.analyze_connection(conn)
                conn['threat_level'] = threat_level
                if threat_level > 0:
                    conn['threat_reason'] = detector.get_threat_reason(conn)
                    flagged_connections.append(conn)
            
            socketio.emit('connections_update', connections_data)
            
            if flagged_connections:
                socketio.emit('threats_detected', flagged_connections)
                
        except Exception as e:
            socketio.emit('error', {'message': f'Error getting connections: {str(e)}'})
    
    @socketio.on('request_stats')
    def handle_request_stats():
        """Handle request for network statistics"""
        try:
            stats = port_monitor.get_network_stats()
            connection_history = port_monitor.get_connection_history()
            threat_summary = detector.get_threat_summary()
            
            socketio.emit('stats_update', {
                'network_stats': stats,
                'connection_history': connection_history,
                'threat_summary': threat_summary
            })
        except Exception as e:
            socketio.emit('error', {'message': f'Error getting stats: {str(e)}'})
    
    @socketio.on('request_incidents')
    def handle_request_incidents():
        """Handle request for recent incidents"""
        try:
            incidents = logger.get_recent_incidents(50)
            socketio.emit('incidents_update', incidents)
        except Exception as e:
            socketio.emit('error', {'message': f'Error getting incidents: {str(e)}'})
    
    @socketio.on('block_ip')
    def handle_block_ip(data):
        """Handle IP blocking request"""
        try:
            from core.defense import DefenseManager
            defense = DefenseManager()
            
            ip = data.get('ip')
            reason = data.get('reason', 'Blocked via PortGuard dashboard')
            
            if not ip:
                socketio.emit('defense_result', {
                    'success': False,
                    'message': 'IP address is required'
                })
                return
            
            result = defense.block_ip(ip, reason)
            logger.log_defense_action(result)
            
            socketio.emit('defense_result', result)
            
        except Exception as e:
            socketio.emit('defense_result', {
                'success': False,
                'message': f'Error blocking IP: {str(e)}'
            })
    
    @socketio.on('terminate_process')
    def handle_terminate_process(data):
        """Handle process termination request"""
        try:
            from core.defense import DefenseManager
            defense = DefenseManager()
            
            pid = data.get('pid')
            process_name = data.get('process_name', '')
            
            if not pid:
                socketio.emit('defense_result', {
                    'success': False,
                    'message': 'Process ID is required'
                })
                return
            
            result = defense.terminate_process(int(pid), process_name)
            logger.log_defense_action(result)
            
            socketio.emit('defense_result', result)
            
        except Exception as e:
            socketio.emit('defense_result', {
                'success': False,
                'message': f'Error terminating process: {str(e)}'
            })
    
    @socketio.on('quarantine_port')
    def handle_quarantine_port(data):
        """Handle port quarantine request"""
        try:
            from core.defense import DefenseManager
            defense = DefenseManager()
            
            port = data.get('port')
            protocol = data.get('protocol', 'tcp')
            
            if not port:
                socketio.emit('defense_result', {
                    'success': False,
                    'message': 'Port number is required'
                })
                return
            
            result = defense.quarantine_port(int(port), protocol)
            logger.log_defense_action(result)
            
            socketio.emit('defense_result', result)
            
        except Exception as e:
            socketio.emit('defense_result', {
                'success': False,
                'message': f'Error quarantining port: {str(e)}'
            })
    
    @socketio.on('add_whitelist')
    def handle_add_whitelist(data):
        """Handle adding IP to whitelist"""
        try:
            ip = data.get('ip')
            
            if not ip:
                socketio.emit('whitelist_result', {
                    'success': False,
                    'message': 'IP address is required'
                })
                return
            
            success = detector.add_to_whitelist(ip)
            
            if success:
                logger.log_system_event(f"Added IP {ip} to whitelist via dashboard")
            
            socketio.emit('whitelist_result', {
                'success': success,
                'message': f'IP {ip} {"added to" if success else "failed to add to"} whitelist'
            })
            
        except Exception as e:
            socketio.emit('whitelist_result', {
                'success': False,
                'message': f'Error adding to whitelist: {str(e)}'
            })
    
    @socketio.on('remove_whitelist')
    def handle_remove_whitelist(data):
        """Handle removing IP from whitelist"""
        try:
            ip = data.get('ip')
            
            if not ip:
                socketio.emit('whitelist_result', {
                    'success': False,
                    'message': 'IP address is required'
                })
                return
            
            success = detector.remove_from_whitelist(ip)
            
            if success:
                logger.log_system_event(f"Removed IP {ip} from whitelist via dashboard")
            
            socketio.emit('whitelist_result', {
                'success': success,
                'message': f'IP {ip} {"removed from" if success else "failed to remove from"} whitelist'
            })
            
        except Exception as e:
            socketio.emit('whitelist_result', {
                'success': False,
                'message': f'Error removing from whitelist: {str(e)}'
            })
    
    @socketio.on('get_defense_status')
    def handle_get_defense_status():
        """Handle request for defense system status"""
        try:
            from core.defense import DefenseManager
            defense = DefenseManager()
            
            status = defense.get_defense_status()
            socketio.emit('defense_status', status)
            
        except Exception as e:
            socketio.emit('error', {'message': f'Error getting defense status: {str(e)}'})
    
    @socketio.on('ping')
    def handle_ping():
        """Handle ping for connection testing"""
        socketio.emit('pong', {'timestamp': int(time.time())})
    
    return socketio