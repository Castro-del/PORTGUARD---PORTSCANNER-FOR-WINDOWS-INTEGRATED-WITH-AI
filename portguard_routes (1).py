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
        return render_template('logs.html')
    
    @app.route('/api/ports')
    def get_ports():
        """API endpoint to get current open ports"""
        try:
            ports_data = port_monitor.scan_ports()
            return jsonify({
                'success': True,
                'data': ports_data,
                'timestamp': datetime.now().isoformat()
            })
        except Exception as e:
            return jsonify({
                'success': False,
                'error': str(e),
                'timestamp': datetime.now().isoformat()
            }), 500
    
    @app.route('/api/connections')
    def get_connections():
        """API endpoint to get active connections"""
        try:
            connections_data = port_monitor.get_active_connections()
            
            # Analyze each connection for threats
            for conn in connections_data:
                threat_level = detector.analyze_connection(conn)
                conn['threat_level'] = threat_level
                if threat_level > 0:
                    conn['threat_reason'] = detector.get_threat_reason(conn)
            
            return jsonify({
                'success': True,
                'data': connections_data,
                'timestamp': datetime.now().isoformat()
            })
        except Exception as e:
            return jsonify({
                'success': False,
                'error': str(e),
                'timestamp': datetime.now().isoformat()
            }), 500
    
    @app.route('/api/network-stats')
    def get_network_stats():
        """API endpoint to get network statistics"""
        try:
            stats = port_monitor.get_network_stats()
            connection_history = port_monitor.get_connection_history()
            threat_summary = detector.get_threat_summary()
            
            return jsonify({
                'success': True,
                'data': {
                    'network_stats': stats,
                    'connection_history': connection_history,
                    'threat_summary': threat_summary
                },
                'timestamp': datetime.now().isoformat()
            })
        except Exception as e:
            return jsonify({
                'success': False,
                'error': str(e),
                'timestamp': datetime.now().isoformat()
            }), 500
    
    @app.route('/api/incidents')
    def get_incidents():
        """API endpoint to get recent security incidents"""
        try:
            limit = request.args.get('limit', 50, type=int)
            incidents = logger.get_recent_incidents(limit)
            
            return jsonify({
                'success': True,
                'data': incidents,
                'count': len(incidents),
                'timestamp': datetime.now().isoformat()
            })
        except Exception as e:
            return jsonify({
                'success': False,
                'error': str(e),
                'timestamp': datetime.now().isoformat()
            }), 500
    
    @app.route('/api/activity-summary')
    def get_activity_summary():
        """API endpoint to get activity summary"""
        try:
            hours = request.args.get('hours', 24, type=int)
            summary = logger.get_activity_summary(hours)
            
            return jsonify({
                'success': True,
                'data': summary,
                'timestamp': datetime.now().isoformat()
            })
        except Exception as e:
            return jsonify({
                'success': False,
                'error': str(e),
                'timestamp': datetime.now().isoformat()
            }), 500
    
    @app.route('/api/defense/block-ip', methods=['POST'])
    def block_ip():
        """API endpoint to block an IP address"""
        try:
            from core.defense import DefenseManager
            defense = DefenseManager()
            
            data = request.get_json()
            ip = data.get('ip')
            reason = data.get('reason', 'Manual block via PortGuard')
            
            if not ip:
                return jsonify({
                    'success': False,
                    'error': 'IP address is required'
                }), 400
            
            result = defense.block_ip(ip, reason)
            
            # Log the defense action
            logger.log_defense_action(result)
            
            return jsonify(result)
            
        except Exception as e:
            return jsonify({
                'success': False,
                'error': str(e),
                'timestamp': datetime.now().isoformat()
            }), 500
    
    @app.route('/api/defense/unblock-ip', methods=['POST'])
    def unblock_ip():
        """API endpoint to unblock an IP address"""
        try:
            from core.defense import DefenseManager
            defense = DefenseManager()
            
            data = request.get_json()
            ip = data.get('ip')
            
            if not ip:
                return jsonify({
                    'success': False,
                    'error': 'IP address is required'
                }), 400
            
            result = defense.unblock_ip(ip)
            
            # Log the defense action
            logger.log_defense_action(result)
            
            return jsonify(result)
            
        except Exception as e:
            return jsonify({
                'success': False,
                'error': str(e),
                'timestamp': datetime.now().isoformat()
            }), 500
    
    @app.route('/api/defense/terminate-process', methods=['POST'])
    def terminate_process():
        """API endpoint to terminate a process"""
        try:
            from core.defense import DefenseManager
            defense = DefenseManager()
            
            data = request.get_json()
            pid = data.get('pid')
            process_name = data.get('process_name', '')
            
            if not pid:
                return jsonify({
                    'success': False,
                    'error': 'Process ID is required'
                }), 400
            
            result = defense.terminate_process(int(pid), process_name)
            
            # Log the defense action
            logger.log_defense_action(result)
            
            return jsonify(result)
            
        except Exception as e:
            return jsonify({
                'success': False,
                'error': str(e),
                'timestamp': datetime.now().isoformat()
            }), 500
    
    @app.route('/api/defense/quarantine-port', methods=['POST'])
    def quarantine_port():
        """API endpoint to quarantine a port"""
        try:
            from core.defense import DefenseManager
            defense = DefenseManager()
            
            data = request.get_json()
            port = data.get('port')
            protocol = data.get('protocol', 'tcp')
            
            if not port:
                return jsonify({
                    'success': False,
                    'error': 'Port number is required'
                }), 400
            
            result = defense.quarantine_port(int(port), protocol)
            
            # Log the defense action
            logger.log_defense_action(result)
            
            return jsonify(result)
            
        except Exception as e:
            return jsonify({
                'success': False,
                'error': str(e),
                'timestamp': datetime.now().isoformat()
            }), 500
    
    @app.route('/api/defense/release-quarantine', methods=['POST'])
    def release_quarantine():
        """API endpoint to release port from quarantine"""
        try:
            from core.defense import DefenseManager
            defense = DefenseManager()
            
            data = request.get_json()
            port = data.get('port')
            protocol = data.get('protocol', 'tcp')
            
            if not port:
                return jsonify({
                    'success': False,
                    'error': 'Port number is required'
                }), 400
            
            result = defense.release_quarantine(int(port), protocol)
            
            # Log the defense action
            logger.log_defense_action(result)
            
            return jsonify(result)
            
        except Exception as e:
            return jsonify({
                'success': False,
                'error': str(e),
                'timestamp': datetime.now().isoformat()
            }), 500
    
    @app.route('/api/defense/status')
    def get_defense_status():
        """API endpoint to get defense system status"""
        try:
            from core.defense import DefenseManager
            defense = DefenseManager()
            
            status = defense.get_defense_status()
            
            return jsonify({
                'success': True,
                'data': status,
                'timestamp': datetime.now().isoformat()
            })
        except Exception as e:
            return jsonify({
                'success': False,
                'error': str(e),
                'timestamp': datetime.now().isoformat()
            }), 500
    
    @app.route('/api/whitelist/add', methods=['POST'])
    def add_to_whitelist():
        """API endpoint to add IP to whitelist"""
        try:
            data = request.get_json()
            ip = data.get('ip')
            
            if not ip:
                return jsonify({
                    'success': False,
                    'error': 'IP address is required'
                }), 400
            
            success = detector.add_to_whitelist(ip)
            
            if success:
                logger.log_system_event(f"Added IP {ip} to whitelist")
            
            return jsonify({
                'success': success,
                'message': f'IP {ip} added to whitelist' if success else 'Failed to add IP to whitelist',
                'timestamp': datetime.now().isoformat()
            })
            
        except Exception as e:
            return jsonify({
                'success': False,
                'error': str(e),
                'timestamp': datetime.now().isoformat()
            }), 500
    
    @app.route('/api/whitelist/remove', methods=['POST'])
    def remove_from_whitelist():
        """API endpoint to remove IP from whitelist"""
        try:
            data = request.get_json()
            ip = data.get('ip')
            
            if not ip:
                return jsonify({
                    'success': False,
                    'error': 'IP address is required'
                }), 400
            
            success = detector.remove_from_whitelist(ip)
            
            if success:
                logger.log_system_event(f"Removed IP {ip} from whitelist")
            
            return jsonify({
                'success': success,
                'message': f'IP {ip} removed from whitelist' if success else 'Failed to remove IP from whitelist',
                'timestamp': datetime.now().isoformat()
            })
            
        except Exception as e:
            return jsonify({
                'success': False,
                'error': str(e),
                'timestamp': datetime.now().isoformat()
            }), 500
    
    @app.route('/api/export-logs')
    def export_logs():
        """API endpoint to export logs"""
        try:
            export_type = request.args.get('type', 'json')
            hours = request.args.get('hours', 24, type=int)
            
            export_file = logger.export_logs(export_type, hours)
            
            if export_file and os.path.exists(export_file):
                return send_file(export_file, as_attachment=True)
            else:
                return jsonify({
                    'success': False,
                    'error': 'Failed to create export file'
                }), 500
                
        except Exception as e:
            return jsonify({
                'success': False,
                'error': str(e),
                'timestamp': datetime.now().isoformat()
            }), 500
    
    @app.route('/api/process-info/<int:pid>')
    def get_process_info(pid):
        """API endpoint to get detailed process information"""
        try:
            process_info = port_monitor.get_process_by_port(pid)
            
            return jsonify({
                'success': True,
                'data': process_info,
                'timestamp': datetime.now().isoformat()
            })
        except Exception as e:
            return jsonify({
                'success': False,
                'error': str(e),
                'timestamp': datetime.now().isoformat()
            }), 500
    
    @app.route('/api/cleanup-rules', methods=['POST'])
    def cleanup_rules():
        """API endpoint to cleanup all PortGuard firewall rules"""
        try:
            from core.defense import DefenseManager
            defense = DefenseManager()
            
            result = defense.cleanup_all_rules()
            
            # Log the cleanup action
            logger.log_defense_action(result)
            
            return jsonify(result)
            
        except Exception as e:
            return jsonify({
                'success': False,
                'error': str(e),
                'timestamp': datetime.now().isoformat()
            }), 500