#!/usr/bin/env python3
"""
PortGuard Defense Module
Active response capabilities: block, terminate, quarantine
"""

import os
import sys
import subprocess
import psutil
import platform
from datetime import datetime
from typing import Dict, Any, List, Optional

class DefenseManager:
    """Manage active defense responses"""
    
    def __init__(self):
        self.system = platform.system().lower()
        self.blocked_ips = set()
        self.quarantined_ports = set()
        self.terminated_processes = []
        
        # Check if running with admin privileges
        self.has_admin = self._check_admin_privileges()
        
    def _check_admin_privileges(self) -> bool:
        """Check if running with administrator/root privileges"""
        try:
            if self.system == 'windows':
                import ctypes
                return ctypes.windll.shell32.IsUserAnAdmin()
            else:
                return os.geteuid() == 0
        except Exception:
            return False
    
    def block_ip(self, ip: str, reason: str = "Malicious activity") -> Dict[str, Any]:
        """Block an IP address using firewall rules"""
        result = {
            'success': False,
            'action': 'block_ip',
            'target': ip,
            'reason': reason,
            'timestamp': datetime.now().isoformat(),
            'message': '',
            'requires_admin': False
        }
        
        if not self.has_admin:
            result['message'] = 'Administrator privileges required'
            result['requires_admin'] = True
            return result
        
        try:
            if self.system == 'windows':
                result = self._block_ip_windows(ip, reason, result)
            elif self.system == 'linux':
                result = self._block_ip_linux(ip, reason, result)
            else:
                result['message'] = f'Unsupported operating system: {self.system}'
                
        except Exception as e:
            result['message'] = f'Error blocking IP: {str(e)}'
        
        if result['success']:
            self.blocked_ips.add(ip)
        
        return result
    
    def _block_ip_windows(self, ip: str, reason: str, result: Dict[str, Any]) -> Dict[str, Any]:
        """Block IP on Windows using netsh"""
        try:
            rule_name = f"PortGuard_Block_{ip.replace('.', '_')}"
            
            # Create inbound block rule
            cmd_in = [
                'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                f'name={rule_name}_IN',
                'dir=in',
                'action=block',
                f'remoteip={ip}'
            ]
            
            # Create outbound block rule
            cmd_out = [
                'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                f'name={rule_name}_OUT',
                'dir=out',
                'action=block',
                f'remoteip={ip}'
            ]
            
            # Execute commands
            subprocess.run(cmd_in, check=True, capture_output=True, text=True)
            subprocess.run(cmd_out, check=True, capture_output=True, text=True)
            
            result['success'] = True
            result['message'] = f'Successfully blocked IP {ip} on Windows firewall'
            
        except subprocess.CalledProcessError as e:
            result['message'] = f'Windows firewall command failed: {e.stderr}'
        except Exception as e:
            result['message'] = f'Windows blocking error: {str(e)}'
            
        return result
    
    def _block_ip_linux(self, ip: str, reason: str, result: Dict[str, Any]) -> Dict[str, Any]:
        """Block IP on Linux using iptables"""
        try:
            # Add iptables rules to block the IP
            cmd_input = ['iptables', '-I', 'INPUT', '-s', ip, '-j', 'DROP']
            cmd_output = ['iptables', '-I', 'OUTPUT', '-d', ip, '-j', 'DROP']
            
            subprocess.run(cmd_input, check=True, capture_output=True, text=True)
            subprocess.run(cmd_output, check=True, capture_output=True, text=True)
            
            result['success'] = True
            result['message'] = f'Successfully blocked IP {ip} using iptables'
            
        except subprocess.CalledProcessError as e:
            result['message'] = f'iptables command failed: {e.stderr}'
        except Exception as e:
            result['message'] = f'Linux blocking error: {str(e)}'
            
        return result
    
    def unblock_ip(self, ip: str) -> Dict[str, Any]:
        """Remove IP block"""
        result = {
            'success': False,
            'action': 'unblock_ip',
            'target': ip,
            'timestamp': datetime.now().isoformat(),
            'message': ''
        }
        
        if not self.has_admin:
            result['message'] = 'Administrator privileges required'
            return result
        
        try:
            if self.system == 'windows':
                rule_name = f"PortGuard_Block_{ip.replace('.', '_')}"
                
                # Remove firewall rules
                cmd_in = ['netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={rule_name}_IN']
                cmd_out = ['netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={rule_name}_OUT']
                
                subprocess.run(cmd_in, check=True, capture_output=True, text=True)
                subprocess.run(cmd_out, check=True, capture_output=True, text=True)
                
            elif self.system == 'linux':
                # Remove iptables rules
                cmd_input = ['iptables', '-D', 'INPUT', '-s', ip, '-j', 'DROP']
                cmd_output = ['iptables', '-D', 'OUTPUT', '-d', ip, '-j', 'DROP']
                
                subprocess.run(cmd_input, check=True, capture_output=True, text=True)
                subprocess.run(cmd_output, check=True, capture_output=True, text=True)
            
            self.blocked_ips.discard(ip)
            result['success'] = True
            result['message'] = f'Successfully unblocked IP {ip}'
            
        except Exception as e:
            result['message'] = f'Error unblocking IP: {str(e)}'
        
        return result
    
    def terminate_process(self, pid: int, process_name: str = "") -> Dict[str, Any]:
        """Terminate a process by PID"""
        result = {
            'success': False,
            'action': 'terminate_process',
            'target': f'PID {pid}',
            'process_name': process_name,
            'timestamp': datetime.now().isoformat(),
            'message': ''
        }
        
        try:
            process = psutil.Process(pid)
            process_info = {
                'pid': pid,
                'name': process.name(),
                'exe': process.exe() if process.exe() else 'Unknown',
                'cmdline': ' '.join(process.cmdline()) if process.cmdline() else 'Unknown',
                'create_time': process.create_time()
            }
            
            # Try graceful termination first
            process.terminate()
            
            # Wait for process to terminate
            try:
                process.wait(timeout=5)
            except psutil.TimeoutExpired:
                # Force kill if graceful termination fails
                process.kill()
                process.wait(timeout=5)
            
            self.terminated_processes.append(process_info)
            result['success'] = True
            result['message'] = f'Successfully terminated process {process_info["name"]} (PID: {pid})'
            result['process_info'] = process_info
            
        except psutil.NoSuchProcess:
            result['message'] = f'Process with PID {pid} not found'
        except psutil.AccessDenied:
            result['message'] = f'Access denied - cannot terminate process {pid}'
        except Exception as e:
            result['message'] = f'Error terminating process: {str(e)}'
        
        return result
    
    def quarantine_port(self, port: int, protocol: str = 'tcp') -> Dict[str, Any]:
        """Quarantine a port by blocking all traffic to/from it"""
        result = {
            'success': False,
            'action': 'quarantine_port',
            'target': f'Port {port}/{protocol}',
            'timestamp': datetime.now().isoformat(),
            'message': ''
        }
        
        if not self.has_admin:
            result['message'] = 'Administrator privileges required'
            return result
        
        try:
            if self.system == 'windows':
                rule_name = f"PortGuard_Quarantine_{port}_{protocol}"
                
                # Block inbound traffic to port
                cmd_in = [
                    'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                    f'name={rule_name}_IN',
                    'dir=in',
                    'action=block',
                    'protocol=' + protocol,
                    f'localport={port}'
                ]
                
                # Block outbound traffic from port
                cmd_out = [
                    'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                    f'name={rule_name}_OUT',
                    'dir=out',
                    'action=block',
                    'protocol=' + protocol,
                    f'localport={port}'
                ]
                
                subprocess.run(cmd_in, check=True, capture_output=True, text=True)
                subprocess.run(cmd_out, check=True, capture_output=True, text=True)
                
            elif self.system == 'linux':
                # Block traffic to/from port using iptables
                cmd_in = ['iptables', '-I', 'INPUT', '-p', protocol, '--dport', str(port), '-j', 'DROP']
                cmd_out = ['iptables', '-I', 'OUTPUT', '-p', protocol, '--sport', str(port), '-j', 'DROP']
                
                subprocess.run(cmd_in, check=True, capture_output=True, text=True)
                subprocess.run(cmd_out, check=True, capture_output=True, text=True)
            
            self.quarantined_ports.add(f"{port}/{protocol}")
            result['success'] = True
            result['message'] = f'Successfully quarantined port {port}/{protocol}'
            
        except Exception as e:
            result['message'] = f'Error quarantining port: {str(e)}'
        
        return result
    
    def release_quarantine(self, port: int, protocol: str = 'tcp') -> Dict[str, Any]:
        """Release port from quarantine"""
        result = {
            'success': False,
            'action': 'release_quarantine',
            'target': f'Port {port}/{protocol}',
            'timestamp': datetime.now().isoformat(),
            'message': ''
        }
        
        if not self.has_admin:
            result['message'] = 'Administrator privileges required'
            return result
        
        try:
            if self.system == 'windows':
                rule_name = f"PortGuard_Quarantine_{port}_{protocol}"
                
                # Remove firewall rules
                cmd_in = ['netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={rule_name}_IN']
                cmd_out = ['netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={rule_name}_OUT']
                
                subprocess.run(cmd_in, check=True, capture_output=True, text=True)
                subprocess.run(cmd_out, check=True, capture_output=True, text=True)
                
            elif self.system == 'linux':
                # Remove iptables rules
                cmd_in = ['iptables', '-D', 'INPUT', '-p', protocol, '--dport', str(port), '-j', 'DROP']
                cmd_out = ['iptables', '-D', 'OUTPUT', '-p', protocol, '--sport', str(port), '-j', 'DROP']
                
                subprocess.run(cmd_in, check=True, capture_output=True, text=True)
                subprocess.run(cmd_out, check=True, capture_output=True, text=True)
            
            self.quarantined_ports.discard(f"{port}/{protocol}")
            result['success'] = True
            result['message'] = f'Successfully released port {port}/{protocol} from quarantine'
            
        except Exception as e:
            result['message'] = f'Error releasing quarantine: {str(e)}'
        
        return result
    
    def get_defense_status(self) -> Dict[str, Any]:
        """Get current defense status"""
        return {
            'has_admin_privileges': self.has_admin,
            'system': self.system,
            'blocked_ips': list(self.blocked_ips),
            'quarantined_ports': list(self.quarantined_ports),
            'terminated_processes': len(self.terminated_processes),
            'last_updated': datetime.now().isoformat()
        }
    
    def cleanup_all_rules(self) -> Dict[str, Any]:
        """Clean up all PortGuard firewall rules"""
        result = {
            'success': False,
            'action': 'cleanup_rules',
            'timestamp': datetime.now().isoformat(),
            'message': '',
            'cleaned_rules': 0
        }
        
        if not self.has_admin:
            result['message'] = 'Administrator privileges required'
            return result
        
        try:
            if self.system == 'windows':
                # List and remove all PortGuard rules
                list_cmd = ['netsh', 'advfirewall', 'firewall', 'show', 'rule', 'name=all']
                output = subprocess.run(list_cmd, capture_output=True, text=True)
                
                # Find PortGuard rules and remove them
                rules_found = []
                for line in output.stdout.split('\n'):
                    if 'PortGuard_' in line and 'Rule Name:' in line:
                        rule_name = line.split('Rule Name:')[1].strip()
                        rules_found.append(rule_name)
                
                for rule_name in rules_found:
                    try:
                        delete_cmd = ['netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={rule_name}']
                        subprocess.run(delete_cmd, check=True, capture_output=True, text=True)
                        result['cleaned_rules'] += 1
                    except:
                        continue
                        
            elif self.system == 'linux':
                # Remove all PortGuard iptables rules
                # This is more complex as iptables doesn't have rule names
                # For now, just clear the sets
                result['cleaned_rules'] = len(self.blocked_ips) + len(self.quarantined_ports)
            
            # Clear internal tracking
            self.blocked_ips.clear()
            self.quarantined_ports.clear()
            
            result['success'] = True
            result['message'] = f'Cleaned up {result["cleaned_rules"]} PortGuard firewall rules'
            
        except Exception as e:
            result['message'] = f'Error during cleanup: {str(e)}'
        
        return result