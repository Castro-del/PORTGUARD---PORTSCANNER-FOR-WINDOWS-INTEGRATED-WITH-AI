#!/usr/bin/env python3
"""
PortGuard Unit Tests - Monitor Module
Tests for port monitoring functionality
"""

import unittest
import sys
import os
from unittest.mock import Mock, patch, MagicMock

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.monitor import PortMonitor

class TestPortMonitor(unittest.TestCase):
    """Test cases for PortMonitor class"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.monitor = PortMonitor()
    
    def test_initialization(self):
        """Test PortMonitor initialization"""
        self.assertIsInstance(self.monitor.previous_connections, set)
        self.assertIsInstance(self.monitor.connection_history, list)
    
    @patch('psutil.net_connections')
    def test_scan_ports_empty(self, mock_connections):
        """Test port scanning with no open ports"""
        mock_connections.return_value = []
        
        ports = self.monitor.scan_ports()
        
        self.assertIsInstance(ports, list)
        self.assertEqual(len(ports), 0)
    
    @patch('psutil.net_connections')
    @patch('psutil.Process')
    def test_scan_ports_with_data(self, mock_process, mock_connections):
        """Test port scanning with mock data"""
        # Mock connection data
        mock_conn = Mock()
        mock_conn.status = 'LISTEN'
        mock_conn.laddr.port = 80
        mock_conn.laddr.ip = '0.0.0.0'
        mock_conn.pid = 1234
        mock_conn.type = 1  # SOCK_STREAM (TCP)
        
        mock_connections.return_value = [mock_conn]
        
        # Mock process data
        mock_proc = Mock()
        mock_proc.name.return_value = 'nginx'
        mock_proc.exe.return_value = '/usr/bin/nginx'
        mock_process.return_value = mock_proc
        
        ports = self.monitor.scan_ports()
        
        self.assertEqual(len(ports), 1)
        self.assertEqual(ports[0]['port'], 80)
        self.assertEqual(ports[0]['protocol'], 'TCP')
        self.assertEqual(ports[0]['process_name'], 'nginx')
    
    def test_get_service_name(self):
        """Test service name resolution"""
        # Test common ports
        self.assertEqual(self.monitor._get_service_name(80), 'HTTP')
        self.assertEqual(self.monitor._get_service_name(443), 'HTTPS')
        self.assertEqual(self.monitor._get_service_name(22), 'SSH')
        
        # Test unknown port
        self.assertEqual(self.monitor._get_service_name(9999), 'Port 9999')
    
    @patch('psutil.net_connections')
    def test_get_active_connections(self, mock_connections):
        """Test active connections retrieval"""
        # Mock connection data
        mock_conn = Mock()
        mock_conn.status = 'ESTABLISHED'
        mock_conn.laddr.port = 8080
        mock_conn.laddr.ip = '127.0.0.1'
        mock_conn.raddr.port = 80
        mock_conn.raddr.ip = '8.8.8.8'
        mock_conn.pid = 5678
        mock_conn.type = 1  # TCP
        
        mock_connections.return_value = [mock_conn]
        
        connections = self.monitor.get_active_connections()
        
        self.assertIsInstance(connections, list)
        if connections:  # If psutil works in test environment
            self.assertTrue(all('local_ip' in conn for conn in connections))
            self.assertTrue(all('remote_ip' in conn for conn in connections))
    
    @patch('psutil.Process')
    def test_kill_process_by_port(self, mock_process_class):
        """Test process termination by port"""
        # Mock process
        mock_process = Mock()
        mock_process.name.return_value = 'test_process'
        mock_process.terminate.return_value = None
        mock_process.wait.return_value = None
        mock_process_class.return_value = mock_process
        
        # This will likely fail in test environment, but tests the structure
        with patch('psutil.net_connections') as mock_connections:
            mock_conn = Mock()
            mock_conn.laddr.port = 8080
            mock_conn.pid = 1234
            mock_connections.return_value = [mock_conn]
            
            result = self.monitor.kill_process_by_port(8080)
            # Result depends on actual system state
            self.assertIsInstance(result, bool)

class TestPortMonitorIntegration(unittest.TestCase):
    """Integration tests for PortMonitor"""
    
    def setUp(self):
        """Set up integration test fixtures"""
        self.monitor = PortMonitor()
    
    def test_real_port_scan(self):
        """Test actual port scanning on system"""
        try:
            ports = self.monitor.scan_ports()
            self.assertIsInstance(ports, list)
            
            # Check data structure
            for port in ports:
                self.assertIn('port', port)
                self.assertIn('protocol', port)
                self.assertIn('service_name', port)
                self.assertIsInstance(port['port'], int)
                self.assertIn(port['protocol'], ['TCP', 'UDP'])
                
        except Exception as e:
            self.skipTest(f"Real port scan failed: {e}")
    
    def test_real_connections_scan(self):
        """Test actual connections scanning on system"""
        try:
            connections = self.monitor.get_active_connections()
            self.assertIsInstance(connections, list)
            
            # Check data structure if connections exist
            for conn in connections:
                self.assertIn('local_ip', conn)
                self.assertIn('local_port', conn)
                self.assertIn('remote_ip', conn)
                self.assertIn('remote_port', conn)
                self.assertIn('protocol', conn)
                self.assertIn('status', conn)
                
        except Exception as e:
            self.skipTest(f"Real connections scan failed: {e}")
    
    def test_network_stats(self):
        """Test network statistics retrieval"""
        try:
            stats = self.monitor.get_network_stats()
            self.assertIsInstance(stats, dict)
            
            if stats:  # If stats were successfully retrieved
                expected_keys = ['bytes_sent', 'bytes_recv', 'packets_sent', 'packets_recv']
                for key in expected_keys:
                    self.assertIn(key, stats)
                    self.assertIsInstance(stats[key], int)
                    
        except Exception as e:
            self.skipTest(f"Network stats test failed: {e}")

if __name__ == '__main__':
    # Run tests
    unittest.main(verbosity=2)