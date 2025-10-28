#!/usr/bin/env python3
"""
PortGuard Unit Tests - Defense Module
Tests for active defense capabilities
"""

import unittest
import sys
import os
from unittest.mock import Mock, patch, MagicMock

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.defense import DefenseManager

class TestDefenseManager(unittest.TestCase):
    """Test cases for DefenseManager class"""
    
    def setUp(self):
        """Set up test fixtures"""
        with patch('core.defense.platform.system', return_value='linux'):
            self.defense = DefenseManager()
    
    def test_initialization(self):
        """Test DefenseManager initialization"""
        self.assertIsInstance(self.defense.blocked_ips, set)
        self.assertIsInstance(self.defense.quarantined_ports, set)
        self.assertIsInstance(self.defense.terminated_processes, list)
    
    @patch('core.defense.platform.system')
    def test_system_detection(self, mock_system):
        """Test system detection"""
        # Test Windows detection
        mock_system.return_value = 'Windows'
        defense_win = DefenseManager()
        self.assertEqual(defense_win.system, 'windows')
        
        # Test Linux detection
        mock_system.return_value = 'Linux'
        defense_linux = DefenseManager()
        self.assertEqual(defense_linux.system, 'linux')
    
    @patch('core.defense.os.geteuid')
    @patch('core.defense.platform.system')
    def test_admin_privilege_check_linux(self, mock_system, mock_geteuid):
        """Test admin privilege checking on Linux"""
        mock_system.return_value = 'Linux'
        
        # Test with root privileges
        mock_geteuid.return_value = 0
        defense_root = DefenseManager()
        self.assertTrue(defense_root.has_admin)
        
        # Test without root privileges
        mock_geteuid.return_value = 1000
        defense_user = DefenseManager()
        self.assertFalse(defense_user.has_admin)
    
    def test_block_ip_without_admin(self):
        """Test IP blocking without admin privileges"""
        self.defense.has_admin = False
        
        result = self.defense.block_ip('1.2.3.4', 'Test block')
        
        self.assertFalse(result['success'])
        self.assertTrue(result['requires_admin'])
        self.assertIn('Administrator privileges required', result['message'])
    
    @patch('core.defense.subprocess.run')
    def test_block_ip_linux_success(self, mock_subprocess):
        """Test successful IP blocking on Linux"""
        self.defense.has_admin = True
        self.defense.system = 'linux'
        
        # Mock successful subprocess call
        mock_subprocess.return_value = Mock()
        
        result = self.defense.block_ip('1.2.3.4', 'Test block')
        
        self.assertTrue(result['success'])
        self.assertIn('1.2.3.4', self.defense.blocked_ips)
        self.assertEqual(mock_subprocess.call_count, 2)  # INPUT and OUTPUT rules
    
    @patch('core.defense.subprocess.run')
    def test_block_ip_linux_failure(self, mock_subprocess):
        """Test failed IP blocking on Linux"""
        self.defense.has_admin = True
        self.defense.system = 'linux'
        
        # Mock failed subprocess call
        mock_subprocess.side_effect = Exception("iptables not found")
        
        result = self.defense.block_ip('1.2.3.4', 'Test block')
        
        self.assertFalse(result['success'])
        self.assertNotIn('1.2.3.4', self.defense.blocked_ips)
    
    @patch('core.defense.psutil.Process')
    def test_terminate_process_success(self, mock_process_class):
        """Test successful process termination"""
        # Mock process
        mock_process = Mock()
        mock_process.name.return_value = 'malware.exe'
        mock_process.exe.return_value = '/tmp/malware.exe'
        mock_process.cmdline.return_value = ['malware.exe', '--evil']
        mock_process.create_time.return_value = 1625000000
        mock_process.terminate.return_value = None
        mock_process.wait.return_value = None
        mock_process_class.return_value = mock_process
        
        result = self.defense.terminate_process(1234, 'malware.exe')
        
        self.assertTrue(result['success'])
        self.assertIn('Successfully terminated', result['message'])
        self.assertEqual(len(self.defense.terminated_processes), 1)
    
    @patch('core.defense.psutil.Process')
    def test_terminate_process_not_found(self, mock_process_class):
        """Test terminating non-existent process"""
        import psutil
        mock_process_class.side_effect = psutil.NoSuchProcess(1234)
        
        result = self.defense.terminate_process(1234, 'nonexistent.exe')
        
        self.assertFalse(result['success'])
        self.assertIn('not found', result['message'])
    
    @patch('core.defense.psutil.Process')
    def test_terminate_process_access_denied(self, mock_process_class):
        """Test terminating process with access denied"""
        import psutil
        mock_process_class.side_effect = psutil.AccessDenied(1234)
        
        result = self.defense.terminate_process(1234, 'system.exe')
        
        self.assertFalse(result['success'])
        self.assertIn('Access denied', result['message'])
    
    def test_quarantine_port_without_admin(self):
        """Test port quarantine without admin privileges"""
        self.defense.has_admin = False
        
        result = self.defense.quarantine_port(8080, 'tcp')
        
        self.assertFalse(result['success'])
        self.assertIn('Administrator privileges required', result['message'])
    
    @patch('core.defense.subprocess.run')
    def test_quarantine_port_linux_success(self, mock_subprocess):
        """Test successful port quarantine on Linux"""
        self.defense.has_admin = True
        self.defense.system = 'linux'
        
        mock_subprocess.return_value = Mock()
        
        result = self.defense.quarantine_port(8080, 'tcp')
        
        self.assertTrue(result['success'])
        self.assertIn('8080/tcp', self.defense.quarantined_ports)
        self.assertEqual(mock_subprocess.call_count, 2)  # INPUT and OUTPUT rules
    
    def test_get_defense_status(self):
        """Test defense status reporting"""
        # Add some test data
        self.defense.blocked_ips.add('1.2.3.4')
        self.defense.quarantined_ports.add('8080/tcp')
        
        status = self.defense.get_defense_status()
        
        self.assertIsInstance(status, dict)
        self.assertIn('has_admin_privileges', status)
        self.assertIn('system', status)
        self.assertIn('blocked_ips', status)
        self.assertIn('quarantined_ports', status)
        self.assertEqual(len(status['blocked_ips']), 1)
        self.assertEqual(len(status['quarantined_ports']), 1)
    
    @patch('core.defense.subprocess.run')
    def test_cleanup_all_rules_linux(self, mock_subprocess):
        """Test cleanup of all firewall rules on Linux"""
        self.defense.has_admin = True
        self.defense.system = 'linux'
        self.defense.blocked_ips.update(['1.2.3.4', '5.6.7.8'])
        self.defense.quarantined_ports.update(['8080/tcp', '9090/udp'])
        
        mock_subprocess.return_value = Mock()
        
        result = self.defense.cleanup_all_rules()
        
        self.assertTrue(result['success'])
        self.assertEqual(len(self.defense.blocked_ips), 0)
        self.assertEqual(len(self.defense.quarantined_ports), 0)
        self.assertEqual(result['cleaned_rules'], 2)  # 2 IPs + 2 ports

class TestDefenseIntegration(unittest.TestCase):
    """Integration tests for defense capabilities"""
    
    def setUp(self):
        """Set up integration test fixtures"""
        self.defense = DefenseManager()
    
    def test_defense_workflow(self):
        """Test complete defense workflow"""
        # This test verifies the workflow without actually executing commands
        test_ip = '192.168.99.99'
        
        # Step 1: Check initial status
        initial_status = self.defense.get_defense_status()
        self.assertNotIn(test_ip, initial_status['blocked_ips'])
        
        # Step 2: Simulate blocking (without actually blocking)
        if not self.defense.has_admin:
            # Test without admin - should fail gracefully
            result = self.defense.block_ip(test_ip, 'Test block')
            self.assertFalse(result['success'])
            self.assertTrue(result['requires_admin'])
        
        # Step 3: Test status retrieval
        status = self.defense.get_defense_status()
        self.assertIsInstance(status, dict)
        self.assertIn('has_admin_privileges', status)

if __name__ == '__main__':
    unittest.main(verbosity=2)