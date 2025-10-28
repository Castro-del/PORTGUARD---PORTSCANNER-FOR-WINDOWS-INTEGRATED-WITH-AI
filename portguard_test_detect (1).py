#!/usr/bin/env python3
"""
PortGuard Unit Tests - Detection Module
Tests for malicious detection engine
"""

import unittest
import sys
import os
import tempfile
import json
from unittest.mock import Mock, patch

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.detect import MaliciousDetector

class TestMaliciousDetector(unittest.TestCase):
    """Test cases for MaliciousDetector class"""
    
    def setUp(self):
        """Set up test fixtures"""
        # Create temporary directory for test data
        self.test_dir = tempfile.mkdtemp()
        
        # Mock the data directory
        with patch('core.detect.os.makedirs'):
            with patch('core.detect.os.path.exists', return_value=False):
                self.detector = MaliciousDetector()
    
    def test_initialization(self):
        """Test MaliciousDetector initialization"""
        self.assertIsInstance(self.detector.malicious_ips, set)
        self.assertIsInstance(self.detector.whitelist_ips, set)
        self.assertIsInstance(self.detector.suspicious_ports, set)
        self.assertIsInstance(self.detector.high_risk_ports, set)
    
    def test_known_malicious_ip_detection(self):
        """Test detection of known malicious IPs"""
        # Add test malicious IP
        test_ip = "185.220.101.1"
        self.detector.malicious_ips.add(test_ip)
        
        # Create test connection
        connection = {
            'remote_ip': test_ip,
            'remote_port': 80,
            'local_port': 8080,
            'process_name': 'test_process'
        }
        
        threat_level = self.detector.analyze_connection(connection)
        
        self.assertEqual(threat_level, 2)  # Should be malicious
        self.assertIn('threat_details', connection)
    
    def test_whitelisted_ip_bypass(self):
        """Test that whitelisted IPs bypass detection"""
        # Add IP to both malicious and whitelist
        test_ip = "8.8.8.8"
        self.detector.malicious_ips.add(test_ip)
        self.detector.whitelist_ips.add(test_ip)
        
        connection = {
            'remote_ip': test_ip,
            'remote_port': 80,
            'local_port': 8080,
            'process_name': 'test_process'
        }
        
        threat_level = self.detector.analyze_connection(connection)
        
        self.assertEqual(threat_level, 0)  # Should be safe due to whitelist
    
    def test_high_risk_port_detection(self):
        """Test detection of high-risk ports"""
        connection = {
            'remote_ip': '1.2.3.4',
            'remote_port': 31337,  # Back Orifice port
            'local_port': 8080,
            'process_name': 'test_process'
        }
        
        threat_level = self.detector.analyze_connection(connection)
        
        self.assertEqual(threat_level, 2)  # Should be malicious
    
    def test_suspicious_port_detection(self):
        """Test detection of suspicious ports"""
        connection = {
            'remote_ip': '1.2.3.4',
            'remote_port': 3389,  # RDP port
            'local_port': 8080,
            'process_name': 'test_process'
        }
        
        threat_level = self.detector.analyze_connection(connection)
        
        self.assertGreaterEqual(threat_level, 1)  # Should be at least suspicious
    
    def test_private_ip_geographic_analysis(self):
        """Test that private IPs are considered safe"""
        # Test various private IP ranges
        private_ips = ['127.0.0.1', '10.0.0.1', '192.168.1.1', '172.16.0.1']
        
        for ip in private_ips:
            threat_level = self.detector._analyze_geographic(ip)
            self.assertEqual(threat_level, 0, f"Private IP {ip} should be safe")
    
    def test_suspicious_process_detection(self):
        """Test detection of suspicious process names"""
        suspicious_processes = [
            'nc.exe',
            'mimikatz.exe', 
            'temp_12345.exe',
            'a1b2c3d4e5f6789012345678901234567890.exe'  # MD5-like name
        ]
        
        for process in suspicious_processes:
            threat_level = self.detector._analyze_process(process)
            self.assertGreaterEqual(threat_level, 1, f"Process {process} should be suspicious")
    
    def test_behavioral_analysis_connection_flooding(self):
        """Test detection of connection flooding"""
        test_ip = '1.2.3.4'
        
        # Simulate many connections from same IP
        for _ in range(60):  # Exceed threshold
            self.detector.connection_counts[test_ip] += 1
        
        connection = {
            'remote_ip': test_ip,
            'remote_port': 80,
            'local_port': 8080,
            'process_name': 'test_process'
        }
        
        threat_level = self.detector._analyze_behavior(connection)
        
        self.assertGreaterEqual(threat_level, 1)  # Should be suspicious
    
    def test_high_data_transfer_detection(self):
        """Test detection of high data transfer volumes"""
        connection = {
            'remote_ip': '1.2.3.4',
            'remote_port': 80,
            'local_port': 8080,
            'process_name': 'test_process',
            'bytes_sent': 10 * 1024 * 1024,  # 10MB - above threshold
            'bytes_recv': 5 * 1024 * 1024    # 5MB
        }
        
        threat_level = self.detector._analyze_behavior(connection)
        
        self.assertGreaterEqual(threat_level, 1)  # Should be suspicious
    
    def test_whitelist_management(self):
        """Test whitelist add/remove functionality"""
        test_ip = '192.168.1.100'
        
        # Test adding to whitelist
        with patch('builtins.open', create=True) as mock_open:
            mock_open.return_value.__enter__.return_value.write = Mock()
            result = self.detector.add_to_whitelist(test_ip)
            
            self.assertTrue(result)
            self.assertIn(test_ip, self.detector.whitelist_ips)
        
        # Test removing from whitelist
        with patch('builtins.open', create=True) as mock_open:
            mock_open.return_value.__enter__.return_value.write = Mock()
            result = self.detector.remove_from_whitelist(test_ip)
            
            self.assertTrue(result)
            self.assertNotIn(test_ip, self.detector.whitelist_ips)
    
    def test_threat_intelligence_update(self):
        """Test threat intelligence updating"""
        new_ips = ['10.0.0.1', '10.0.0.2']
        new_domains = ['evil.com', 'malware.net']
        
        with patch('builtins.open', create=True) as mock_open:
            mock_open.return_value.__enter__.return_value.write = Mock()
            self.detector.update_threat_intelligence(new_ips, new_domains)
            
            for ip in new_ips:
                self.assertIn(ip, self.detector.malicious_ips)
            
            for domain in new_domains:
                self.assertIn(domain, self.detector.malicious_domains)
    
    def test_get_threat_summary(self):
        """Test threat summary generation"""
        # Add some test data
        self.detector.malicious_ips.update(['1.1.1.1', '2.2.2.2'])
        self.detector.whitelist_ips.update(['8.8.8.8'])
        self.detector.connection_counts['suspicious_ip'] = 20
        
        summary = self.detector.get_threat_summary()
        
        self.assertIsInstance(summary, dict)
        self.assertIn('total_malicious_ips', summary)
        self.assertIn('total_whitelist_ips', summary)
        self.assertIn('last_updated', summary)
        self.assertEqual(summary['total_malicious_ips'], 2)
        self.assertEqual(summary['total_whitelist_ips'], 1)

class TestDetectionRules(unittest.TestCase):
    """Test specific detection rules and edge cases"""
    
    def setUp(self):
        """Set up test fixtures"""
        with patch('core.detect.os.makedirs'):
            with patch('core.detect.os.path.exists', return_value=False):
                self.detector = MaliciousDetector()
    
    def test_tor_exit_node_detection(self):
        """Test detection of Tor exit nodes"""
        # Simulate Tor exit node IP pattern
        tor_ip = "185.220.101.5"
        
        threat_level = self.detector._analyze_geographic(tor_ip)
        
        self.assertGreaterEqual(threat_level, 1)  # Should be suspicious
    
    def test_botnet_c2_detection(self):
        """Test detection of botnet command and control servers"""
        # Test high-risk IRC ports commonly used by botnets
        connection = {
            'remote_ip': '1.2.3.4',
            'remote_port': 6667,  # IRC port
            'local_port': 8080,
            'process_name': 'suspicious.exe'
        }
        
        threat_level = self.detector.analyze_connection(connection)
        
        self.assertEqual(threat_level, 2)  # Should be malicious
    
    def test_backdoor_port_detection(self):
        """Test detection of common backdoor ports"""
        backdoor_ports = [31337, 12345, 1243]  # Back Orifice, NetBus, SubSeven
        
        for port in backdoor_ports:
            connection = {
                'remote_ip': '1.2.3.4',
                'remote_port': port,
                'local_port': 8080,
                'process_name': 'legitimate.exe'
            }
            
            threat_level = self.detector.analyze_connection(connection)
            
            self.assertEqual(threat_level, 2, f"Backdoor port {port} should be malicious")
    
    def test_legitimate_connection_safety(self):
        """Test that legitimate connections are marked safe"""
        legitimate_connection = {
            'remote_ip': '8.8.8.8',  # Google DNS
            'remote_port': 53,       # DNS port
            'local_port': 45678,
            'process_name': 'chrome.exe',
            'bytes_sent': 1024,
            'bytes_recv': 2048
        }
        
        # Add to whitelist
        self.detector.whitelist_ips.add('8.8.8.8')
        
        threat_level = self.detector.analyze_connection(legitimate_connection)
        
        self.assertEqual(threat_level, 0)  # Should be safe
    
    def test_edge_case_empty_connection(self):
        """Test handling of empty/malformed connection data"""
        empty_connection = {}
        
        # Should not crash and return safe level
        threat_level = self.detector.analyze_connection(empty_connection)
        
        self.assertEqual(threat_level, 0)
    
    def test_edge_case_none_values(self):
        """Test handling of None values in connection data"""
        connection_with_nones = {
            'remote_ip': None,
            'remote_port': None,
            'local_port': 8080,
            'process_name': None
        }
        
        # Should not crash
        threat_level = self.detector.analyze_connection(connection_with_nones)
        
        self.assertEqual(threat_level, 0)

if __name__ == '__main__':
    unittest.main(verbosity=2)