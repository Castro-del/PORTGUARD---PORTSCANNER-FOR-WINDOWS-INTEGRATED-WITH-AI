#!/usr/bin/env python3
"""
PortGuard Setup Script
Automated setup and installation script
"""

import os
import sys
import subprocess
import platform
import json
from datetime import datetime

def check_python_version():
    """Check if Python version is compatible"""
    if sys.version_info < (3, 7):
        print("❌ Python 3.7 or higher is required")
        print(f"Current version: {sys.version}")
        return False
    print(f"✅ Python version: {sys.version.split()[0]}")
    return True

def check_admin_privileges():
    """Check if running with administrator privileges"""
    system = platform.system().lower()
    
    try:
        if system == 'windows':
            import ctypes
            is_admin = ctypes.windll.shell32.IsUserAnAdmin()
        else:
            is_admin = os.geteuid() == 0
        
        if is_admin:
            print("✅ Running with administrator privileges")
        else:
            print("⚠️  Not running with administrator privileges")
            print("   Some features may be limited")
        
        return is_admin
    except Exception as e:
        print(f"❌ Error checking privileges: {e}")
        return False

def create_directory_structure():
    """Create necessary directory structure"""
    directories = [
        'data',
        'core',
        'web/templates',
        'web/static/css',
        'web/static/js',
        'tests'
    ]
    
    print("📁 Creating directory structure...")
    for directory in directories:
        os.makedirs(directory, exist_ok=True)
        print(f"   ✅ {directory}")

def install_dependencies():
    """Install Python dependencies"""
    print("📦 Installing Python dependencies...")
    
    try:
        # Check if pip is available
        subprocess.run([sys.executable, '-m', 'pip', '--version'], 
                      check=True, capture_output=True)
        
        # Install requirements
        subprocess.run([sys.executable, '-m', 'pip', 'install', '-r', 'requirements.txt'], 
                      check=True)
        print("✅ Dependencies installed successfully")
        return True
        
    except subprocess.CalledProcessError as e:
        print(f"❌ Failed to install dependencies: {e}")
        return False
    except FileNotFoundError:
        print("❌ pip not found. Please install pip first.")
        return False

def create_sample_data():
    """Create sample configuration and threat intelligence data"""
    print("🗂️  Creating sample data files...")
    
    # Create malicious IPs file if it doesn't exist
    malicious_ips_file = 'data/malicious_ips.json'
    if not os.path.exists(malicious_ips_file):
        sample_data = {
            "malicious_ips": [
                "185.220.101.1", "185.220.101.2", "198.98.51.189",
                "103.224.182.245", "45.148.10.85", "192.42.116.16",
                "89.248.165.146", "141.98.11.245", "167.99.164.160"
            ],
            "malicious_domains": [
                "evil-command-server.com", "malware-c2.net",
                "phishing-bank-site.org", "botnet-command.ru"
            ],
            "last_updated": datetime.now().isoformat(),
            "source": "PortGuard Setup - Sample Data"
        }
        
        with open(malicious_ips_file, 'w') as f:
            json.dump(sample_data, f, indent=2)
        print("   ✅ malicious_ips.json")
    
    # Create whitelist file if it doesn't exist
    whitelist_file = 'data/whitelist.json'
    if not os.path.exists(whitelist_file):
        whitelist_data = {
            "whitelist_ips": [
                "127.0.0.1", "::1", "8.8.8.8", "1.1.1.1", "208.67.222.222"
            ],
            "last_updated": datetime.now().isoformat()
        }
        
        with open(whitelist_file, 'w') as f:
            json.dump(whitelist_data, f, indent=2)
        print("   ✅ whitelist.json")

def check_firewall_tools():
    """Check if required firewall tools are available"""
    system = platform.system().lower()
    
    print("🔥 Checking firewall tools...")
    
    if system == 'windows':
        try:
            result = subprocess.run(['netsh', 'advfirewall', 'show', 'allprofiles'], 
                                  capture_output=True, text=True, timeout=10)
            if result.returncode == 0:
                print("   ✅ Windows Firewall (netsh) is available")
                return True
            else:
                print("   ❌ Windows Firewall is not accessible")
                return False
        except (subprocess.TimeoutExpired, FileNotFoundError):
            print("   ❌ netsh command not found")
            return False
    
    elif system == 'linux':
        try:
            result = subprocess.run(['iptables', '--version'], 
                                  capture_output=True, text=True, timeout=10)
            if result.returncode == 0:
                print("   ✅ iptables is available")
                return True
            else:
                print("   ❌ iptables is not accessible")
                return False
        except (subprocess.TimeoutExpired, FileNotFoundError):
            print("   ❌ iptables not found")
            print("   💡 Install with: sudo apt-get install iptables")
            return False
    
    else:
        print(f"   ⚠️  Firewall tools for {system} are not fully supported")
        return False

def run_basic_tests():
    """Run basic functionality tests"""
    print("🧪 Running basic tests...")
    
    try:
        # Test imports
        from core.monitor import PortMonitor
        from core.detect import MaliciousDetector
        from core.logger import ForensicLogger
        print("   ✅ Core modules import successfully")
        
        # Test basic functionality
        monitor = PortMonitor()
        detector = MaliciousDetector()
        logger = ForensicLogger()
        
        # Test port scanning
        ports = monitor.scan_ports()
        print(f"   ✅ Port scanning works ({len(ports)} ports found)")
        
        # Test connection monitoring
        connections = monitor.get_active_connections()
        print(f"   ✅ Connection monitoring works ({len(connections)} connections found)")
        
        # Test threat detection
        test_connection = {
            'remote_ip': '8.8.8.8',
            'remote_port': 53,
            'local_port': 45678,
            'process_name': 'chrome.exe'
        }
        threat_level = detector.analyze_connection(test_connection)
        print(f"   ✅ Threat detection works (test threat level: {threat_level})")
        
        return True
        
    except Exception as e:
        print(f"   ❌ Basic tests failed: {e}")
        return False

def display_startup_instructions():
    """Display instructions for starting PortGuard"""
    system = platform.system().lower()
    
    print("\n" + "="*60)
    print("🎉 PortGuard Setup Complete!")
    print("="*60)
    
    print("\n📋 How to start PortGuard:")
    
    if system == 'windows':
        print("   1. Open PowerShell or Command Prompt as Administrator")
        print("   2. Navigate to the PortGuard directory")
        print("   3. Run: python app.py")
    else:
        print("   1. Open terminal")
        print("   2. Navigate to the PortGuard directory")
        print("   3. Run: sudo python app.py")
    
    print("\n🌐 Access the dashboard:")
    print("   Open your web browser and go to: http://localhost:5000")
    
    print("\n🛡️  Security Notes:")
    print("   • Administrator privileges are required for firewall operations")
    print("   • Monitor your network responsibly and legally")
    print("   • Review whitelist settings before blocking IPs")
    print("   • Regularly update threat intelligence data")
    
    print("\n📖 Need help?")
    print("   • Read the README.md file for detailed documentation")
    print("   • Check the logs in data/ directory for troubleshooting")
    print("   • Review test files for usage examples")
    
    print("\n" + "="*60)

def main():
    """Main setup function"""
    print("🛡️  PortGuard Setup Script")
    print("="*60)
    
    # Check system requirements
    if not check_python_version():
        sys.exit(1)
    
    is_admin = check_admin_privileges()
    
    # Create directory structure
    create_directory_structure()
    
    # Install dependencies
    if not install_dependencies():
        print("\n❌ Setup failed due to dependency installation errors")
        sys.exit(1)
    
    # Create sample data
    create_sample_data()
    
    # Check firewall tools
    firewall_available = check_firewall_tools()
    
    # Run basic tests
    if not run_basic_tests():
        print("\n⚠️  Setup completed with warnings")
        print("   Some functionality may not work correctly")
    
    # Display final instructions
    display_startup_instructions()
    
    if not is_admin:
        print("\n⚠️  IMPORTANT: Run PortGuard with administrator privileges for full functionality!")
    
    if not firewall_available:
        print("\n⚠️  WARNING: Firewall tools not available - blocking features will be limited!")

if __name__ == '__main__':
    main()