# 🛡️ PortGuard - Real-Time Port Monitoring System

PortGuard is a comprehensive real-time port monitoring and threat detection system that provides:
- Real-time port scanning and monitoring
- Active connection tracking
- Malicious activity detection
- Web-based dashboard interface
- Process management by port

## 🚀 Quick Start

### Method 1: Using the Batch File (Windows)
1. Double-click `run_portguard.bat`
2. The script will automatically install dependencies and start the server
3. Open your browser and go to: `http://localhost:5000`

### Method 2: Manual Setup
1. Install Python 3.7+ if not already installed
2. Open terminal/command prompt in the PortGuard directory
3. Install dependencies:
   ```bash
   pip install -r portguard_requirements.txt
   ```
4. Run the application:
   ```bash
   python portguard_main.py
   ```
5. Access the dashboard at: `http://localhost:5000`

## 📊 Dashboard Features

- **Real-time Updates**: Live monitoring with 2-second refresh intervals
- **Port Scanning**: Detect all open ports and listening services
- **Connection Tracking**: Monitor all active network connections
- **Threat Detection**: Identify suspicious and malicious connections
- **Process Management**: View and manage processes by port
- **Network Statistics**: Visual charts showing network activity

## 🔧 Technical Details

- **Backend**: Python Flask with SocketIO for real-time updates
- **Frontend**: HTML5, CSS3, JavaScript with Chart.js for visualizations
- **Monitoring**: Uses psutil for system-level network monitoring
- **Real-time**: WebSocket connections for live data streaming

## 📁 File Structure

```
PortGuard/
├── portguard_main.py          # Main application entry point
├── portguard_requirements.txt  # Python dependencies
├── run_portguard.bat          # Windows startup script
├── web/
│   ├── templates/
│   │   └── dashboard.html    # Main dashboard interface
│   ├── static/
│   │   ├── css/
│   │   │   └── dashboard.css # Dashboard styling
│   │   └── js/
│   │       └── dashboard.js   # Dashboard JavaScript
├── core/
│   ├── monitor.py            # Port monitoring functionality
│   ├── detect.py             # Threat detection engine
│   └── logger.py             # Logging utilities
├── data/                     # Data storage directory
└── README.md                 # This file
```

## 🌐 Access Points

- **Dashboard**: `http://localhost:5000`
- **API Endpoints**:
  - `/api/ports` - Get open ports
  - `/api/connections` - Get active connections
  - `/api/threats` - Get threat summary

## ⚙️ Configuration

The system automatically starts monitoring when launched. No additional configuration is required for basic usage.

## 🔍 Troubleshooting

1. **Port 5000 already in use**: Change the port in `portguard_main.py`
2. **Permission errors**: Run as administrator on Windows
3. **Missing dependencies**: Run `pip install -r portguard_requirements.txt`
4. **No data showing**: Ensure the monitoring is active (should start automatically)

## 📝 Notes

- The system monitors all network interfaces
- Real-time updates are pushed via WebSocket
- All logs are stored in the `data/` directory
- The dashboard is responsive and works on mobile devices
