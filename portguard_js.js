// PortGuard Dashboard JavaScript
// Real-time updates and user interactions

// Global variables
let socket;
let isMonitoring = false;
let currentThreats = [];
let defenseActions = [];

// Initialize dashboard when page loads
document.addEventListener('DOMContentLoaded', function() {
    initializeSocketIO();
    setupEventHandlers();
    requestInitialData();
});

function initializeSocketIO() {
    socket = io();
    
    // Connection events
    socket.on('connect', function() {
        updateConnectionStatus(true);
        console.log('Connected to PortGuard backend');
    });
    
    socket.on('disconnect', function() {
        updateConnectionStatus(false);
        console.log('Disconnected from PortGuard backend');
    });
    
    // Data update events
    socket.on('ports_update', updatePortsTable);
    socket.on('connections_update', updateConnectionsTable);
    socket.on('threats_detected', handleThreatsDetected);
    socket.on('stats_update', updateNetworkStats);
    socket.on('incidents_update', updateIncidentsDisplay);
    
    // Defense action results
    socket.on('defense_result', handleDefenseResult);
    socket.on('whitelist_result', handleWhitelistResult);
    socket.on('defense_status', updateDefenseStatus);
    
    // Monitoring status
    socket.on('monitoring_status