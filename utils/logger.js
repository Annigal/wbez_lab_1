// Simple logging utility
const fs = require('fs');
const path = require('path');

const logFile = path.join(__dirname, '..', 'logs', 'auth.log');

// Ensure logs directory exists
if (!fs.existsSync(path.dirname(logFile))) {
  fs.mkdirSync(path.dirname(logFile), { recursive: true });
}

const log = (message, level = 'INFO') => {
  const timestamp = new Date().toISOString();
  const logEntry = `[${timestamp}] ${level}: ${message}\n`;
  
  // Write to file
  fs.appendFileSync(logFile, logEntry);
  
  // Also output to console
  console.log(logEntry.trim());
};

const logLoginAttempt = (username, success, ip) => {
  const status = success ? 'SUCCESS' : 'FAILED';
  log(`Login attempt - Username: ${username}, Status: ${status}, IP: ${ip}`, 'AUTH');
};

module.exports = { log, logLoginAttempt };