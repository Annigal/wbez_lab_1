const jwt = require('jsonwebtoken');
const User = require('../models/User');

// JWT authentication middleware
const authenticate = (req, res, next) => {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Access token required' });
  }

  const token = authHeader.substring(7); // Remove 'Bearer ' prefix

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.user = decoded;
    
    // Check if session is still active (prevent parallel sessions)
    if (!User.isSessionActive(decoded.userId, token)) {
      return res.status(401).json({ error: 'Session expired or invalid' });
    }
    
    next();
  } catch (error) {
    if (error.name === 'TokenExpiredError') {
      // For refresh endpoint, we allow expired tokens to be refreshed
      if (req.originalUrl === '/token/refresh') {
        // Attach the decoded payload even if expired
        const decoded = jwt.decode(token);
        if (decoded) {
          req.user = decoded;
          next();
        } else {
          return res.status(401).json({ error: 'Invalid token' });
        }
      } else {
        return res.status(401).json({ error: 'Token expired' });
      }
    } else {
      return res.status(401).json({ error: 'Invalid token' });
    }
  }
};

// Role-based authorization middleware
const authorize = (roles = []) => {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ error: 'Authentication required' });
    }

    if (roles.length && !roles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Insufficient permissions' });
    }

    next();
  };
};

module.exports = { authenticate, authorize };