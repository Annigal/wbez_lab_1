require('dotenv').config();
const express = require('express');
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const User = require('./models/User');
const RefreshToken = require('./models/RefreshToken');
const PasswordResetToken = require('./models/PasswordResetToken');
const { authenticate, authorize } = require('./middleware/auth');
const { logLoginAttempt } = require('./utils/logger');
const { sanitizeUserData } = require('./utils/sanitize');

const app = express();
const PORT = process.env.PORT || 3000;

// Security middleware
// Helmet disabled for lab work to avoid CSP issues with inline scripts
// app.use(helmet());

app.use(cors());
app.use(express.json({ limit: '10mb' }));
app.use(express.static('public'));

// Rate limiting for login attempts (3 attempts per minute)
const loginLimiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute
  max: 3, // limit each IP to 3 requests per windowMs
  message: {
    error: 'Too many login attempts, please try again after a minute'
  },
  standardHeaders: true,
  legacyHeaders: false,
});

// Routes

// Registration
app.post('/register', async (req, res) => {
  try {
    const { username, password, role } = req.body;
    
    // Input validation
    if (!username || !password) {
      return res.status(400).json({ error: 'Username and password are required' });
    }
    
    // Check if user already exists
    if (User.findByUsername(username)) {
      return res.status(409).json({ error: 'Username already exists' });
    }
    
    // Hash password
    const saltRounds = 10;
    const passwordHash = await bcrypt.hash(password, saltRounds);
    
    // Create user (default role is 'user')
    const validRoles = ['user', 'moderator', 'admin'];
    const userRole = validRoles.includes(role) ? role : 'user';
    
    await User.create(username, passwordHash, userRole);
    
    res.status(201).json({ message: 'User registered successfully' });
  } catch (error) {
    console.error('Registration error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Login
app.post('/login', loginLimiter, async (req, res) => {
  try {
    const { username, password } = req.body;
    const ip = req.ip || req.connection.remoteAddress;
    
    // Input validation
    if (!username || !password) {
      logLoginAttempt(username || 'unknown', false, ip);
      return res.status(400).json({ error: 'Username and password are required' });
    }
    
    // Find user
    const user = User.findByUsername(username);
    if (!user) {
      logLoginAttempt(username, false, ip);
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    
    // Verify password
    const isValidPassword = await bcrypt.compare(password, user.passwordHash);
    if (!isValidPassword) {
      logLoginAttempt(username, false, ip);
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    
    // Invalidate any existing session (prevent parallel sessions)
    User.invalidateSession(user.id);
    
    // Update last login
    User.updateLastLogin(user.id);
    
    // Generate JWT token (15 minutes expiration)
    const token = jwt.sign(
      { userId: user.id, role: user.role },
      process.env.JWT_SECRET,
      { expiresIn: '15m' }
    );
    
    // Generate refresh token (7 days expiration)
    const refreshToken = RefreshToken.generateToken(user.id);
    
    // Store active session
    User.setActiveSession(user.id, token);
    
    // Log successful login
    logLoginAttempt(username, true, ip);
    
    const sanitizedUser = sanitizeUserData({
      id: user.id,
      username: user.username,
      role: user.role
    });
    
    res.json({ 
      message: 'Login successful',
      token: token,
      refreshToken: refreshToken,
      user: sanitizedUser
    });
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Protected routes

// Admin route - only accessible by admin users
app.get('/admin', authenticate, authorize(['admin']), (req, res) => {
  res.json({ message: 'Admin panel access granted' });
});

// Moderator route - accessible by moderators and admins
app.get('/moderator', authenticate, authorize(['moderator', 'admin']), (req, res) => {
  res.json({ message: 'Moderator panel access granted' });
});

// User profile route - accessible by all authenticated users
app.get('/profile', authenticate, (req, res) => {
  const user = User.findById(req.user.userId);
  if (!user) {
    return res.status(404).json({ error: 'User not found' });
  }
  
  // Return user data without sensitive information
  const sanitizedUser = sanitizeUserData({
    id: user.id,
    username: user.username,
    role: user.role,
    lastLogin: user.lastLogin
  });
  
  res.json(sanitizedUser);
});

// Token refresh route
app.post('/api/token/refresh', async (req, res) => {
  try {
    const { refreshToken } = req.body;
    
    if (!refreshToken) {
      return res.status(400).json({ error: 'Refresh token is required' });
    }
    
    // Decode the original JWT to get userId (we need to validate it's the same user)
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'Access token required' });
    }
    
    const accessToken = authHeader.substring(7);
    let decoded;
    try {
      decoded = jwt.verify(accessToken, process.env.JWT_SECRET);
    } catch (error) {
      return res.status(401).json({ error: 'Invalid access token' });
    }
    
    // Validate refresh token
    const isValidRefreshToken = RefreshToken.validateToken(decoded.userId, refreshToken);
    if (!isValidRefreshToken) {
      return res.status(401).json({ error: 'Invalid or expired refresh token' });
    }
    
    // Generate new access token
    const newToken = jwt.sign(
      { userId: decoded.userId, role: decoded.role },
      process.env.JWT_SECRET,
      { expiresIn: '15m' }
    );
    
    // Update active session
    User.setActiveSession(decoded.userId, newToken);
    
    res.json({ 
      message: 'Token refreshed successfully',
      token: newToken
    });
  } catch (error) {
    console.error('Token refresh error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Logout route
app.post('/api/logout', authenticate, (req, res) => {
  User.invalidateSession(req.user.userId);
  RefreshToken.invalidateToken(req.user.userId);
  res.json({ message: 'Logged out successfully' });
});

// Password reset request
app.post('/api/password-reset/request', async (req, res) => {
  try {
    const { username } = req.body;
    
    if (!username) {
      return res.status(400).json({ error: 'Username is required' });
    }
    
    const user = User.findByUsername(username);
    if (!user) {
      // Don't reveal if user exists or not for security
      return res.status(200).json({ message: 'If your account exists, you will need to contact system administrator for password reset' });
    }
    
    // Generate password reset token and save to file
    const { token, filepath } = PasswordResetToken.generateToken(user.id, username);
    
    // Log for sysadmin
    console.log(`\n=== PASSWORD RESET REQUEST ===`);
    console.log(`Username: ${username}`);
    console.log(`User ID: ${user.id}`);
    console.log(`Reset Token: ${token}`);
    console.log(`Token file: ${filepath}`);
    console.log(`Expires at: ${new Date(Date.now() + 60 * 60 * 1000).toISOString()}`);
    console.log(`===========================\n`);
    
    res.json({ 
      message: 'Password reset request submitted. Please contact system administrator to obtain your reset token.'
    });
  } catch (error) {
    console.error('Password reset request error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Password reset confirmation
app.post('/api/password-reset/confirm', async (req, res) => {
  try {
    const { token, newPassword } = req.body;
    
    if (!token || !newPassword) {
      return res.status(400).json({ error: 'Token and new password are required' });
    }
    
    if (newPassword.length < 6) {
      return res.status(400).json({ error: 'Password must be at least 6 characters long' });
    }
    
    // Validate token
    const userId = PasswordResetToken.validateToken(token);
    if (!userId) {
      return res.status(400).json({ error: 'Invalid or expired token' });
    }
    
    // Update password
    const passwordUpdated = await User.updatePassword(userId, newPassword);
    if (!passwordUpdated) {
      return res.status(404).json({ error: 'User not found' });
    }
    
    // Invalidate token
    PasswordResetToken.invalidateToken(token);
    
    // Invalidate any active sessions for this user
    User.invalidateSession(userId);
    
    res.json({ message: 'Password has been successfully reset' });
  } catch (error) {
    console.error('Password reset confirm error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Health check
app.get('/health', (req, res) => {
  res.json({ status: 'OK', timestamp: new Date().toISOString() });
});

// Error handling middleware
app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).json({ error: 'Something went wrong!' });
});

// Serve index.html for root path
app.get('/', (req, res) => {
  res.sendFile('index.html', { root: 'public' });
});

// 404 handler
app.use('*', (req, res) => {
  res.status(404).json({ error: 'Route not found' });
});

app.listen(PORT, () => {
  console.log(`Authentication microservice running on port ${PORT}`);
  console.log('Available endpoints:');
  console.log('POST /api/register - Register new user');
  console.log('POST /api/login - Login with credentials');
  console.log('POST /api/token/refresh - Refresh access token');
  console.log('GET /api/profile - Get user profile (authenticated)');
  console.log('GET /api/admin - Admin panel (admin only)');
  console.log('GET /api/moderator - Moderator panel (moderator/admin only)');
  console.log('POST /api/logout - Logout (invalidate session)');
  console.log('POST /api/password-reset/request - Request password reset');
  console.log('POST /api/password-reset/confirm - Confirm password reset');
  console.log('GET /health - Health check');
});

module.exports = app;