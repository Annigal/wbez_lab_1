// In-memory user storage (for lab purposes)
// In production, use a proper database
let users = [];
let activeSessions = new Map(); // userId -> token

class User {
  constructor(id, username, passwordHash, role = 'user') {
    this.id = id;
    this.username = username;
    this.passwordHash = passwordHash;
    this.role = role; // 'user' | 'moderator' | 'admin'
    this.lastLogin = null;
  }

  static async create(username, passwordHash, role = 'user') {
    const id = users.length + 1;
    const user = new User(id, username, passwordHash, role);
    users.push(user);
    return user;
  }

  static findByUsername(username) {
    return users.find(user => user.username === username);
  }

  static findById(id) {
    return users.find(user => user.id === parseInt(id));
  }

  static getAll() {
    return users;
  }

  static updateLastLogin(id) {
    const user = this.findById(id);
    if (user) {
      user.lastLogin = new Date();
    }
  }

  static async updatePassword(id, newPassword) {
    const user = this.findById(id);
    if (user) {
      const bcrypt = require('bcryptjs');
      user.passwordHash = await bcrypt.hash(newPassword, 10);
      return true;
    }
    return false;
  }

  // Session management
  static setActiveSession(userId, token) {
    activeSessions.set(userId.toString(), token);
  }

  static getActiveSession(userId) {
    return activeSessions.get(userId.toString());
  }

  static invalidateSession(userId) {
    activeSessions.delete(userId.toString());
  }

  static isSessionActive(userId, token) {
    const activeToken = activeSessions.get(userId.toString());
    return activeToken === token;
  }

  // Token refresh management
  static setRefreshToken(userId, refreshToken) {
    // In a real app, you'd store this securely
    // For lab purposes, we'll use the same session storage
    activeSessions.set(`refresh_${userId.toString()}`, refreshToken);
  }

  static getRefreshToken(userId) {
    return activeSessions.get(`refresh_${userId.toString()}`);
  }

  static invalidateRefreshToken(userId) {
    activeSessions.delete(`refresh_${userId.toString()}`);
  }
}

module.exports = User;