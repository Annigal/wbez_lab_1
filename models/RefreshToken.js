// Refresh token model
const crypto = require('crypto');

let refreshTokens = new Map(); // userId -> refreshToken

class RefreshToken {
  static generateToken(userId) {
    const token = crypto.randomBytes(64).toString('hex');
    refreshTokens.set(userId.toString(), token);
    return token;
  }

  static validateToken(userId, token) {
    const storedToken = refreshTokens.get(userId.toString());
    return storedToken === token;
  }

  static invalidateToken(userId) {
    refreshTokens.delete(userId.toString());
  }

  static cleanupExpiredTokens() {
    // In a real app, refresh tokens would have expiration
    // For lab purposes, we'll keep them until logout
  }
}

module.exports = RefreshToken;