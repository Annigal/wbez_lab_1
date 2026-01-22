// Password reset token model for sysadmin workflow
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const RESET_TOKENS_DIR = path.join(__dirname, '..', 'password-resets');

// Ensure directory exists
if (!fs.existsSync(RESET_TOKENS_DIR)) {
  fs.mkdirSync(RESET_TOKENS_DIR, { recursive: true });
}

class PasswordResetToken {
  static generateToken(userId, username) {
    const token = crypto.randomBytes(32).toString('hex');
    const expiresAt = new Date(Date.now() + 60 * 60 * 1000); // 1 hour expiration
    const createdAt = new Date();
    
    // Create token data
    const tokenData = {
      userId,
      username,
      token,
      expiresAt: expiresAt.toISOString(),
      createdAt: createdAt.toISOString()
    };
    
    // Save to file named by username
    const filename = `${username}-${Date.now()}.json`;
    const filepath = path.join(RESET_TOKENS_DIR, filename);
    
    fs.writeFileSync(filepath, JSON.stringify(tokenData, null, 2));
    
    return { token, filepath };
  }

  static validateToken(token) {
    // Read all token files and find matching token
    const files = fs.readdirSync(RESET_TOKENS_DIR);
    
    for (const file of files) {
      if (file.endsWith('.json')) {
        const filepath = path .join(RESET_TOKENS_DIR, file);
        try {
          const tokenData = JSON.parse(fs.readFileSync(filepath, 'utf8'));
          
          // Check if token matches and is not expired
          if (tokenData.token === token) {
            const expiresAt = new Date(tokenData.expiresAt);
            if (new Date() > expiresAt) {
              // Token expired, remove file
              fs.unlinkSync(filepath);
              return null;
            }
            return tokenData.userId;
          }
        } catch (error) {
          // Invalid file, skip it
          continue;
        }
      }
    }
    
    return null;
  }

  static invalidateToken(token) {
    // Find and remove the token file
    const files = fs.readdirSync(RESET_TOKENS_DIR);
    
    for (const file of files) {
      if (file.endsWith('.json')) {
        const filepath = path.join(RESET_TOKENS_DIR, file);
        try {
          const tokenData = JSON.parse(fs.readFileSync(filepath, 'utf8'));
          if (tokenData.token === token) {
            fs.unlinkSync(filepath);
            return true;
          }
        } catch (error) {
          continue;
        }
      }
    }
    return false;
  }

  static cleanupExpiredTokens() {
    const now = new Date();
    const files = fs.readdirSync(RESET_TOKENS_DIR);
    
    for (const file of files) {
      if (file.endsWith('.json')) {
        const filepath = path.join(RESET_TOKENS_DIR, file);
        try {
          const tokenData = JSON.parse(fs.readFileSync(filepath, 'utf8'));
          const expiresAt = new Date(tokenData.expiresAt);
          
          if (now > expiresAt) {
            fs.unlinkSync(filepath);
          }
        } catch (error) {
          // Remove invalid files
          fs.unlinkSync(filepath);
        }
      }
    }
  }
}

// Cleanup expired tokens every 10 minutes
setInterval(() => {
  PasswordResetToken.cleanupExpiredTokens();
}, 10 * 60 * 1000);

module.exports = PasswordResetToken;