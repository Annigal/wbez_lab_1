// HTML escaping utility for user data
function escapeHtml(unsafe) {
  if (typeof unsafe !== 'string') {
    return unsafe;
  }
  return unsafe
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

// Sanitize user data before sending in responses
function sanitizeUserData(userData) {
  if (!userData) return userData;
  
  const sanitized = {};
  for (const [key, value] of Object.entries(userData)) {
    if (typeof value === 'string') {
      sanitized[key] = escapeHtml(value);
    } else {
      sanitized[key] = value;
    }
  }
  return sanitized;
}

module.exports = { escapeHtml, sanitizeUserData };