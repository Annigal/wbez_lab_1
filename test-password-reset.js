// Тестовый скрипт для проверки восстановления пароля
const request = require('supertest');
const app = require('./server');

describe('Password Reset Functionality', () => {
  let testUser;

  beforeAll(async () => {
    // Создаем тестового пользователя
    await request(app)
      .post('/register')
      .send({ username: 'passwordtest', password: 'oldpassword123' });
    
    testUser = { username: 'passwordtest', password: 'oldpassword123' };
  });

  describe('Password Reset Request', () => {
    test('should generate password reset token for existing user', async () => {
      const res = await request(app)
        .post('/password-reset/request')
        .send({ username: testUser.username });
      
      expect(res.statusCode).toBe(200);
      expect(res.body.message).toBe('Password reset instructions sent');
      expect(res.body.resetToken).toBeDefined();
    });

    test('should not reveal if user exists or not', async () => {
      const res = await request(app)
        .post('/password-reset/request')
        .send({ username: 'nonexistentuser12345' });
      
      expect(res.statusCode).toBe(200);
      expect(res.body.message).toBe('If your account exists, you will receive a password reset link');
    });
  });

  describe('Password Reset Confirmation', () => {
    test('should reset password with valid token', async () => {
      // Сначала получаем токен
      const tokenRes = await request(app)
        .post('/password-reset/request')
        .send({ username: testUser.username });
      
      const resetToken = tokenRes.body.resetToken;
      
      // Затем сбрасываем пароль
      const res = await request(app)
        .post('/password-reset/confirm')
        .send({ token: resetToken, newPassword: 'newpassword123' });
      
      expect(res.statusCode).toBe(200);
      expect(res.body.message).toBe('Password has been successfully reset');
      
      // Проверяем, что старый пароль больше не работает
      const oldLogin = await request(app)
        .post('/login')
        .send({ username: testUser.username, password: testUser.password });
      
      expect(oldLogin.statusCode).toBe(401);
      
      // Проверяем, что новый пароль работает
      const newLogin = await request(app)
        .post('/login')
        .send({ username: testUser.username, password: 'newpassword123' });
      
      expect(newLogin.statusCode).toBe(200);
    });

    test('should reject invalid or expired token', async () => {
      const res = await request(app)
        .post('/password-reset/confirm')
        .send({ token: 'invalidtoken123', newPassword: 'newpass123' });
      
      expect(res.statusCode).toBe(400);
      expect(res.body.error).toBe('Invalid or expired token');
    });

    test('should reject short passwords', async () => {
      const res = await request(app)
        .post('/password-reset/confirm')
        .send({ token: 'anytoken', newPassword: '123' });
      
      expect(res.statusCode).toBe(400);
      expect(res.body.error).toBe('Password must be at least 6 characters long');
    });
  });

  describe('Session Invalidation', () => {
    test('should invalidate active sessions after password reset', async () => {
      // Получаем токен для входа
      const loginRes = await request(app)
        .post('/login')
        .send({ username: testUser.username, password: 'newpassword123' });
      
      const authToken = loginRes.body.token;
      
      // Сбрасываем пароль
      const tokenRes = await request(app)
        .post('/password-reset/request')
        .send({ username: testUser.username });
      
      await request(app)
        .post('/password-reset/confirm')
        .send({ token: tokenRes.body.resetToken, newPassword: 'finalpassword123' });
      
      // Проверяем, что старый токен больше не работает
      const profileRes = await request(app)
        .get('/profile')
        .set('Authorization', `Bearer ${authToken}`);
      
      expect(profileRes.statusCode).toBe(401);
    });
  });
});