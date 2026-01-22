// Тестовый скрипт для проверки автоматического обновления токенов
const request = require('supertest');
const app = require('./server');

describe('Token Refresh Functionality', () => {
  let testUser;
  let accessToken;
  let refreshToken;

  beforeAll(async () => {
    // Создаем тестового пользователя
    await request(app)
      .post('/register')
      .send({ username: 'refreshtest', password: 'password123' });
    
    // Выполняем вход для получения токенов
    const loginRes = await request(app)
      .post('/login')
      .send({ username: 'refreshtest', password: 'password123' });
    
    accessToken = loginRes.body.token;
    refreshToken = loginRes.body.refreshToken;
    testUser = { username: 'refreshtest', password: 'password123' };
  });

  describe('Token Refresh', () => {
    test('should refresh access token with valid refresh token', async () => {
      const res = await request(app)
        .post('/token/refresh')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ refreshToken });
      
      expect(res.statusCode).toBe(200);
      expect(res.body.token).toBeDefined();
      expect(res.body.message).toBe('Token refreshed successfully');
      
      // Проверяем, что новый токен работает
      const profileRes = await request(app)
        .get('/profile')
        .set('Authorization', `Bearer ${res.body.token}`);
      
      expect(profileRes.statusCode).toBe(200);
      expect(profileRes.body.username).toBe('refreshtest');
    });

    test('should reject invalid refresh token', async () => {
      const res = await request(app)
        .post('/token/refresh')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ refreshToken: 'invalidtoken123' });
      
      expect(res.statusCode).toBe(401);
      expect(res.body.error).toBe('Invalid or expired refresh token');
    });

    test('should logout and invalidate refresh token', async () => {
      // Сначала получаем новые токены
      const refreshRes = await request(app)
        .post('/token/refresh')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ refreshToken });
      
      const newAccessToken = refreshRes.body.token;
      
      // Выполняем logout
      const logoutRes = await request(app)
        .post('/logout')
        .set('Authorization', `Bearer ${newAccessToken}`);
      
      expect(logoutRes.statusCode).toBe(200);
      
      // Проверяем, что refresh token больше не работает
      const refreshAfterLogout = await request(app)
        .post('/token/refresh')
        .set('Authorization', `Bearer ${newAccessToken}`)
        .send({ refreshToken });
      
      expect(refreshAfterLogout.statusCode).toBe(401);
    });
  });
});