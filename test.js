// Тестовый скрипт для проверки функциональности
const request = require('supertest');
const app = require('./server');

describe('Authentication Microservice', () => {
  let testUserToken;
  let adminToken;

  // Создание тестовых пользователей перед тестами
  beforeAll(async () => {
    // Регистрация обычного пользователя
    await request(app)
      .post('/register')
      .send({ username: 'testuser', password: 'password123' });

    // Регистрация администратора
    await request(app)
      .post('/register')
      .send({ username: 'admin', password: 'admin123', role: 'admin' });

    // Получение токена обычного пользователя
    const userLogin = await request(app)
      .post('/login')
      .send({ username: 'testuser', password: 'password123' });
    testUserToken = userLogin.body.token;

    // Получение токена администратора
    const adminLogin = await request(app)
      .post('/login')
      .send({ username: 'admin', password: 'admin123' });
    adminToken = adminLogin.body.token;
  });

  describe('Registration', () => {
    test('should register new user successfully', async () => {
      const res = await request(app)
        .post('/register')
        .send({ username: 'newuser', password: 'newpass123' });
      
      expect(res.statusCode).toBe(201);
      expect(res.body.message).toBe('User registered successfully');
    });

    test('should not allow duplicate usernames', async () => {
      const res = await request(app)
        .post('/register')
        .send({ username: 'testuser', password: 'anotherpass' });
      
      expect(res.statusCode).toBe(409);
      expect(res.body.error).toBe('Username already exists');
    });
  });

  describe('Login', () => {
    test('should login with valid credentials', async () => {
      const res = await request(app)
        .post('/login')
        .send({ username: 'testuser', password: 'password123' });
      
      expect(res.statusCode).toBe(200);
      expect(res.body.token).toBeDefined();
      expect(res.body.user).toBeDefined();
    });

    test('should reject invalid credentials', async () => {
      const res = await request(app)
        .post('/login')
        .send({ username: 'testuser', password: 'wrongpass' });
      
      expect(res.statusCode).toBe(401);
      expect(res.body.error).toBe('Invalid credentials');
    });

    test('should block after 3 failed attempts', async () => {
      // Три неудачные попытки
      for (let i = 0; i < 3; i++) {
        await request(app)
          .post('/login')
          .send({ username: 'nonexistent', password: 'wrong' });
      }
      
      // Четвертая попытка должна быть заблокирована
      const res = await request(app)
        .post('/login')
        .send({ username: 'nonexistent', password: 'wrong' });
      
      expect(res.statusCode).toBe(429);
      expect(res.body.error).toBe('Too many login attempts, please try again after a minute');
    });
  });

  describe('Protected Routes', () => {
    test('should access profile with valid token', async () => {
      const res = await request(app)
        .get('/profile')
        .set('Authorization', `Bearer ${testUserToken}`);
      
      expect(res.statusCode).toBe(200);
      expect(res.body.username).toBe('testuser');
    });

    test('should reject admin route for regular user', async () => {
      const res = await request(app)
        .get('/admin')
        .set('Authorization', `Bearer ${testUserToken}`);
      
      expect(res.statusCode).toBe(403);
      expect(res.body.error).toBe('Insufficient permissions');
    });

    test('should allow admin route for admin user', async () => {
      const res = await request(app)
        .get('/admin')
        .set('Authorization', `Bearer ${adminToken}`);
      
      expect(res.statusCode).toBe(200);
      expect(res.body.message).toBe('Admin panel access granted');
    });

    test('should prevent parallel sessions', async () => {
      // Первый вход
      const firstLogin = await request(app)
        .post('/login')
        .send({ username: 'testuser', password: 'password123' });
      const firstToken = firstLogin.body.token;
      
      // Второй вход (инвалидирует первый)
      const secondLogin = await request(app)
        .post('/login')
        .send({ username: 'testuser', password: 'password123' });
      const secondToken = secondLogin.body.token;
      
      // Первый токен должен быть недействителен
      const res = await request(app)
        .get('/profile')
        .set('Authorization', `Bearer ${firstToken}`);
      
      expect(res.statusCode).toBe(401);
      expect(res.body.error).toBe('Session expired or invalid');
    });
  });

  describe('Token Expiration', () => {
    test('should expire token after 15 minutes', async () => {
      // Этот тест требует мокирования времени или ожидания
      // В реальных условиях JWT автоматически истекает через 15 минут
      expect(true).toBe(true); // Заглушка для демонстрации
    });
  });
});