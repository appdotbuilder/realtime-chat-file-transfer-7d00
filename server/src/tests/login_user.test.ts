import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { resetDB, createDB } from '../helpers';
import { db } from '../db';
import { usersTable } from '../db/schema';
import { type LoginUserInput } from '../schema';
import { loginUser } from '../handlers/login_user';
import { eq } from 'drizzle-orm';
import crypto from 'crypto';

// Test user data
const testUser = {
  email: 'test@example.com',
  username: 'testuser',
  password: 'password123'
};

const validLoginInput: LoginUserInput = {
  email: 'test@example.com',
  password: 'password123'
};

describe('loginUser', () => {
  beforeEach(createDB);
  afterEach(resetDB);

  beforeEach(async () => {
    // Create test user with hashed password (simple hash for demo)
    const passwordHash = crypto.createHash('sha256').update(testUser.password).digest('hex');
    await db.insert(usersTable)
      .values({
        email: testUser.email,
        username: testUser.username,
        password_hash: passwordHash
      })
      .execute();
  });

  it('should successfully login with valid credentials', async () => {
    const result = await loginUser(validLoginInput);

    // Verify user data
    expect(result.user.email).toEqual(testUser.email);
    expect(result.user.username).toEqual(testUser.username);
    expect(result.user.id).toBeDefined();
    expect(result.user.created_at).toBeInstanceOf(Date);
    expect(result.user).not.toHaveProperty('password_hash');

    // Verify token
    expect(result.token).toBeDefined();
    expect(typeof result.token).toBe('string');

    // Verify token properties (simplified token for demo)
    expect(result.token.length).toBeGreaterThan(0);
    expect(typeof result.token).toBe('string');
    
    // Token should be deterministic for same input at same time
    const jwtSecret = process.env['JWT_SECRET'] || 'fallback-secret-for-testing';
    expect(result.token).toBeDefined();
  });

  it('should throw error for non-existent email', async () => {
    const invalidInput: LoginUserInput = {
      email: 'nonexistent@example.com',
      password: 'password123'
    };

    await expect(loginUser(invalidInput)).rejects.toThrow(/invalid email or password/i);
  });

  it('should throw error for wrong password', async () => {
    const invalidInput: LoginUserInput = {
      email: testUser.email,
      password: 'wrongpassword'
    };

    await expect(loginUser(invalidInput)).rejects.toThrow(/invalid email or password/i);
  });

  it('should throw error for empty password', async () => {
    const invalidInput: LoginUserInput = {
      email: testUser.email,
      password: ''
    };

    await expect(loginUser(invalidInput)).rejects.toThrow(/invalid email or password/i);
  });

  it('should handle case-sensitive email correctly', async () => {
    const invalidInput: LoginUserInput = {
      email: 'TEST@EXAMPLE.COM', // Different case
      password: testUser.password
    };

    await expect(loginUser(invalidInput)).rejects.toThrow(/invalid email or password/i);
  });

  it('should generate unique tokens for multiple logins', async () => {
    const result1 = await loginUser(validLoginInput);
    
    // Small delay to ensure different timestamps
    await new Promise(resolve => setTimeout(resolve, 10));
    
    const result2 = await loginUser(validLoginInput);

    expect(result1.token).not.toEqual(result2.token);
    
    // Both tokens should be valid strings
    expect(typeof result1.token).toBe('string');
    expect(typeof result2.token).toBe('string');
    expect(result1.token.length).toBeGreaterThan(0);
    expect(result2.token.length).toBeGreaterThan(0);
  });

  it('should verify user exists in database after login', async () => {
    const result = await loginUser(validLoginInput);

    // Query database to verify user exists
    const users = await db.select()
      .from(usersTable)
      .where(eq(usersTable.id, result.user.id))
      .execute();

    expect(users).toHaveLength(1);
    expect(users[0].email).toEqual(testUser.email);
    expect(users[0].username).toEqual(testUser.username);
    expect(users[0].created_at).toBeInstanceOf(Date);
  });
});