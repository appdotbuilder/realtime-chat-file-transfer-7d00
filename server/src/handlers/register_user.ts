import { createHash, randomBytes, pbkdf2Sync } from 'crypto';
import { sign } from 'jsonwebtoken';
import { db } from '../db';
import { usersTable } from '../db/schema';
import { type RegisterUserInput, type AuthResponse } from '../schema';
import { eq, or } from 'drizzle-orm';

export async function registerUser(input: RegisterUserInput): Promise<AuthResponse> {
  try {
    // Check if user already exists with same email or username
    const existingUsers = await db.select()
      .from(usersTable)
      .where(or(
        eq(usersTable.email, input.email),
        eq(usersTable.username, input.username)
      ))
      .execute();

    if (existingUsers.length > 0) {
      const existingUser = existingUsers[0];
      if (existingUser.email === input.email) {
        throw new Error('Email already exists');
      }
      if (existingUser.username === input.username) {
        throw new Error('Username already exists');
      }
    }

    // Hash password using PBKDF2
    const salt = randomBytes(32).toString('hex');
    const hash = pbkdf2Sync(input.password, salt, 100000, 64, 'sha512').toString('hex');
    const passwordHash = `${salt}:${hash}`;

    // Create user in database
    const result = await db.insert(usersTable)
      .values({
        email: input.email,
        username: input.username,
        password_hash: passwordHash
      })
      .returning()
      .execute();

    const newUser = result[0];

    // Generate JWT token
    const jwtSecret = process.env['JWT_SECRET'] || 'default-secret-key';
    const token = sign(
      { userId: newUser.id, email: newUser.email },
      jwtSecret,
      { expiresIn: '24h' }
    );

    // Return user info (without password) and token
    return {
      user: {
        id: newUser.id,
        email: newUser.email,
        username: newUser.username,
        created_at: newUser.created_at
      },
      token
    };
  } catch (error) {
    console.error('User registration failed:', error);
    throw error;
  }
}