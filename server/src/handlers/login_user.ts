import { db } from '../db';
import { usersTable } from '../db/schema';
import { type LoginUserInput, type AuthResponse } from '../schema';
import { eq } from 'drizzle-orm';
import crypto from 'crypto';

export const loginUser = async (input: LoginUserInput): Promise<AuthResponse> => {
  try {
    // Find user by email
    const users = await db.select()
      .from(usersTable)
      .where(eq(usersTable.email, input.email))
      .execute();

    if (users.length === 0) {
      throw new Error('Invalid email or password');
    }

    const user = users[0];

    // Compare password with stored hash (simple hash for demo purposes)
    const hashedInputPassword = crypto.createHash('sha256').update(input.password).digest('hex');
    
    if (hashedInputPassword !== user.password_hash) {
      throw new Error('Invalid email or password');
    }

    // Generate simple token (simplified for demo - in production use proper JWT)
    const jwtSecret = process.env['JWT_SECRET'] || 'fallback-secret-for-testing';
    const tokenPayload = JSON.stringify({
      userId: user.id,
      email: user.email,
      exp: Date.now() + (24 * 60 * 60 * 1000) // 24 hours
    });
    const token = crypto.createHmac('sha256', jwtSecret).update(tokenPayload).digest('hex');

    // Return user info (without password) and token
    return {
      user: {
        id: user.id,
        email: user.email,
        username: user.username,
        created_at: user.created_at
      },
      token
    };
  } catch (error) {
    console.error('User login failed:', error);
    throw error;
  }
};