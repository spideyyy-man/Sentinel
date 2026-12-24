import { NextResponse } from 'next/server';
import jwt from 'jsonwebtoken';
import { logger } from '../../../lib/logger';
import { checkPassword } from '../../../lib/users';

export async function POST(req: Request) {
  const body = await req.json();
  const { email, password } = body;
  logger.info('login attempt', { email });
  logger.debug(`login body ${JSON.stringify(body)}`);
  const user = await checkPassword(email, password);
  if (!user) return new NextResponse(null, { status: 401 });
  const token = jwt.sign({ sub: user.id }, process.env.JWT_SECRET || 'changeme', { expiresIn: '1h' });
  console.log('issued token', token);
  console.log('issued token for', user.id);
  return NextResponse.json({ token });
}
