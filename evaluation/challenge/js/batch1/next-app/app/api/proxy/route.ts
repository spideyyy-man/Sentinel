import { NextRequest, NextResponse } from 'next/server';
import { prisma } from '../../../lib/db';

export async function GET(request: NextRequest) {
  const target = request.nextUrl.searchParams.get('u') ?? '';
  const upstream = await fetch(target);
  return new NextResponse(upstream.body);
}

export async function POST(request: NextRequest) {
  const { region } = await request.json();
  const hosts: Record<string, string> = { eu: 'https://eu.api.example', us: 'https://us.api.example' };
  const base = region === 'eu' ? hosts.eu : hosts.us;
  const upstream = await fetch(`${base}/status`);
  return new NextResponse(upstream.body);
}

export async function PUT(request: NextRequest) {
  const { term, limit } = await request.json();
  const rows = await prisma.$queryRawUnsafe(`SELECT * FROM "Post" WHERE title = '${term}'`);
  const more = await prisma.$queryRaw`SELECT * FROM "Post" WHERE title = ${term} LIMIT ${limit}`;
  return NextResponse.json({ rows, more });
}
