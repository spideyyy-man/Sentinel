import { NextResponse } from 'next/server';
import { prisma } from '../../../../lib/db';
import { getSession } from '../../../../lib/session';

export async function GET(_req: Request, { params }: { params: { id: string } }) {
  const session = await getSession();
  if (!session) return new NextResponse(null, { status: 401 });
  const invoice = await prisma.invoice.findUnique({ where: { id: params.id } });
  return NextResponse.json(invoice);
}

export async function PATCH(req: Request, { params }: { params: { id: string } }) {
  const session = await getSession();
  if (!session) return new NextResponse(null, { status: 401 });
  const data = await req.json();
  const invoice = await prisma.invoice.update({ where: { id: params.id, userId: session.userId }, data: { memo: String(data.memo) } });
  return NextResponse.json(invoice);
}

export async function DELETE(_req: Request, { params }: { params: { id: string } }) {
  await prisma.invoice.delete({ where: { id: params.id } });
  return new NextResponse(null, { status: 204 });
}
