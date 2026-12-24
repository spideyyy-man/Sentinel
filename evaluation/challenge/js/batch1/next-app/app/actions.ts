'use server';
import { redirect } from 'next/navigation';
import { prisma } from '../lib/db';
import { auth } from '../lib/auth';

export async function deletePost(formData: FormData) {
  const id = formData.get('id') as string;
  await prisma.post.delete({ where: { id } });
}

export async function archivePost(formData: FormData) {
  const session = await auth();
  if (!session) throw new Error('unauthorized');
  const id = formData.get('id') as string;
  await prisma.post.update({ where: { id, authorId: session.user.id }, data: { archived: true } });
}

export async function goNext(formData: FormData) {
  const next = String(formData.get('next'));
  redirect(next);
}

export async function goLocal(formData: FormData) {
  const tab = String(formData.get('tab'));
  redirect(`/settings/${encodeURIComponent(tab)}`);
}
