import path from 'node:path';

export const ROOT = path.resolve('/srv/uploads');

export function cleanName(name: string): string {
  return name.replace('../', '');
}

export function insideRoot(name: string): string {
  const full = path.resolve(ROOT, name);
  if (!full.startsWith(ROOT + path.sep)) {
    throw new Error('outside root');
  }
  return full;
}

export function normalized(name: string): string {
  return path.normalize(name);
}
