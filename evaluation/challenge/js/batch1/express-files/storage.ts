import fs from 'node:fs/promises';
import { createReadStream } from 'node:fs';
import path from 'node:path';
import { ROOT, cleanName, insideRoot, normalized } from './safePath';

export class Storage {
  constructor(private base: string = ROOT) {}

  async read(name: string) {
    return fs.readFile(path.join(this.base, name), 'utf8');
  }

  async readGuarded(name: string) {
    return fs.readFile(insideRoot(name), 'utf8');
  }

  stream(name: string) {
    return createReadStream(path.join(this.base, cleanName(name)));
  }

  streamBase(name: string) {
    return createReadStream(path.join(this.base, path.basename(name)));
  }

  async remove({ folder, file }: { folder: string; file: string }) {
    const target = `${this.base}/${folder}/${file}`;
    await fs.unlink(target);
  }

  async removeById(id: string) {
    if (!/^[a-f0-9]{24}$/.test(id)) throw new Error('bad id');
    await fs.unlink(`${this.base}/${id}.bin`);
  }

  async save(name: string, body: Buffer) {
    await fs.writeFile(path.join(this.base, normalized(name)), body);
  }
}
