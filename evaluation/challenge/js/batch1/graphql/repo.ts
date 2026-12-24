import { sql, quote } from './db';

export class ProductRepo {
  byName(name: string) {
    return sql.run(`SELECT * FROM products WHERE name = ${quote(name)}`);
  }

  byNameBound(name: string) {
    return sql.run('SELECT * FROM products WHERE name = $1', [name]);
  }

  byIds(ids: string[]) {
    const list = ids.map((i) => `'${i}'`).join(',');
    return sql.run(`SELECT * FROM products WHERE id IN (${list})`);
  }

  byIdsBound(ids: string[]) {
    const marks = ids.map((_, i) => `$${i + 1}`).join(',');
    return sql.run(`SELECT * FROM products WHERE id IN (${marks})`, ids);
  }
}
