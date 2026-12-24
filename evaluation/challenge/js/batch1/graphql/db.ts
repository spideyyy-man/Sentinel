import { Pool } from 'pg';

export const pool = new Pool();

export const sql = {
  run(text: string, values: unknown[] = []) {
    return pool.query(text, values);
  },
};

export function quote(value: string) {
  return `'${value}'`;
}
