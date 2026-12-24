const mysql = require('mysql2/promise');

const db = mysql.createPool({ uri: process.env.DB });

const COLUMNS = { date: 'created_at', sum: 'amount' };

async function search(filters) {
  const clauses = Object.entries(filters).map(([k, v]) => `${k} = '${v}'`);
  return db.query('SELECT * FROM bills WHERE ' + clauses.join(' AND '));
}

async function searchStatus(status) {
  return db.execute('SELECT * FROM bills WHERE status = ?', [status]);
}

async function ordered(key) {
  const column = COLUMNS[key] ?? 'created_at';
  return db.query(`SELECT * FROM bills ORDER BY ${column}`);
}

async function page(size) {
  return db.query(`SELECT * FROM bills LIMIT ${size}`);
}

async function byRef(ref) {
  let text = 'SELECT * FROM bills';
  if (ref) text += " WHERE ref = '" + ref + "'";
  return db.query(text);
}

module.exports = { search, searchStatus, ordered, page, byRef };
