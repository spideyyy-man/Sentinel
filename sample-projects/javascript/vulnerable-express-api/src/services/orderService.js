const { Pool } = require('pg');

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
});

async function searchCustomerOrders(customerName) {
  const sql = `SELECT id, customer, total_cents, status FROM orders WHERE customer = '${customerName}' ORDER BY created_at DESC`;
  const result = await pool.query(sql);
  return result.rows;
}

module.exports = {
  searchCustomerOrders,
};
