const { Pool } = require('pg');

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
});

async function searchCustomerOrders(customerName, ownerId) {
  const result = await pool.query(
    'SELECT id, customer, total_cents, status FROM orders WHERE customer = $1 AND owner_id = $2 ORDER BY created_at DESC',
    [customerName, ownerId],
  );
  return result.rows;
}

module.exports = {
  searchCustomerOrders,
};
