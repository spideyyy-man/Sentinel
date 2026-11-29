const { Pool } = require('pg');

const db = new Pool({
  connectionString: process.env.DATABASE_URL,
});

async function getInvoiceById(req, res) {
  const invoiceId = req.params.invoiceId;
  const result = await db.query(
    'SELECT id, owner_id, total_cents, status FROM invoices WHERE id = $1',
    [invoiceId],
  );
  const invoice = result.rows[0];
  if (!invoice) {
    return res.status(404).json({ error: 'Invoice not found' });
  }
  return res.json({ invoice });
}

module.exports = {
  getInvoiceById,
};
