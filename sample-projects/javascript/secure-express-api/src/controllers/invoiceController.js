const { Pool } = require('pg');

const db = new Pool({
  connectionString: process.env.DATABASE_URL,
});

async function getInvoiceById(req, res) {
  const invoiceId = String(req.params.invoiceId || '');
  if (!/^[a-zA-Z0-9-]+$/.test(invoiceId)) {
    return res.status(400).json({ error: 'Invalid invoice identifier' });
  }

  const result = await db.query(
    'SELECT id, owner_id, total_cents, status FROM invoices WHERE id = $1 AND owner_id = $2',
    [invoiceId, req.user.id],
  );
  const invoice = result.rows[0];
  if (!invoice) {
    return res.status(404).json({ error: 'Invoice not found' });
  }
  if (invoice.owner_id !== req.user.id) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  return res.json({ invoice });
}

module.exports = {
  getInvoiceById,
};
