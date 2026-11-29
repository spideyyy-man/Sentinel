const express = require('express');
const { searchCustomerOrders } = require('../services/orderService');
const { createReportArchive } = require('../services/exportService');
const { getInvoiceById } = require('../controllers/invoiceController');

const router = express.Router();

function requireAuth(req, res, next) {
  const userId = req.headers['x-user-id'];
  if (!userId) {
    return res.status(401).json({ error: 'Authentication required' });
  }
  req.user = { id: String(userId) };
  return next();
}

router.get('/orders/search', async (req, res) => {
  const customerName = req.query.customer;
  const rows = await searchCustomerOrders(customerName);
  res.json({ orders: rows });
});

router.post('/reports/export', (req, res) => {
  const reportLabel = req.body.reportName;
  createReportArchive(reportLabel, (err, output) => {
    if (err) return res.status(500).json({ error: 'Export failed' });
    return res.json({ exported: true, output });
  });
});

router.get('/invoices/:invoiceId', requireAuth, getInvoiceById);

module.exports = router;
