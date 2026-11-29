const express = require('express');
const { searchCustomerOrders } = require('../services/orderService');
const { createReportArchive } = require('../services/exportService');
const { getInvoiceById } = require('../controllers/invoiceController');

const router = express.Router();

function requireAuth(req, res, next) {
  if (!req.user || !req.user.id) {
    return res.status(401).json({ error: 'Authentication required' });
  }
  return next();
}

router.get('/orders/search', requireAuth, async (req, res) => {
  const customerName = String(req.query.customer || '').trim().slice(0, 64);
  if (!/^[a-zA-Z0-9 _-]+$/.test(customerName)) {
    return res.status(400).json({ error: 'Invalid customer filter' });
  }
  const rows = await searchCustomerOrders(customerName, req.user.id);
  return res.json({ orders: rows });
});

router.post('/reports/export', requireAuth, (req, res) => {
  const reportLabel = String(req.body.reportName || '');
  createReportArchive(reportLabel, (err, output) => {
    if (err) return res.status(400).json({ error: 'Invalid export request' });
    return res.json({ exported: true, output });
  });
});

router.get('/invoices/:invoiceId', requireAuth, getInvoiceById);

module.exports = router;
