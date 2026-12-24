import express from 'express';
import path from 'node:path';
import { Storage } from './storage';
import { ROOT } from './safePath';

const router = express.Router();
const storage = new Storage();

router.get('/doc', async (req, res) => res.send(await storage.read(req.query.name as string)));
router.get('/doc-safe', async (req, res) => res.send(await storage.readGuarded(req.query.name as string)));
router.get('/raw/:name', (req, res) => storage.stream(req.params.name).pipe(res));
router.get('/raw-safe/:name', (req, res) => storage.streamBase(req.params.name).pipe(res));
router.delete('/doc', async (req, res) => {
  await storage.remove(req.body);
  res.sendStatus(204);
});
router.delete('/blob/:id', async (req, res) => {
  await storage.removeById(req.params.id);
  res.sendStatus(204);
});
router.put('/doc/:name', async (req, res) => {
  await storage.save(req.params.name, req.body);
  res.sendStatus(204);
});

router.get('/download', (req, res) => {
  const { file = 'index.txt' } = req.query as { file?: string };
  res.sendFile(path.join(ROOT, file));
});
router.get('/download-safe', (req, res) => {
  const { file = 'index.txt' } = req.query as { file?: string };
  res.sendFile(file, { root: ROOT });
});

export default router;
