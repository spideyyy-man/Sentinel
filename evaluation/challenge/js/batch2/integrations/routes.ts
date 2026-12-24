import Fastify from 'fastify';
import axios from 'axios';
import { Outbound } from './net';

const app = Fastify();
const out = new Outbound();
const API = 'https://api.vendor.example';

app.post('/send', async (request) => {
  const { endpoint } = request.body as { endpoint: string };
  await out.send(endpoint);
});
app.post('/send-checked', async (request) => out.sendChecked((request.body as any).endpoint));
app.post('/send-suffix', async (request) => out.sendSuffix((request.body as any).endpoint));
app.get('/avatar', async (request) => {
  const query = request.query as Record<string, string>;
  return axios.get(query.src, { responseType: 'stream' });
});
app.get('/item/:sku', async (request) => {
  const { sku } = request.params as { sku: string };
  return axios.get(API + '/items/' + sku);
});
app.get('/tenant', async (request) => {
  const { sub } = request.query as { sub: string };
  return axios.get(`https://${sub}.vendor.example/info`);
});
