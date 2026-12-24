import dns from 'node:dns/promises';
import got from 'got';

const HOSTS = ['hooks.vendor.example', 'api.vendor.example'];

export class Outbound {
  async send(endpoint: string) {
    return got.post(endpoint);
  }

  async sendChecked(endpoint: string) {
    const { hostname } = new URL(endpoint);
    if (!HOSTS.includes(hostname)) throw new Error('host');
    return got.post(endpoint);
  }

  async sendSuffix(endpoint: string) {
    const { hostname } = new URL(endpoint);
    if (!hostname.endsWith('vendor.example')) throw new Error('host');
    return got.post(endpoint);
  }
}
