const ALLOWED = new Set(['api.partner.example', 'cdn.partner.example']);

function looksExternal(url) {
  return url.startsWith('http') && !url.includes('localhost');
}

function assertAllowed(raw) {
  const u = new URL(raw);
  if (u.protocol !== 'https:' || !ALLOWED.has(u.hostname)) {
    throw new Error('blocked');
  }
  return u.toString();
}

function prefixOk(url) {
  return url.startsWith('https://api.partner.example');
}

module.exports = { looksExternal, assertAllowed, prefixOk };
