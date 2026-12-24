const axios = require('axios');
const { looksExternal, assertAllowed, prefixOk } = require('./urlGuard');

async function fetchPreview(url) {
  if (!looksExternal(url)) throw new Error('no');
  return axios.get(url);
}

async function fetchPartner(url) {
  return axios.get(assertAllowed(url));
}

async function fetchPrefixed(url) {
  if (prefixOk(url)) {
    return axios.get(url);
  }
  return null;
}

async function pingHost({ host, port = 80 }) {
  return fetch(`http://${host}:${port}/health`);
}

async function getUser(id) {
  return fetch(`https://api.partner.example/users/${encodeURIComponent(id)}`);
}

const client = {
  async post(target, payload) {
    return axios({ method: 'post', url: target, data: payload });
  },
};

module.exports = { fetchPreview, fetchPartner, fetchPrefixed, pingHost, getUser, client };
