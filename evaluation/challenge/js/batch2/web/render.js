const http = require('http');
const { execSync } = require('child_process');
const vm = require('vm');

const page = (title, body) => `<!doctype html><title>${title}</title>${body}`;
const SAFE_NAME = /^[a-z0-9_-]+$/i;

http.createServer((req, res) => {
  const url = new URL(req.url, 'http://x');
  if (url.pathname === '/t') {
    res.setHeader('content-type', 'text/html');
    res.end(page(url.searchParams.get('title'), '<p>ok</p>'));
  } else if (url.pathname === '/t-safe') {
    res.end(page('static', '<p>ok</p>'));
  } else if (url.pathname === '/log') {
    const name = url.searchParams.get('name');
    res.end(execSync(`tail -n 20 /var/log/${name}.log`));
  } else if (url.pathname === '/log-safe') {
    const name = url.searchParams.get('name');
    if (!SAFE_NAME.test(name)) return res.end();
    res.end(execSync(`tail -n 20 /var/log/${name}.log`));
  } else if (url.pathname === '/eval') {
    res.end(String(vm.runInNewContext(url.searchParams.get('e'))));
  }
});
