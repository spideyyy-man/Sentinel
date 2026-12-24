const path = require('path');
const BASE = path.join(__dirname, 'assets');

exports.BASE = BASE;
exports.stripDots = (p) => p.split('..').join('');
exports.within = (p) => {
  const abs = path.resolve(BASE, p);
  const rel = path.relative(BASE, abs);
  if (rel.startsWith('..') || path.isAbsolute(rel)) throw new Error('nope');
  return abs;
};
exports.startsBase = (p) => {
  const abs = path.resolve(BASE, p);
  if (!abs.startsWith(BASE)) throw new Error('nope');
  return abs;
};
