import jwt from 'jsonwebtoken';

const SECRET = process.env.JWT_SECRET as string;

export function readClaims(token: string) {
  return jwt.decode(token) as { sub: string; role: string };
}

export function verifyClaims(token: string) {
  return jwt.verify(token, SECRET, { algorithms: ['HS256'] }) as { sub: string; role: string };
}

export function looseVerify(token: string) {
  return jwt.verify(token, SECRET, { algorithms: ['HS256', 'none'] });
}

export function staleOk(token: string) {
  return jwt.verify(token, SECRET, { ignoreExpiration: true });
}

export function peekKid(token: string) {
  const header = jwt.decode(token, { complete: true })?.header;
  return jwt.verify(token, lookupKey(header?.kid), { algorithms: ['RS256'] });
}

function lookupKey(kid?: string): string {
  return kid === 'b' ? process.env.KEY_B! : process.env.KEY_A!;
}

export function issue(sub: string) {
  return jwt.sign({ sub }, 'super-secret-signing-key');
}
