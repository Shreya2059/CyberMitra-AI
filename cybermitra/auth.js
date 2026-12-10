const crypto = require('crypto');

const VALID_ROLES = ['admin', 'moderator', 'analyst', 'user'];
const PBKDF2_ITERATIONS = 150000;
let fallbackSecret = null;

function getJwtConfig() {
  let secret = (process.env.JWT_SECRET_KEY || '').trim();
  if (!secret) {
    if (!fallbackSecret) {
      fallbackSecret = crypto.randomBytes(32).toString('hex');
      console.warn('⚠️  JWT_SECRET_KEY not set; using ephemeral secret for this process.');
    }
    secret = fallbackSecret;
  }
  const expireMinutes = Math.max(parseInt(process.env.JWT_EXPIRE_MINUTES || '480', 10) || 480, 1);
  return { secret, expireMinutes };
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const dk = crypto.pbkdf2Sync(String(password), salt, PBKDF2_ITERATIONS, 32, 'sha256').toString('hex');
  return `pbkdf2_sha256$${PBKDF2_ITERATIONS}$${salt}$${dk}`;
}

function verifyPassword(password, storedHash) {
  if (!password || !storedHash) return false;
  try {
    const parts = String(storedHash).split('$');
    if (parts.length !== 4 || parts[0] !== 'pbkdf2_sha256') return false;
    const iterations = parseInt(parts[1], 10);
    const salt = parts[2];
    const expected = Buffer.from(parts[3], 'hex');
    const actual = crypto.pbkdf2Sync(String(password), salt, iterations, expected.length, 'sha256');
    return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
  } catch {
    return false;
  }
}

function base64UrlEncode(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  return buf.toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function base64UrlDecode(str) {
  let padded = str.replace(/-/g, '+').replace(/_/g, '/');
  while (padded.length % 4) padded += '=';
  return Buffer.from(padded, 'base64').toString('utf8');
}

function signJwt(user) {
  const { secret, expireMinutes } = getJwtConfig();
  const now = Math.floor(Date.now() / 1000);
  const expiresIn = expireMinutes * 60;
  const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payload = base64UrlEncode(JSON.stringify({
    sub: user.username,
    uid: user.id,
    role: user.role,
    iat: now,
    exp: now + expiresIn
  }));
  const signingInput = `${header}.${payload}`;
  const sig = base64UrlEncode(crypto.createHmac('sha256', secret).update(signingInput).digest());
  return { token: `${signingInput}.${sig}`, expiresIn };
}

function verifyJwt(token) {
  if (!token || typeof token !== 'string') throw new Error('Missing token');
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('Malformed token');
  const [headerB64, payloadB64, sigB64] = parts;
  const { secret } = getJwtConfig();
  const expectedSig = base64UrlEncode(
    crypto.createHmac('sha256', secret).update(`${headerB64}.${payloadB64}`).digest()
  );
  const sigBuf = Buffer.from(sigB64);
  const expectedBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
    throw new Error('Invalid signature');
  }
  const payload = JSON.parse(base64UrlDecode(payloadB64));
  const now = Math.floor(Date.now() / 1000);
  if (payload.exp && now >= payload.exp) {
    throw new Error('Token expired');
  }
  return payload;
}

function serializeUser(row) {
  if (!row) return null;
  return {
    id: row.id,
    username: row.username,
    full_name: row.full_name || null,
    email: row.email || null,
    role: row.role,
    is_active: Boolean(row.is_active),
    created_at: row.created_at,
    last_login: row.last_login || null
  };
}

function extractTokenFromRequest(req) {
  const authHeader = req.headers.authorization || '';
  if (authHeader.toLowerCase().startsWith('bearer ')) {
    return authHeader.slice(7).trim();
  }
  if (req.query && typeof req.query.token === 'string' && req.query.token.trim()) {
    return req.query.token.trim();
  }
  return null;
}

function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) return fwd.split(',')[0].trim();
  return req.socket?.remoteAddress || req.ip || null;
}

function createAuthMiddleware(db) {
  function requireAuth(req, res, next) {
    const token = extractTokenFromRequest(req);
    if (!token) {
      return res.status(401).json({ error: 'Authentication required' });
    }
    try {
      const payload = verifyJwt(token);
      const userRow = db.getUserByUsername(payload.sub);
      if (!userRow || !userRow.is_active) {
        return res.status(401).json({ error: 'User account not found or inactive' });
      }
      req.user = serializeUser(userRow);
      next();
    } catch (err) {
      return res.status(401).json({ error: err.message || 'Invalid or expired token' });
    }
  }

  function requireRoles(...allowedRoles) {
    return (req, res, next) => {
      requireAuth(req, res, () => {
        if (!allowedRoles.includes(req.user.role)) {
          return res.status(403).json({ error: 'Insufficient permissions for this action' });
        }
        next();
      });
    };
  }

  function requireAuthOrBot(req, res, next) {
    const botKey = (process.env.BOT_API_KEY || '').trim();
    const reqBotKey = (req.headers['x-bot-key'] || '').trim();
    if (botKey && reqBotKey && reqBotKey.length === botKey.length &&
        crypto.timingSafeEqual(Buffer.from(reqBotKey), Buffer.from(botKey))) {
      req.user = { id: 0, username: 'telegram_bot', role: 'analyst', is_active: true, isBot: true };
      return next();
    }
    return requireAuth(req, res, next);
  }

  function seedAdminFromEnv() {
    const username = (process.env.ADMIN_USERNAME || '').trim();
    const password = process.env.ADMIN_PASSWORD || '';
    if (!username || !password) return;

    const existing = db.getUserByUsername(username);
    if (existing) return;

    const created = db.createUser({
      username,
      passwordHash: hashPassword(password),
      fullName: (process.env.ADMIN_FULL_NAME || 'CyberMitra Admin').trim(),
      email: (process.env.ADMIN_EMAIL || '').trim() || null,
      role: 'admin'
    });
    db.addAuditLog({
      actor: 'system',
      action: 'admin_seeded',
      resourceType: 'user',
      resourceId: String(created.id),
      details: `Seeded admin account '${username}' from environment`
    });
    console.log(`🛡️  Seeded admin user '${username}'`);
  }

  return { requireAuth, requireRoles, requireAuthOrBot, seedAdminFromEnv };
}

module.exports = {
  VALID_ROLES,
  hashPassword,
  verifyPassword,
  signJwt,
  verifyJwt,
  serializeUser,
  getClientIp,
  createAuthMiddleware
};
