import express, { type Request, type Response, type NextFunction } from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';

dotenv.config();

const app = express();
const PORT = Number(process.env.PORT || 3000);
const isProd = process.env.NODE_ENV === 'production';

app.use(express.json({ limit: '5mb' }));
app.disable('x-powered-by');

// Persistent server storage directory
const DATA_DIR = path.resolve(process.cwd(), '.data');
const AUTH_FILE = path.resolve(DATA_DIR, 'admin-auth.json');
const USERS_FILE = path.resolve(DATA_DIR, 'users.json');

function ensureDataDir(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function hashSecret(password: string): { salt: string; hash: string } {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return { salt, hash };
}

function checkSecret(candidate: string, salt: string, expectedHex: string): boolean {
  try {
    const derived = crypto.scryptSync(candidate, salt, 64);
    const expected = Buffer.from(expectedHex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

// ==================== ADMIN AUTH ====================

interface StoredAdminHash {
  salt: string;
  hash: string;
  updatedAt: number;
}

function readStoredHash(): StoredAdminHash | null {
  try {
    if (!fs.existsSync(AUTH_FILE)) return null;
    const raw = fs.readFileSync(AUTH_FILE, 'utf8');
    const parsed = JSON.parse(raw) as Partial<StoredAdminHash>;
    if (typeof parsed.salt === 'string' && typeof parsed.hash === 'string') {
      return { salt: parsed.salt, hash: parsed.hash, updatedAt: Number(parsed.updatedAt || Date.now()) };
    }
    return null;
  } catch {
    return null;
  }
}

function writeStoredHash(password: string): void {
  ensureDataDir();
  const { salt, hash } = hashSecret(password);
  const payload: StoredAdminHash = { salt, hash, updatedAt: Date.now() };
  fs.writeFileSync(AUTH_FILE, JSON.stringify(payload, null, 2), { mode: 0o600 });
}

function getEnvPasscode(): string {
  return (process.env.ADMIN_PASSCODE || '').trim();
}

function verifyAdminPassword(candidate: string): boolean {
  if (typeof candidate !== 'string' || candidate.length === 0) return false;
  const envPass = getEnvPasscode();
  if (envPass.length > 0) {
    const a = crypto.createHash('sha256').update(candidate).digest();
    const b = crypto.createHash('sha256').update(envPass).digest();
    return crypto.timingSafeEqual(a, b);
  }
  const stored = readStoredHash();
  if (!stored) return false;
  return checkSecret(candidate, stored.salt, stored.hash);
}

// ==================== PLAYER ACCOUNTS (USERNAME + PASSWORD) ====================

interface StoredUser {
  id: string;
  username: string;
  usernameKey: string; // lowercase normalized for unique lookup
  salt: string;
  hash: string;
  house: string;
  avatarUrl: string;
  createdAt: number;
  lastLoginAt: number;
  state: {
    level: number;
    xp: number;
    coins: number;
    rating: number;
    wins: number;
    losses: number;
    streak: number;
    spinsUsed: number;
    freeSpinsLeft: number;
    packsOpened: number;
    powersBought: number;
    challengesSent: number;
    ownedCards: Record<string, number>;
    ownedPowers: Record<string, number>;
    deck: string[];
    championId: string;
    claimedAchievements: string[];
    matches: unknown[];
  };
}

const DEFAULT_STARTER_STATE: StoredUser['state'] = {
  level: 1,
  xp: 0,
  coins: 500,
  rating: 1200,
  wins: 0,
  losses: 0,
  streak: 0,
  spinsUsed: 0,
  freeSpinsLeft: 0,
  packsOpened: 0,
  powersBought: 0,
  challengesSent: 0,
  ownedCards: {
    harry_potter: 1,
    hermione_granger: 1,
    ron_weasley: 1,
    draco_malfoy: 1,
    cedric_diggory: 1,
    neville_longbottom: 1,
    luna_lovegood: 1,
    seamus_finnigan: 1,
  },
  ownedPowers: {},
  deck: ['harry_potter', 'hermione_granger', 'draco_malfoy'],
  championId: 'harry_potter',
  claimedAchievements: [],
  matches: [],
};

const VALID_HOUSES = new Set(['Gryffindor', 'Slytherin', 'Ravenclaw', 'Hufflepuff']);
const SAFE_DATA_IMG_RE = /^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/;

function readUsers(): StoredUser[] {
  try {
    if (!fs.existsSync(USERS_FILE)) return [];
    const raw = fs.readFileSync(USERS_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as StoredUser[]) : [];
  } catch {
    return [];
  }
}

function writeUsers(users: StoredUser[]): void {
  ensureDataDir();
  fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2), { mode: 0o600 });
}

function sanitizePublicUser(u: StoredUser) {
  return {
    id: u.id,
    username: u.username,
    house: u.house,
    avatarUrl: u.avatarUrl || '',
    createdAt: u.createdAt,
    lastLoginAt: u.lastLoginAt,
    state: u.state,
  };
}

function sanitizeAdminUserRow(u: StoredUser) {
  const ownedCardCount = Object.values(u.state.ownedCards || {}).reduce((a, b) => a + b, 0);
  const ownedUniqueCount = Object.values(u.state.ownedCards || {}).filter((v) => v > 0).length;
  return {
    id: u.id,
    username: u.username,
    house: u.house,
    avatarUrl: u.avatarUrl || '',
    coins: u.state.coins,
    level: u.state.level,
    rating: u.state.rating,
    wins: u.state.wins,
    losses: u.state.losses,
    ownedCardCount,
    ownedUniqueCount,
    cardsOwnedCount: ownedUniqueCount,
    ownedCards: u.state.ownedCards || {},
    deck: u.state.deck || [],
    championId: u.state.championId || '',
    createdAt: u.createdAt,
    lastLoginAt: u.lastLoginAt,
    online: activeUserIdsOnline.has(u.id),
  };
}

// ==================== SESSIONS & RATE LIMITING ====================

const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 7;
const adminSessions = new Map<string, { role: 'super_admin'; expiresAt: number }>();
const userSessions = new Map<string, { userId: string; expiresAt: number }>();
const activeUserIdsOnline = new Set<string>();

function issueAdminSession(): { token: string; expiresAt: number } {
  const token = crypto.randomBytes(32).toString('hex');
  const expiresAt = Date.now() + 1000 * 60 * 60 * 6;
  adminSessions.set(token, { role: 'super_admin', expiresAt });
  return { token, expiresAt };
}

function issueUserSession(userId: string): { token: string; expiresAt: number } {
  const token = crypto.randomBytes(32).toString('hex');
  const expiresAt = Date.now() + SESSION_TTL_MS;
  userSessions.set(token, { userId, expiresAt });
  activeUserIdsOnline.add(userId);
  return { token, expiresAt };
}

function extractBearer(req: Request): string | null {
  const header = req.headers.authorization || '';
  if (!header.startsWith('Bearer ')) return null;
  const token = header.slice(7).trim();
  return token.length > 0 ? token : null;
}

function requireAdmin(req: Request, res: Response, next: NextFunction): void {
  const token = extractBearer(req);
  if (!token) {
    res.status(401).json({ error: 'Authentication required' });
    return;
  }
  const session = adminSessions.get(token);
  if (!session || session.expiresAt < Date.now()) {
    if (session) adminSessions.delete(token);
    res.status(401).json({ error: 'Session expired' });
    return;
  }
  next();
}

function requireUser(req: Request, res: Response, next: NextFunction): void {
  const token = extractBearer(req);
  if (!token) {
    res.status(401).json({ error: 'Sign in required' });
    return;
  }
  const session = userSessions.get(token);
  if (!session || session.expiresAt < Date.now()) {
    if (session) userSessions.delete(token);
    res.status(401).json({ error: 'Session expired' });
    return;
  }
  (req as Request & { userId: string }).userId = session.userId;
  next();
}

const failedAttempts = new Map<string, { count: number; resetAt: number }>();
const MAX_ATTEMPTS = 12;
const WINDOW_MS = 10 * 60 * 1000;

function checkRateLimit(ip: string): boolean {
  const now = Date.now();
  const entry = failedAttempts.get(ip);
  if (!entry || entry.resetAt < now) {
    failedAttempts.set(ip, { count: 0, resetAt: now + WINDOW_MS });
    return true;
  }
  return entry.count < MAX_ATTEMPTS;
}

function recordFailure(ip: string): void {
  const now = Date.now();
  const entry = failedAttempts.get(ip);
  if (!entry || entry.resetAt < now) {
    failedAttempts.set(ip, { count: 1, resetAt: now + WINDOW_MS });
  } else {
    entry.count += 1;
  }
}

// ==================== PLAYER AUTH ROUTES ====================

app.post('/api/auth/register', (req: Request, res: Response) => {
  const username = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  const houseRaw = typeof req.body?.house === 'string' ? req.body.house : 'Gryffindor';
  const house = VALID_HOUSES.has(houseRaw) ? houseRaw : 'Gryffindor';

  if (username.length < 3 || username.length > 24 || !/^[a-zA-Z0-9_ .-]+$/.test(username)) {
    res.status(400).json({ error: 'Username must be 3–24 characters (letters, numbers, spaces, _ or -).' });
    return;
  }
  if (password.length < 4 || password.length > 128) {
    res.status(400).json({ error: 'Password must be at least 4 characters.' });
    return;
  }

  const users = readUsers();
  const key = username.toLowerCase();
  if (users.some((u) => u.usernameKey === key)) {
    res.status(409).json({ error: 'That username is already taken. Sign in instead.' });
    return;
  }

  const { salt, hash } = hashSecret(password);
  const now = Date.now();
  const newUser: StoredUser = {
    id: `u_${crypto.randomBytes(6).toString('hex')}`,
    username,
    usernameKey: key,
    salt,
    hash,
    house,
    avatarUrl: '',
    createdAt: now,
    lastLoginAt: now,
    state: JSON.parse(JSON.stringify(DEFAULT_STARTER_STATE)),
  };
  users.push(newUser);
  writeUsers(users);

  const { token, expiresAt } = issueUserSession(newUser.id);
  res.status(201).json({ token, expiresAt, user: sanitizePublicUser(newUser) });
});

app.post('/api/auth/login', (req: Request, res: Response) => {
  const ip = req.ip || 'unknown';
  if (!checkRateLimit(ip)) {
    res.status(429).json({ error: 'Too many failed attempts. Try again later.' });
    return;
  }
  const username = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  if (!username || !password) {
    res.status(400).json({ error: 'Enter both username and password.' });
    return;
  }

  const users = readUsers();
  const user = users.find((u) => u.usernameKey === username.toLowerCase());
  if (!user || !checkSecret(password, user.salt, user.hash)) {
    recordFailure(ip);
    res.status(401).json({ error: 'Invalid username or password.' });
    return;
  }
  failedAttempts.delete(ip);
  user.lastLoginAt = Date.now();
  writeUsers(users);

  const { token, expiresAt } = issueUserSession(user.id);
  res.json({ token, expiresAt, user: sanitizePublicUser(user) });
});

app.post('/api/auth/logout', (req: Request, res: Response) => {
  const token = extractBearer(req);
  if (token) {
    const sess = userSessions.get(token);
    if (sess) activeUserIdsOnline.delete(sess.userId);
    userSessions.delete(token);
  }
  res.json({ ok: true });
});

app.get('/api/auth/me', requireUser, (req: Request, res: Response) => {
  const userId = (req as Request & { userId: string }).userId;
  const users = readUsers();
  const user = users.find((u) => u.id === userId);
  if (!user) {
    res.status(404).json({ error: 'Account not found' });
    return;
  }
  res.json({ user: sanitizePublicUser(user) });
});

app.put('/api/auth/profile', requireUser, (req: Request, res: Response) => {
  const userId = (req as Request & { userId: string }).userId;
  const users = readUsers();
  const user = users.find((u) => u.id === userId);
  if (!user) {
    res.status(404).json({ error: 'Account not found' });
    return;
  }

  if (typeof req.body?.username === 'string') {
    const nextName = req.body.username.trim();
    if (nextName.length < 3 || nextName.length > 24 || !/^[a-zA-Z0-9_ .-]+$/.test(nextName)) {
      res.status(400).json({ error: 'Username must be 3–24 characters.' });
      return;
    }
    const nextKey = nextName.toLowerCase();
    if (users.some((u) => u.id !== userId && u.usernameKey === nextKey)) {
      res.status(409).json({ error: 'Username is already taken by another player.' });
      return;
    }
    user.username = nextName;
    user.usernameKey = nextKey;
  }

  if (typeof req.body?.house === 'string' && VALID_HOUSES.has(req.body.house)) {
    user.house = req.body.house;
  }

  if (req.body?.avatarUrl !== undefined) {
    const av = typeof req.body.avatarUrl === 'string' ? req.body.avatarUrl.trim() : '';
    if (av === '' || (SAFE_DATA_IMG_RE.test(av) && av.length < 2_200_000)) {
      user.avatarUrl = av;
    } else {
      res.status(400).json({ error: 'Invalid avatar image format or size.' });
      return;
    }
  }

  writeUsers(users);
  res.json({ user: sanitizePublicUser(user) });
});

app.put('/api/auth/state', requireUser, (req: Request, res: Response) => {
  const userId = (req as Request & { userId: string }).userId;
  const incoming = req.body?.state;
  if (!incoming || typeof incoming !== 'object') {
    res.status(400).json({ error: 'Missing state object' });
    return;
  }

  const users = readUsers();
  const user = users.find((u) => u.id === userId);
  if (!user) {
    res.status(404).json({ error: 'Account not found' });
    return;
  }

  user.state = {
    level: Math.max(1, Number(incoming.level ?? user.state.level) || 1),
    xp: Math.max(0, Number(incoming.xp ?? user.state.xp) || 0),
    coins: Math.max(0, Number(incoming.coins ?? user.state.coins) || 0),
    rating: Math.max(0, Number(incoming.rating ?? user.state.rating) || 0),
    wins: Math.max(0, Number(incoming.wins ?? user.state.wins) || 0),
    losses: Math.max(0, Number(incoming.losses ?? user.state.losses) || 0),
    streak: Math.max(0, Number(incoming.streak ?? user.state.streak) || 0),
    spinsUsed: Math.max(0, Number(incoming.spinsUsed ?? user.state.spinsUsed) || 0),
    freeSpinsLeft: Math.max(0, Number(incoming.freeSpinsLeft ?? user.state.freeSpinsLeft) || 0),
    packsOpened: Math.max(0, Number(incoming.packsOpened ?? user.state.packsOpened) || 0),
    powersBought: Math.max(0, Number(incoming.powersBought ?? user.state.powersBought) || 0),
    challengesSent: Math.max(0, Number(incoming.challengesSent ?? user.state.challengesSent) || 0),
    ownedCards:
      incoming.ownedCards && typeof incoming.ownedCards === 'object' ? incoming.ownedCards : user.state.ownedCards,
    ownedPowers:
      incoming.ownedPowers && typeof incoming.ownedPowers === 'object'
        ? incoming.ownedPowers
        : user.state.ownedPowers,
    deck: Array.isArray(incoming.deck) ? incoming.deck.slice(0, 3) : user.state.deck,
    championId: typeof incoming.championId === 'string' ? incoming.championId : user.state.championId,
    claimedAchievements: Array.isArray(incoming.claimedAchievements)
      ? incoming.claimedAchievements
      : user.state.claimedAchievements,
    matches: Array.isArray(incoming.matches) ? incoming.matches.slice(0, 40) : user.state.matches,
  };
  writeUsers(users);
  res.json({ ok: true, coins: user.state.coins });
});

// ==================== ADMIN AUTH ROUTES ====================

app.get('/api/admin/status', (_req: Request, res: Response) => {
  const envConfigured = getEnvPasscode().length > 0;
  const storedConfigured = Boolean(readStoredHash());
  res.json({
    configured: envConfigured || storedConfigured,
    source: envConfigured ? 'env' : storedConfigured ? 'claimed' : 'none',
  });
});

app.post('/api/admin/setup', (req: Request, res: Response) => {
  if (getEnvPasscode().length > 0 || readStoredHash() !== null) {
    res.status(409).json({ error: 'Admin password is already configured.' });
    return;
  }
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  if (password.length < 8 || password.length > 128) {
    res.status(400).json({ error: 'Password must be between 8 and 128 characters.' });
    return;
  }
  writeStoredHash(password);
  const { token, expiresAt } = issueAdminSession();
  res.json({ token, expiresAt, role: 'super_admin' });
});

app.post('/api/admin/login', (req: Request, res: Response) => {
  const ip = req.ip || 'unknown';
  if (!checkRateLimit(ip)) {
    res.status(429).json({ error: 'Too many failed attempts. Try again later.' });
    return;
  }
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  if (!verifyAdminPassword(password)) {
    recordFailure(ip);
    res.status(401).json({ error: 'Invalid admin password.' });
    return;
  }
  failedAttempts.delete(ip);
  const { token, expiresAt } = issueAdminSession();
  res.json({ token, expiresAt, role: 'super_admin' });
});

app.get('/api/admin/verify', requireAdmin, (_req: Request, res: Response) => {
  res.json({ authenticated: true, role: 'super_admin' });
});

app.post('/api/admin/logout', (req: Request, res: Response) => {
  const token = extractBearer(req);
  if (token) adminSessions.delete(token);
  res.json({ ok: true });
});

app.post('/api/admin/change-password', requireAdmin, (req: Request, res: Response) => {
  if (getEnvPasscode().length > 0) {
    res.status(400).json({ error: 'Password is managed by the server ADMIN_PASSCODE secret.' });
    return;
  }
  const currentPassword = typeof req.body?.currentPassword === 'string' ? req.body.currentPassword : '';
  const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';
  if (!verifyAdminPassword(currentPassword)) {
    res.status(401).json({ error: 'Current password is incorrect.' });
    return;
  }
  if (newPassword.length < 8 || newPassword.length > 128) {
    res.status(400).json({ error: 'New password must be between 8 and 128 characters.' });
    return;
  }
  writeStoredHash(newPassword);
  res.json({ ok: true });
});

// ==================== ADMIN REAL PLAYER MANAGEMENT ====================

app.get('/api/admin/users', requireAdmin, (_req: Request, res: Response) => {
  const users = readUsers();
  res.json({
    users: users.map(sanitizeAdminUserRow),
  });
});

app.post('/api/admin/users/:id/coins', requireAdmin, (req: Request, res: Response) => {
  const targetId = req.params.id;
  const delta = Number(req.body?.delta);
  if (!Number.isFinite(delta) || delta === 0) {
    res.status(400).json({ error: 'Provide a non-zero numeric Galleons amount.' });
    return;
  }
  const users = readUsers();
  const user = users.find((u) => u.id === targetId);
  if (!user) {
    res.status(404).json({ error: 'Player account not found.' });
    return;
  }
  user.state.coins = Math.max(0, Math.round(user.state.coins + delta));
  writeUsers(users);
  res.json({ user: sanitizeAdminUserRow(user) });
});

app.post('/api/admin/users/:id/card', requireAdmin, (req: Request, res: Response) => {
  const targetId = req.params.id;
  const cardId = typeof req.body?.cardId === 'string' ? req.body.cardId.trim() : '';
  if (!cardId) {
    res.status(400).json({ error: 'Card ID is required.' });
    return;
  }
  const users = readUsers();
  if (targetId === 'ALL') {
    users.forEach((u) => {
      u.state.ownedCards[cardId] = (u.state.ownedCards[cardId] || 0) + 1;
    });
    writeUsers(users);
    res.json({ ok: true, count: users.length });
    return;
  }
  const user = users.find((u) => u.id === targetId);
  if (!user) {
    res.status(404).json({ error: 'Player account not found.' });
    return;
  }
  user.state.ownedCards[cardId] = (user.state.ownedCards[cardId] || 0) + 1;
  writeUsers(users);
  res.json({ user: sanitizeAdminUserRow(user) });
});

app.delete('/api/admin/users/:id/card/:cardId', requireAdmin, (req: Request, res: Response) => {
  const targetId = req.params.id;
  const cardId = typeof req.params.cardId === 'string' ? req.params.cardId.trim() : '';
  const removeAll = req.query.all === 'true';
  if (!cardId) {
    res.status(400).json({ error: 'Card ID is required.' });
    return;
  }
  const users = readUsers();
  const user = users.find((u) => u.id === targetId);
  if (!user) {
    res.status(404).json({ error: 'Player account not found.' });
    return;
  }
  const currentCount = user.state.ownedCards[cardId] || 0;
  if (currentCount <= 0) {
    res.status(404).json({ error: 'Player does not own this card.' });
    return;
  }
  if (removeAll || currentCount <= 1) {
    delete user.state.ownedCards[cardId];
    user.state.deck = (user.state.deck || []).filter((id) => id !== cardId);
    if (user.state.championId === cardId) {
      const remainingOwned = Object.keys(user.state.ownedCards).filter(
        (id) => (user.state.ownedCards[id] || 0) > 0
      );
      user.state.championId = user.state.deck[0] || remainingOwned[0] || '';
    }
  } else {
    user.state.ownedCards[cardId] = currentCount - 1;
  }
  writeUsers(users);
  res.json({ user: sanitizeAdminUserRow(user) });
});

// Mount Vite in dev or serve built assets in prod
async function start() {
  if (!isProd) {
    const { createServer } = await import('vite');
    const vite = await createServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Harry Potter Card Arena listening on http://localhost:${PORT}`);
  });
}

start().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
