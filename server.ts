import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import { WebSocketServer, WebSocket } from 'ws';
import {
  CHEST_DEFS,
  MAX_COINS,
  PLATINUM_EMPEROR_COST,
  PVP_MATCH_DURATION_SEC,
  applyDailyLoginClaim,
  buyNextDayReward,
  defaultSave,
  getArmorUpgradeCost,
  getBulkUpgradeCost,
  getDamageUpgradeCost,
  getGunUpgradeCost,
  getSkillLevelUpgradeCost,
  normalizeSaveData,
  type DifficultyId,
  type SaveData,
} from './src/game/gameData';
import {
  BADGE_DEFS,
  QUEST_DEFS,
  TITLE_DEFS,
  evaluateTitleProgress,
  getBadgeStatus,
  hasAllDivineTitles,
  type ProgressionEvalContext,
} from './src/game/progression';

type AdminCommand =
  | 'coins'
  | 'crates'
  | 'skills'
  | 'weapons'
  | 'characters'
  | 'levels'
  | 'waves'
  | 'repair'
  | 'unlockAll'
  | 'moderateRooms';

type AdminRole = 'helper' | 'admin' | 'co_owner';
type RoomVisibility = 'private' | 'worldwide';
type RoomStatus = 'lobby' | 'active' | 'closed';
type MemberStatus = 'pending' | 'approved' | 'rejected' | 'kicked';

interface StoredAccount {
  username: string;
  usernameKey: string;
  salt: string;
  passwordHash: string;
  saveData: SaveData;
  createdAt: number;
  updatedAt: number;
}

interface StoredGrant {
  usernameKey: string;
  username: string;
  role: AdminRole;
  permissions: AdminCommand[];
  grantedBy: string;
  updatedAt: number;
}

interface StoredBan {
  banKey: string;
  targetType: 'username';
  targetValue: string;
  reason: string;
  bannedBy: string;
  bannedAt: number;
}

interface StoredRoomMember {
  uid: string;
  roomCode: string;
  displayName: string;
  status: MemberStatus;
  characterName: string;
  knifeLabel: string;
  x: number;
  y: number;
  z: number;
  yaw: number;
  health: number;
  kills: number;
  updatedAt: number;
}

interface StoredRoom {
  roomCode: string;
  name: string;
  hostUid: string;
  hostName: string;
  visibility: RoomVisibility;
  costPaid: number;
  difficulty: DifficultyId;
  waveNumber: number;
  status: RoomStatus;
  createdAt: number;
  updatedAt: number;
  members: Record<string, StoredRoomMember>;
}

interface AntiCheatEvent {
  reason: string;
  severity: 'warn' | 'critical';
  at: number;
}

interface AntiCheatRecord {
  usernameKey: string;
  username: string;
  strikes: number;
  lastReason: string;
  lastDetectedAt: number;
  autoBanned: boolean;
  events: AntiCheatEvent[];
}

interface LivePlayerTelemetry {
  usernameKey: string;
  username: string;
  role: AdminRole | 'owner' | 'emperor' | 'player';
  mode: string;
  status: 'playing' | 'lobby' | 'paused';
  roomCode: string;
  wave: number;
  health: number;
  armorHp: number;
  armorMax: number;
  coins: number;
  skillLevel: number;
  equippedKnife: string;
  equippedAbility: string;
  abilityEvoName: string;
  x: number;
  y: number;
  z: number;
  yaw: number;
  pitch: number;
  kills: number;
  platinumEmperor: boolean;
  frameDataUrl: string;
  streamingVision: boolean;
  strikes: number;
  lastFlag: string;
  updatedAt: number;
}

interface ArenaStore {
  sessionSecret: string;
  accounts: Record<string, StoredAccount>;
  grants: Record<string, StoredGrant>;
  bans: Record<string, StoredBan>;
  rooms: Record<string, StoredRoom>;
  antiCheat: Record<string, AntiCheatRecord>;
}

interface AccessPayload {
  isAdmin: boolean;
  isSuperAdmin: boolean;
  isCoOwner: boolean;
  role: AdminRole | 'owner' | 'none';
  isBanned: boolean;
  banReason: string;
  permissions: AdminCommand[];
}

interface AuthenticatedRequest extends Request {
  authAccount?: StoredAccount;
  authAccess?: AccessPayload;
  authToken?: string;
}

const PORT = 3000;
const OWNER_USERNAME = (process.env.OWNER_USERNAME || 'Abhi_owner67').trim() || 'Abhi_owner67';
const OWNER_KEY = normalizeKey(OWNER_USERNAME);
const OWNER_BOOTSTRAP_SALT = '94cb705b0b4a3feb2694118c74f8f4c6';
const OWNER_BOOTSTRAP_HASH =
  '10a0124e89acfb187153b5827673aa6ad3462c0674b640df077fc80ab4fec02208ca4607411e19d0410f151c1b5f68bca50900af1ea56bb8e525af95cd826c6c';

const ALL_ADMIN_COMMANDS: AdminCommand[] = [
  'coins',
  'crates',
  'skills',
  'weapons',
  'characters',
  'levels',
  'waves',
  'repair',
  'unlockAll',
  'moderateRooms',
];
const HELPER_COMMANDS: AdminCommand[] = ['coins', 'crates', 'repair'];
const ADMIN_TIER_COMMANDS: AdminCommand[] = [
  'coins',
  'crates',
  'skills',
  'weapons',
  'characters',
  'levels',
  'waves',
  'repair',
  'moderateRooms',
];
const ALLOWED_CMD_SET = new Set<string>(ALL_ADMIN_COMMANDS);
const ALLOWED_ROLE_SET = new Set<string>(['helper', 'admin', 'co_owner']);
const USERNAME_RE = /^[a-zA-Z0-9_]{3,24}$/;
const SESSION_COOKIE_NAME = 'ba_guest_session';
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const PRIVATE_ROOM_COST = 10_000;
const WORLDWIDE_ROOM_COST = 500_000;

const DATA_DIR = path.resolve(process.cwd(), '.data');
const STORE_PATH = path.join(DATA_DIR, 'arena-store.json');

function normalizeKey(value: string): string {
  return value.trim().toLowerCase().replace(/[^a-z0-9_]/g, '');
}

function hashPassword(password: string, salt = crypto.randomBytes(16).toString('hex')): {
  salt: string;
  passwordHash: string;
} {
  const passwordHash = crypto.scryptSync(password, salt, 64).toString('hex');
  return { salt, passwordHash };
}

function verifyPasswordHash(password: string, salt: string, expectedHash: string): boolean {
  try {
    const derived = crypto.scryptSync(password, salt, 64);
    const expected = Buffer.from(expectedHash, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

function verifyPlainSecretEqual(input: string, expected: string): boolean {
  const a = crypto.createHash('sha256').update(input).digest();
  const b = crypto.createHash('sha256').update(expected).digest();
  return crypto.timingSafeEqual(a, b);
}

function sanitizePermissions(raw: unknown): AdminCommand[] {
  if (!Array.isArray(raw)) return [];
  const out: AdminCommand[] = [];
  for (const item of raw) {
    if (typeof item === 'string' && ALLOWED_CMD_SET.has(item) && !out.includes(item as AdminCommand)) {
      out.push(item as AdminCommand);
    }
  }
  return out;
}

function inferRole(perms: AdminCommand[], rawRole?: unknown): AdminRole {
  if (typeof rawRole === 'string' && ALLOWED_ROLE_SET.has(rawRole)) {
    return rawRole as AdminRole;
  }
  if (perms.includes('unlockAll') || perms.length >= ALL_ADMIN_COMMANDS.length) return 'co_owner';
  if (perms.length > HELPER_COMMANDS.length || perms.includes('moderateRooms') || perms.includes('waves')) {
    return 'admin';
  }
  return 'helper';
}

function defaultPermsForRole(role: AdminRole): AdminCommand[] {
  if (role === 'co_owner') return [...ALL_ADMIN_COMMANDS];
  if (role === 'admin') return [...ADMIN_TIER_COMMANDS];
  return [...HELPER_COMMANDS];
}

function loadStore(): ArenaStore {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  let parsed: Partial<ArenaStore> | null = null;
  if (fs.existsSync(STORE_PATH)) {
    try {
      parsed = JSON.parse(fs.readFileSync(STORE_PATH, 'utf8')) as Partial<ArenaStore>;
    } catch {
      parsed = null;
    }
  }

  const now = Date.now();
  const store: ArenaStore = {
    sessionSecret:
      process.env.SESSION_SECRET?.trim() ||
      (typeof parsed?.sessionSecret === 'string' && parsed.sessionSecret.length >= 32
        ? parsed.sessionSecret
        : crypto.randomBytes(32).toString('hex')),
    accounts: parsed?.accounts && typeof parsed.accounts === 'object' ? { ...parsed.accounts } : {},
    grants: parsed?.grants && typeof parsed.grants === 'object' ? { ...parsed.grants } : {},
    bans: parsed?.bans && typeof parsed.bans === 'object' ? { ...parsed.bans } : {},
    rooms: parsed?.rooms && typeof parsed.rooms === 'object' ? { ...parsed.rooms } : {},
    antiCheat: parsed?.antiCheat && typeof parsed.antiCheat === 'object' ? { ...parsed.antiCheat } : {},
  };

  // Seed or preserve Owner account
  if (!store.accounts[OWNER_KEY]) {
    store.accounts[OWNER_KEY] = {
      username: OWNER_USERNAME,
      usernameKey: OWNER_KEY,
      salt: OWNER_BOOTSTRAP_SALT,
      passwordHash: OWNER_BOOTSTRAP_HASH,
      saveData: defaultSave(),
      createdAt: now,
      updatedAt: now,
    };
  } else {
    store.accounts[OWNER_KEY].username = OWNER_USERNAME;
    store.accounts[OWNER_KEY].usernameKey = OWNER_KEY;
    store.accounts[OWNER_KEY].saveData = normalizeSaveData(store.accounts[OWNER_KEY].saveData);
  }

  // Ensure owner is never banned, downgraded, or flagged
  delete store.bans[OWNER_KEY];
  delete store.grants[OWNER_KEY];
  delete store.antiCheat[OWNER_KEY];

  return store;
}

const store = loadStore();
const livePlayers = new Map<string, LivePlayerTelemetry>();
let persistTimer: NodeJS.Timeout | null = null;

function recordAntiCheatStrike(
  account: StoredAccount,
  reason: string,
  severity: 'warn' | 'critical' = 'warn'
): AntiCheatRecord | null {
  if (account.usernameKey === OWNER_KEY) return null;
  const now = Date.now();
  const existing = store.antiCheat[account.usernameKey] ?? {
    usernameKey: account.usernameKey,
    username: account.username,
    strikes: 0,
    lastReason: '',
    lastDetectedAt: 0,
    autoBanned: false,
    events: [],
  };
  const weight = severity === 'critical' ? 2 : 1;
  existing.strikes += weight;
  existing.lastReason = reason;
  existing.lastDetectedAt = now;
  existing.events = [{ reason, severity, at: now }, ...existing.events].slice(0, 12);

  if (existing.strikes >= 4 && !store.bans[account.usernameKey]) {
    existing.autoBanned = true;
    store.bans[account.usernameKey] = {
      banKey: account.usernameKey,
      targetType: 'username',
      targetValue: account.username,
      reason: `Auto-banned by Anti-Cheat: ${reason}`,
      bannedBy: 'Anti-Cheat Sentinel',
      bannedAt: now,
    };
    delete store.grants[account.usernameKey];
    livePlayers.delete(account.usernameKey);
  }

  store.antiCheat[account.usernameKey] = existing;
  const live = livePlayers.get(account.usernameKey);
  if (live) {
    live.strikes = existing.strikes;
    live.lastFlag = reason;
  }
  schedulePersist();
  return existing;
}

function flushStoreSync(): void {
  if (persistTimer) {
    clearTimeout(persistTimer);
    persistTimer = null;
  }
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    const tmp = `${STORE_PATH}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(store), 'utf8');
    fs.renameSync(tmp, STORE_PATH);
  } catch (err) {
    console.error('Failed to persist store:', err);
  }
}

function schedulePersist(): void {
  if (persistTimer) return;
  persistTimer = setTimeout(() => {
    persistTimer = null;
    flushStoreSync();
  }, 150);
}

function getSessionSecret(): string {
  return process.env.SESSION_SECRET?.trim() || store.sessionSecret;
}

function signSessionToken(usernameKey: string): string {
  const payload = Buffer.from(
    JSON.stringify({
      sub: usernameKey,
      exp: Date.now() + SESSION_TTL_MS,
    }),
    'utf8'
  ).toString('base64url');
  const sig = crypto
    .createHmac('sha256', getSessionSecret())
    .update(payload)
    .digest('base64url');
  return `${payload}.${sig}`;
}

function verifySessionToken(token: string): { sub: string; exp: number } | null {
  try {
    const parts = token.split('.');
    if (parts.length !== 2) return null;
    const [payload, sig] = parts;
    const expectedSig = crypto
      .createHmac('sha256', getSessionSecret())
      .update(payload)
      .digest('base64url');
    const sigBuf = Buffer.from(sig, 'utf8');
    const expBuf = Buffer.from(expectedSig, 'utf8');
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      return null;
    }
    const decoded = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as {
      sub?: string;
      exp?: number;
    };
    if (!decoded?.sub || !decoded?.exp || Date.now() > decoded.exp) return null;
    return { sub: decoded.sub, exp: decoded.exp };
  } catch {
    return null;
  }
}

function parseCookies(req: Request): Record<string, string> {
  const header = req.headers.cookie;
  if (!header) return {};
  const out: Record<string, string> = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) {
      try {
        out[key] = decodeURIComponent(val);
      } catch {
        out[key] = val;
      }
    }
  }
  return out;
}

function setSessionCookie(res: Response, req: Request, token: string): void {
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  const parts = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    `Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`,
    isHttps ? 'SameSite=None' : 'SameSite=Lax',
  ];
  if (isHttps) parts.push('Secure');
  res.setHeader('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(res: Response, req: Request): void {
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  const parts = [
    `${SESSION_COOKIE_NAME}=`,
    'Path=/',
    'HttpOnly',
    'Max-Age=0',
    isHttps ? 'SameSite=None' : 'SameSite=Lax',
  ];
  if (isHttps) parts.push('Secure');
  res.setHeader('Set-Cookie', parts.join('; '));
}

function buildServerProgressionCtx(save: SaveData): ProgressionEvalContext {
  const uniqueSkins = new Set<number>();
  for (const item of save.inventory) {
    uniqueSkins.add(item.skin);
  }
  return {
    coins: save.coins,
    armorLevel: save.armorLevel,
    damageLevel: save.damageLevel,
    gunLevel: save.gunLevel,
    skillLevel: save.skillLevel,
    bestDuelStreak: save.bestDuelStreak,
    uniqueSkinsOwned: uniqueSkins.size,
    totalKnivesOwned: save.inventory.length,
    ownedAbilitiesCount: save.ownedAbilities.length,
    ownedCharactersCount: save.ownedCharacters.length,
    platinumEmperor: save.platinumEmperor || save.ownedBadges.includes('platinum_emperor'),
    ownedBadges: save.ownedBadges,
    stats: save.stats,
  };
}

function hasEarnedDivineTester(save: SaveData): boolean {
  const ctx = buildServerProgressionCtx(save);
  const hasPlat = save.platinumEmperor || save.ownedBadges.includes('platinum_emperor');
  const allDivine = hasAllDivineTitles([], ctx, true);
  if (hasPlat && allDivine) return true;
  if (save.ownedBadges.includes('celestial_omnipotent') && allDivine && hasPlat) return true;
  return false;
}

const TESTER_COMMANDS: AdminCommand[] = ['coins', 'crates', 'repair'];

function computeAccess(usernameKey: string): AccessPayload {
  if (usernameKey === OWNER_KEY) {
    return {
      isAdmin: true,
      isSuperAdmin: true,
      isCoOwner: false,
      role: 'owner',
      isBanned: false,
      banReason: '',
      permissions: [...ALL_ADMIN_COMMANDS],
    };
  }
  const ban = store.bans[usernameKey];
  if (ban) {
    return {
      isAdmin: false,
      isSuperAdmin: false,
      isCoOwner: false,
      role: 'none',
      isBanned: true,
      banReason: ban.reason || '',
      permissions: [],
    };
  }
  const acc = store.accounts[usernameKey];
  const earnedTester = acc ? hasEarnedDivineTester(normalizeSaveData(acc.saveData)) : false;
  const grant = store.grants[usernameKey];
  if (!grant || grant.permissions.length === 0) {
    if (earnedTester) {
      return {
        isAdmin: true,
        isSuperAdmin: false,
        isCoOwner: false,
        role: 'helper',
        isBanned: false,
        banReason: '',
        permissions: [...TESTER_COMMANDS],
      };
    }
    return {
      isAdmin: false,
      isSuperAdmin: false,
      isCoOwner: false,
      role: 'none',
      isBanned: false,
      banReason: '',
      permissions: [],
    };
  }
  const perms = new Set<AdminCommand>(grant.permissions);
  if (earnedTester) {
    for (const c of TESTER_COMMANDS) perms.add(c);
  }
  return {
    isAdmin: true,
    isSuperAdmin: false,
    isCoOwner: grant.role === 'co_owner',
    role: grant.role,
    isBanned: false,
    banReason: '',
    permissions: Array.from(perms),
  };
}

function publicAccount(acc: StoredAccount) {
  return {
    username: acc.username,
    usernameKey: acc.usernameKey,
    isOwner: acc.usernameKey === OWNER_KEY,
    createdAt: acc.createdAt,
  };
}

function extractToken(req: Request): string | null {
  const auth = req.headers.authorization;
  if (auth && auth.startsWith('Bearer ')) {
    const t = auth.slice(7).trim();
    if (t) return t;
  }
  const cookies = parseCookies(req);
  return cookies[SESSION_COOKIE_NAME] || null;
}

function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const token = extractToken(req);
  if (!token) {
    res.status(401).json({ error: 'Guest sign in required.' });
    return;
  }
  const decoded = verifySessionToken(token);
  if (!decoded) {
    res.status(401).json({ error: 'Guest session expired. Please sign in again.' });
    return;
  }
  const account = store.accounts[decoded.sub];
  if (!account) {
    res.status(401).json({ error: 'Guest account not found.' });
    return;
  }
  req.authAccount = account;
  req.authAccess = computeAccess(account.usernameKey);
  req.authToken = token;
  next();
}

function requireUnbanned(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  if (req.authAccess?.isBanned) {
    res.status(403).json({
      error: req.authAccess.banReason
        ? `Account banned: ${req.authAccess.banReason}`
        : 'This guest account is banned.',
      banned: true,
      banReason: req.authAccess.banReason || '',
    });
    return;
  }
  next();
}

function canViewPlayerVision(access: AccessPayload | undefined): boolean {
  if (!access || access.isBanned) return false;
  return access.isSuperAdmin || access.isCoOwner || access.role === 'admin';
}

function requireStaffManager(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  if (!req.authAccess || (!req.authAccess.isSuperAdmin && !req.authAccess.isCoOwner)) {
    res.status(403).json({ error: 'Only Owner or Co-Owner can manage roles or bans.' });
    return;
  }
  next();
}

function requireVisionViewer(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  if (!canViewPlayerVision(req.authAccess)) {
    res.status(403).json({ error: 'Only Owner, Co-Owner, or Admin can track live players and vision.' });
    return;
  }
  next();
}

function generateRoomCode(): string {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let out = '';
  for (let i = 0; i < 6; i++) {
    out += chars[Math.floor(Math.random() * chars.length)];
  }
  return out;
}

function sanitizeRoomView(room: StoredRoom) {
  return {
    roomCode: room.roomCode,
    name: room.name,
    hostUid: room.hostUid,
    hostName: room.hostName,
    visibility: room.visibility,
    costPaid: room.costPaid,
    difficulty: room.difficulty,
    waveNumber: room.waveNumber,
    status: room.status,
  };
}

async function startServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '512kb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, ts: Date.now() });
  });

  // --- Guest Account Auth Routes ---
  app.post('/api/auth/register', (req, res) => {
    const rawUser = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    if (!USERNAME_RE.test(rawUser)) {
      res.status(400).json({
        error: 'Username must be 3–24 characters using letters, numbers, or underscores.',
      });
      return;
    }
    if (password.length < 4 || password.length > 128) {
      res.status(400).json({ error: 'Password must be between 4 and 128 characters.' });
      return;
    }
    const key = normalizeKey(rawUser);
    if (key === OWNER_KEY) {
      res.status(403).json({ error: 'That username is reserved for the Owner. Use Sign In.' });
      return;
    }
    if (store.accounts[key]) {
      res.status(409).json({
        error: 'Guest username already exists. Switch to Sign In or pick another name.',
      });
      return;
    }
    const now = Date.now();
    const { salt, passwordHash } = hashPassword(password);
    const account: StoredAccount = {
      username: rawUser,
      usernameKey: key,
      salt,
      passwordHash,
      saveData: defaultSave(),
      createdAt: now,
      updatedAt: now,
    };
    store.accounts[key] = account;
    flushStoreSync();

    const token = signSessionToken(key);
    setSessionCookie(res, req, token);
    res.status(201).json({
      account: publicAccount(account),
      access: computeAccess(key),
      save: account.saveData,
      token,
    });
  });

  app.post('/api/auth/login', (req, res) => {
    const rawUser = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    if (!rawUser || !password) {
      res.status(400).json({ error: 'Enter your guest username and password.' });
      return;
    }
    const key = normalizeKey(rawUser);
    const account = store.accounts[key];
    if (!account) {
      res.status(401).json({ error: 'Guest account not found. Create it first or check spelling.' });
      return;
    }

    let valid = false;
    if (key === OWNER_KEY && process.env.OWNER_PASSCODE?.trim()) {
      valid = verifyPlainSecretEqual(password, process.env.OWNER_PASSCODE.trim());
    } else {
      valid = verifyPasswordHash(password, account.salt, account.passwordHash);
    }
    if (!valid) {
      res.status(401).json({ error: 'Incorrect password for this guest account.' });
      return;
    }

    const token = signSessionToken(key);
    setSessionCookie(res, req, token);
    res.json({
      account: publicAccount(account),
      access: computeAccess(key),
      save: normalizeSaveData(account.saveData),
      token,
    });
  });

  app.post('/api/auth/logout', (req, res) => {
    clearSessionCookie(res, req);
    res.json({ ok: true });
  });

  app.get('/api/auth/me', requireAuth, (req: AuthenticatedRequest, res) => {
    const account = req.authAccount!;
    const freshToken = signSessionToken(account.usernameKey);
    setSessionCookie(res, req, freshToken);
    res.json({
      account: publicAccount(account),
      access: req.authAccess!,
      save: normalizeSaveData(account.saveData),
      token: freshToken,
    });
  });

  // --- Per-Account Save Sync + Anti-Cheat Validation ---
  app.put('/api/save', requireAuth, requireUnbanned, (req: AuthenticatedRequest, res) => {
    const account = req.authAccount!;
    const access = req.authAccess!;
    const incoming = req.body?.save;
    if (!incoming || typeof incoming !== 'object') {
      res.status(400).json({ error: 'Invalid save payload.' });
      return;
    }

    const raw = incoming as Record<string, unknown>;
    const normalized = normalizeSaveData(incoming);
    const prevAccess = computeAccess(account.usernameKey);

    if (!access.isSuperAdmin) {
      const hasPerm = (cmd: AdminCommand) => access.permissions.includes(cmd);
      const prev = normalizeSaveData(account.saveData);
      let cheatReason = '';

      const rawCoins = Number(raw.coins);
      const rawMedkits = Number(raw.medkits);
      if (
        (raw.coins !== undefined && (!Number.isFinite(rawCoins) || rawCoins < -100 || rawCoins > MAX_COINS * 2)) ||
        (raw.medkits !== undefined && (!Number.isFinite(rawMedkits) || rawMedkits < 0 || rawMedkits > 25))
      ) {
        cheatReason = 'Invalid tampered save numbers (coins/medkits out of bounds)';
      }

      // Compute legitimate quest claim bonuses from newly claimed quests this period
      let questBonusCoins = 0;
      let questBonusCrates = 0;
      let questBonusSkillLevels = 0;
      for (const period of ['daily', 'weekly', 'monthly'] as const) {
        const prevBucket = prev.quests[period];
        const nextBucket = normalized.quests[period];
        const prevClaimed = prevBucket.periodKey === nextBucket.periodKey ? new Set(prevBucket.claimed) : new Set<string>();
        for (const qid of nextBucket.claimed) {
          if (prevClaimed.has(qid)) continue;
          const qDef = QUEST_DEFS.find((q) => q.period === period && q.id === qid);
          if (!qDef) continue;
          const prog = nextBucket.progress[qDef.metric] ?? 0;
          if (prog < qDef.target) {
            cheatReason = `Unauthorized quest claim for "${qDef.title}" before completion`;
            break;
          }
          questBonusCoins += qDef.reward.coins;
          questBonusCrates += qDef.reward.crates.length;
          questBonusSkillLevels += qDef.reward.skillLevels ?? 0;
        }
        if (cheatReason) break;
      }

      // Block absurd stat jumps used to spoof Divine titles or badges
      if (!cheatReason && !hasPerm('unlockAll')) {
        const killJump = normalized.stats.totalKills - prev.stats.totalKills;
        const bossJump = normalized.stats.bossKills - prev.stats.bossKills;
        const pvpJump = normalized.stats.pvpKills - prev.stats.pvpKills;
        const waveJump = normalized.stats.wavesCleared - prev.stats.wavesCleared;
        const highWaveJump = normalized.stats.highestWave - prev.stats.highestWave;
        const crateOpenJump = normalized.stats.cratesOpened - prev.stats.cratesOpened;
        const questClaimJump = normalized.stats.questsClaimed - prev.stats.questsClaimed;
        if (
          killJump > 500 ||
          bossJump > 120 ||
          pvpJump > 60 ||
          waveJump > 25 ||
          highWaveJump > 25 ||
          crateOpenJump > 250 ||
          questClaimJump > 18
        ) {
          cheatReason = 'Tampered progression stats jump detected';
        }
      }

      // Validate newly added badges (including Platinum Emperor) for BOTH cost AND requirements
      if (!cheatReason && !hasPerm('unlockAll')) {
        const prevBadgeSet = new Set(prev.ownedBadges);
        if (prev.platinumEmperor) prevBadgeSet.add('platinum_emperor');
        const nextBadgeSet = new Set(normalized.ownedBadges);
        if (normalized.platinumEmperor) nextBadgeSet.add('platinum_emperor');
        let requiredSpend = 0;
        const evalCtx = buildServerProgressionCtx({
          ...normalized,
          ownedBadges: prev.ownedBadges,
          platinumEmperor: prev.platinumEmperor,
        });

        for (const badgeId of nextBadgeSet) {
          if (prevBadgeSet.has(badgeId)) continue;
          const badge = BADGE_DEFS.find((b) => b.id === badgeId);
          if (!badge) continue;
          const st = getBadgeStatus(badge, [], evalCtx);
          if (!st.requirementsMet) {
            cheatReason = `Unauthorized ${badge.name} badge unlock without meeting requirements`;
            break;
          }
          // Note: Celestial Omnipotent requires Platinum Emperor; allow sequential purchase in same sync if both met
          requiredSpend += badge.cost;
        }
        if (!cheatReason && requiredSpend > 0) {
          const maxSpendable = prev.coins + questBonusCoins;
          if (maxSpendable < requiredSpend || prev.coins + questBonusCoins - normalized.coins < requiredSpend * 0.85) {
            cheatReason = 'Unauthorized badge unlock without spending required coins';
          }
        }
      }

      // Strip any forged titles that don't actually satisfy their requirements
      if (!cheatReason && !hasPerm('unlockAll')) {
        const titleCtx = buildServerProgressionCtx(normalized);
        const prevTitleSet = new Set(prev.unlockedTitles);
        const validTitles: string[] = [];
        for (const tid of normalized.unlockedTitles) {
          if (prevTitleSet.has(tid)) {
            const def = TITLE_DEFS.find((t) => t.id === tid);
            if (def && (def.tier !== 'divine' || evaluateTitleProgress(def, titleCtx).unlocked)) {
              validTitles.push(tid);
            }
            continue;
          }
          const def = TITLE_DEFS.find((t) => t.id === tid);
          if (def && evaluateTitleProgress(def, titleCtx).unlocked) {
            validTitles.push(tid);
          }
        }
        normalized.unlockedTitles = validTitles;
        if (normalized.equippedTitle && !validTitles.includes(normalized.equippedTitle)) {
          normalized.equippedTitle = '';
        }
      }

      if (!cheatReason && !hasPerm('coins') && !hasPerm('unlockAll')) {
        const coinGain = normalized.coins - prev.coins - questBonusCoins;
        if (coinGain > 2_000_000_000 || (coinGain > 250_000_000 && coinGain > prev.coins * 25 + 25_000_000)) {
          cheatReason = `Unauthorized massive coin injection (+${coinGain.toLocaleString()})`;
        }
      }

      if (!cheatReason && !hasPerm('levels') && !hasPerm('unlockAll')) {
        const armorJump = normalized.armorLevel - prev.armorLevel;
        const dmgJump = normalized.damageLevel - prev.damageLevel;
        const gunJump = normalized.gunLevel - prev.gunLevel;
        const skillJump = normalized.skillLevel - prev.skillLevel - questBonusSkillLevels;

        if ((armorJump >= 5 || dmgJump >= 5 || gunJump >= 5 || skillJump >= 5) && normalized.coins >= prev.coins) {
          cheatReason = 'Unauthorized upgrade level spike without spending coins';
        } else if (armorJump >= 20 && normalized.coins > prev.coins - getBulkUpgradeCost(getArmorUpgradeCost, prev.armorLevel, Math.min(20, armorJump)) * 0.5) {
          cheatReason = 'Tampered Armor level jump beyond coin balance';
        } else if (dmgJump >= 20 && normalized.coins > prev.coins - getBulkUpgradeCost(getDamageUpgradeCost, prev.damageLevel, Math.min(20, dmgJump)) * 0.5) {
          cheatReason = 'Tampered Damage level jump beyond coin balance';
        } else if (gunJump >= 20 && normalized.coins > prev.coins - getBulkUpgradeCost(getGunUpgradeCost, prev.gunLevel, Math.min(20, gunJump)) * 0.5) {
          cheatReason = 'Tampered Turret level jump beyond coin balance';
        } else if (skillJump >= 20 && normalized.coins > prev.coins - getBulkUpgradeCost(getSkillLevelUpgradeCost, prev.skillLevel, Math.min(20, skillJump)) * 0.5) {
          cheatReason = 'Tampered Skill level jump beyond coin balance';
        }
      }

      if (!cheatReason && !hasPerm('crates') && !hasPerm('unlockAll')) {
        const crateDelta = normalized.crates.length - prev.crates.length - questBonusCrates;
        if (crateDelta > 15 && normalized.coins >= prev.coins - CHEST_DEFS[0].price * 5) {
          cheatReason = `Unauthorized bulk crate injection (+${crateDelta})`;
        }
      }

      if (!cheatReason && !hasPerm('weapons') && !hasPerm('unlockAll')) {
        const invDelta = normalized.inventory.length - prev.inventory.length;
        if (invDelta > 25) {
          cheatReason = `Unauthorized bulk knife unlock (+${invDelta})`;
        }
      }

      if (cheatReason) {
        const rec = recordAntiCheatStrike(account, cheatReason, 'critical');
        res.status(403).json({
          error: `Anti-Cheat rejected save: ${cheatReason}`,
          antiCheat: true,
          strikes: rec?.strikes ?? 2,
          banned: Boolean(rec?.autoBanned),
        });
        return;
      }
    }

    if (!access.isSuperAdmin) {
      normalized.dailyLogin = normalizeSaveData(account.saveData).dailyLogin;
    }

    account.saveData = normalized;
    account.updatedAt = Date.now();
    schedulePersist();
    const nextAccess = computeAccess(account.usernameKey);
    const accessChanged =
      nextAccess.role !== prevAccess.role ||
      nextAccess.isAdmin !== prevAccess.isAdmin ||
      nextAccess.permissions.join(',') !== prevAccess.permissions.join(',');
    if (accessChanged) {
      notifyUserAccessChanged(account.usernameKey);
    }
    res.json({ ok: true, save: normalized, access: nextAccess });
  });

  app.post('/api/daily-login/claim', requireAuth, requireUnbanned, (req: AuthenticatedRequest, res) => {
    const account = req.authAccount!;
    const prevSave = normalizeSaveData(account.saveData);
    const result = applyDailyLoginClaim(prevSave, new Date());
    if (!result) {
      res.status(409).json({
        error: "Already claimed today's daily login bonus. Come back tomorrow (UTC)!",
        alreadyClaimed: true,
        dailyLogin: prevSave.dailyLogin,
      });
      return;
    }
    account.saveData = result.nextSave;
    account.updatedAt = Date.now();
    schedulePersist();
    res.json({
      ok: true,
      save: result.nextSave,
      claim: result.claim,
    });
  });

  app.post('/api/daily-login/buy-next', requireAuth, requireUnbanned, (req: AuthenticatedRequest, res) => {
    const account = req.authAccount!;
    const prevSave = normalizeSaveData(account.saveData);
    const result = buyNextDayReward(prevSave, new Date());
    if (!result) {
      res.status(400).json({
        error: "Insufficient coins! Need 100M coins for normal days or 1B coins for Day 7 Mythic reward.",
      });
      return;
    }
    account.saveData = result.nextSave;
    account.updatedAt = Date.now();
    schedulePersist();
    res.json({
      ok: true,
      save: result.nextSave,
      claim: result.claim,
    });
  });

  function ingestPlayerTelemetry(
    account: StoredAccount,
    access: AccessPayload,
    body: Record<string, unknown>,
    streamingVision = false
  ): { entry: LivePlayerTelemetry; strikes: number; banned: boolean } {
    const now = Date.now();
    const clampNum = (v: unknown, min: number, max: number, fallback: number) => {
      const n = Number(v);
      return Number.isFinite(n) ? Math.max(min, Math.min(max, n)) : fallback;
    };

    const mode = String(body?.mode || 'lobby').trim().slice(0, 24) || 'lobby';
    const rawStatus = String(body?.status || '').trim();
    const status: LivePlayerTelemetry['status'] =
      rawStatus === 'playing' || rawStatus === 'paused' || rawStatus === 'lobby'
        ? rawStatus
        : mode === 'lobby'
          ? 'lobby'
          : 'playing';
    const roomCode = String(body?.roomCode || '').trim().toUpperCase().slice(0, 16);
    const wave = Math.round(clampNum(body?.wave, 0, 1_000_000, 0));
    const rawHealth = Number(body?.health);
    const health = Math.round(clampNum(body?.health, 0, 1000, 100));
    const armorHp = Math.round(clampNum(body?.armorHp, 0, 50_000_000, 0));
    const armorMax = Math.round(clampNum(body?.armorMax, 0, 50_000_000, 0));
    const x = Number(clampNum(body?.x, -260, 260, 0).toFixed(2));
    const y = Number(clampNum(body?.y, -20, 120, 0).toFixed(2));
    const z = Number(clampNum(body?.z, -350, 260, 12).toFixed(2));
    const yaw = Number(clampNum(body?.yaw, -999, 999, 0).toFixed(2));
    const pitch = Number(clampNum(body?.pitch, -1.6, 1.6, 0).toFixed(2));
    const kills = Math.round(clampNum(body?.kills, 0, 10_000_000, 0));
    const equippedKnife = String(body?.equippedKnife || 'Steel Dagger').slice(0, 60);
    const equippedAbility = String(body?.equippedAbility || 'None').slice(0, 40);
    const abilityEvoName = String(body?.abilityEvoName || 'None').slice(0, 60);

    const rawFrame = typeof body?.frameDataUrl === 'string' ? body.frameDataUrl : '';
    const validFrame =
      rawFrame.length > 0 &&
      rawFrame.length <= 120_000 &&
      /^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(rawFrame)
        ? rawFrame
        : '';

    const prevLive = livePlayers.get(account.usernameKey);
    if (!access.isSuperAdmin) {
      if (Number.isFinite(rawHealth) && (rawHealth > 105 || rawHealth < -5)) {
        recordAntiCheatStrike(account, `God-mode / invalid HP detected (${Math.round(rawHealth)} HP)`, 'critical');
      }
      if (Array.isArray(body?.tamperFlags)) {
        for (const flag of body.tamperFlags.slice(0, 3)) {
          const cleanFlag = String(flag || '').trim().slice(0, 48);
          if (cleanFlag) {
            recordAntiCheatStrike(
              account,
              `Client integrity violation: ${cleanFlag}`,
              cleanFlag === 'memory_tamper' || cleanFlag === 'hp_tamper' ? 'critical' : 'warn'
            );
          }
        }
      }
      if (prevLive && prevLive.mode === mode && mode !== 'lobby' && prevLive.roomCode === roomCode) {
        const dtSec = Math.max(0.2, (now - prevLive.updatedAt) / 1000);
        const duelWarp =
          (prevLive.z > -140 && z < -160) ||
          (prevLive.z < -160 && z > -140);
        const pvpRespawn = mode === 'pvp' && health >= 95 && prevLive.health < 50;
        if (!duelWarp && !pvpRespawn) {
          const dist = Math.hypot(x - prevLive.x, z - prevLive.z);
          if (dist > Math.max(52, dtSec * 52)) {
            recordAntiCheatStrike(
              account,
              `Extreme teleport / speed anomaly (${dist.toFixed(1)}m in ${dtSec.toFixed(1)}s)`,
              'warn'
            );
          }
        }
      }
    }

    const ac = store.antiCheat[account.usernameKey];
    const saved = normalizeSaveData(account.saveData);
    const resolvedRole: LivePlayerTelemetry['role'] = access.isSuperAdmin
      ? 'owner'
      : access.role !== 'none'
        ? access.role
        : saved.platinumEmperor
          ? 'emperor'
          : 'player';

    const entry: LivePlayerTelemetry = {
      usernameKey: account.usernameKey,
      username: account.username,
      role: resolvedRole,
      mode,
      status,
      roomCode,
      wave,
      health,
      armorHp,
      armorMax,
      coins: saved.coins,
      skillLevel: saved.skillLevel,
      equippedKnife,
      equippedAbility,
      abilityEvoName,
      x,
      y,
      z,
      yaw,
      pitch,
      kills,
      platinumEmperor: saved.platinumEmperor,
      frameDataUrl: validFrame || prevLive?.frameDataUrl || '',
      streamingVision: streamingVision || Boolean(prevLive?.streamingVision && now - prevLive.updatedAt < 4000),
      strikes: ac?.strikes ?? 0,
      lastFlag: ac?.lastReason ?? '',
      updatedAt: now,
    };
    livePlayers.set(account.usernameKey, entry);

    return {
      entry,
      strikes: ac?.strikes ?? 0,
      banned: Boolean(store.bans[account.usernameKey]),
    };
  }

  function ensureLivePlayerEntry(
    account: StoredAccount,
    access: AccessPayload,
    overrides?: Partial<Pick<LivePlayerTelemetry, 'mode' | 'status' | 'roomCode' | 'x' | 'y' | 'z' | 'yaw' | 'health' | 'kills'>>
  ): LivePlayerTelemetry {
    const now = Date.now();
    const prev = livePlayers.get(account.usernameKey);
    const saved = normalizeSaveData(account.saveData);
    const resolvedRole: LivePlayerTelemetry['role'] = access.isSuperAdmin
      ? 'owner'
      : access.role !== 'none'
        ? access.role
        : saved.platinumEmperor
          ? 'emperor'
          : 'player';
    const entry: LivePlayerTelemetry = {
      usernameKey: account.usernameKey,
      username: account.username,
      role: resolvedRole,
      mode: overrides?.mode ?? prev?.mode ?? 'lobby',
      status: overrides?.status ?? prev?.status ?? ((overrides?.mode ?? prev?.mode ?? 'lobby') === 'lobby' ? 'lobby' : 'playing'),
      roomCode: overrides?.roomCode ?? prev?.roomCode ?? '',
      wave: prev?.wave ?? 0,
      health: overrides?.health ?? prev?.health ?? 100,
      armorHp: prev?.armorHp ?? saved.armorHp,
      armorMax: prev?.armorMax ?? 100,
      coins: saved.coins,
      skillLevel: saved.skillLevel,
      equippedKnife: prev?.equippedKnife ?? 'Steel Dagger',
      equippedAbility: prev?.equippedAbility ?? (saved.equippedAbility || 'None'),
      abilityEvoName: prev?.abilityEvoName ?? (saved.equippedAbility || 'None'),
      x: overrides?.x ?? prev?.x ?? 0,
      y: overrides?.y ?? prev?.y ?? 0,
      z: overrides?.z ?? prev?.z ?? 12,
      yaw: overrides?.yaw ?? prev?.yaw ?? 0,
      pitch: prev?.pitch ?? 0,
      kills: overrides?.kills ?? prev?.kills ?? 0,
      platinumEmperor: saved.platinumEmperor,
      frameDataUrl: prev?.frameDataUrl ?? '',
      streamingVision: prev?.streamingVision ?? false,
      strikes: store.antiCheat[account.usernameKey]?.strikes ?? prev?.strikes ?? 0,
      lastFlag: store.antiCheat[account.usernameKey]?.lastReason ?? prev?.lastFlag ?? '',
      updatedAt: now,
    };
    livePlayers.set(account.usernameKey, entry);
    return entry;
  }

  function serializeTrackedPlayers(): { players: LivePlayerTelemetry[]; antiCheatRecords: AntiCheatRecord[] } {
    const now = Date.now();
    const players: LivePlayerTelemetry[] = [];
    for (const [key, entry] of livePlayers.entries()) {
      const hasOpenSocket = Boolean(
        trackSockets.get(key)?.size &&
          Array.from(trackSockets.get(key)!).some((s) => s.readyState === WebSocket.OPEN)
      );
      if (!hasOpenSocket && now - entry.updatedAt > 45_000) {
        livePlayers.delete(key);
        continue;
      }
      const acc = store.accounts[key];
      const ac = store.antiCheat[key];
      const saved = acc ? normalizeSaveData(acc.saveData) : null;
      const access = computeAccess(key);
      const resolvedRole: LivePlayerTelemetry['role'] = access.isSuperAdmin
        ? 'owner'
        : access.role !== 'none'
          ? access.role
          : saved?.platinumEmperor || entry.platinumEmperor
            ? 'emperor'
            : 'player';
      players.push({
        ...entry,
        role: resolvedRole,
        coins: saved ? saved.coins : entry.coins,
        skillLevel: saved ? saved.skillLevel : entry.skillLevel,
        platinumEmperor: saved ? saved.platinumEmperor : entry.platinumEmperor,
        strikes: ac?.strikes ?? entry.strikes,
        lastFlag: ac?.lastReason ?? entry.lastFlag,
      });
    }
    players.sort((a, b) => (a.usernameKey === OWNER_KEY ? -1 : b.usernameKey === OWNER_KEY ? 1 : b.updatedAt - a.updatedAt));
    const antiCheatRecords = Object.values(store.antiCheat)
      .sort((a, b) => b.lastDetectedAt - a.lastDetectedAt)
      .slice(0, 50);
    return { players, antiCheatRecords };
  }

  // --- Live Telemetry, First-Person Vision & Anti-Cheat ---
  app.post('/api/telemetry/heartbeat', requireAuth, requireUnbanned, (req: AuthenticatedRequest, res) => {
    const result = ingestPlayerTelemetry(
      req.authAccount!,
      req.authAccess!,
      (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>
    );
    res.json({
      ok: true,
      strikes: result.strikes,
      banned: result.banned,
    });
  });

  app.get('/api/admin/players', requireAuth, requireUnbanned, requireVisionViewer, (_req, res) => {
    res.json(serializeTrackedPlayers());
  });

  app.post('/api/admin/anticheat/action', requireAuth, requireUnbanned, requireStaffManager, (req: AuthenticatedRequest, res) => {
    const targetKey = normalizeKey(String(req.body?.usernameKey || ''));
    const action = String(req.body?.action || '');
    if (!targetKey || !['clear_strikes', 'reset_save', 'ban'].includes(action)) {
      res.status(400).json({ error: 'Invalid anti-cheat action request.' });
      return;
    }
    if (targetKey === OWNER_KEY) {
      res.status(403).json({ error: 'Owner account is protected and exempt.' });
      return;
    }
    const callerIsOwner = req.authAccess!.isSuperAdmin;
    const existingGrant = store.grants[targetKey];
    if (!callerIsOwner && existingGrant?.role === 'co_owner') {
      res.status(403).json({ error: 'Only the Owner can take action against a Co-Owner.' });
      return;
    }

    if (action === 'clear_strikes') {
      delete store.antiCheat[targetKey];
      const live = livePlayers.get(targetKey);
      if (live) {
        live.strikes = 0;
        live.lastFlag = '';
      }
      schedulePersist();
      res.json({ ok: true });
      return;
    }

    if (action === 'reset_save') {
      const targetAcc = store.accounts[targetKey];
      if (!targetAcc) {
        res.status(404).json({ error: 'Guest account not found.' });
        return;
      }
      targetAcc.saveData = defaultSave();
      targetAcc.updatedAt = Date.now();
      delete store.antiCheat[targetKey];
      schedulePersist();
      res.json({ ok: true });
      return;
    }

    const displayUser = store.accounts[targetKey]?.username ?? targetKey;
    store.bans[targetKey] = {
      banKey: targetKey,
      targetType: 'username',
      targetValue: displayUser,
      reason: String(req.body?.reason || 'Banned by Anti-Cheat Sentinel').slice(0, 160),
      bannedBy: req.authAccount!.username,
      bannedAt: Date.now(),
    };
    delete store.grants[targetKey];
    livePlayers.delete(targetKey);
    disconnectBannedUser(targetKey);
    flushStoreSync();
    broadcastTrackRosterToWatchers();
    res.json({ ok: true });
  });

  // --- Admin Roles & Bans Routes ---
  app.get('/api/admin/access', requireAuth, (req: AuthenticatedRequest, res) => {
    res.json(req.authAccess!);
  });

  app.get('/api/admin/accounts', requireAuth, requireUnbanned, requireStaffManager, (_req, res) => {
    const accounts = Object.values(store.accounts).map((acc) => {
      const access = computeAccess(acc.usernameKey);
      const online = livePlayers.has(acc.usernameKey) || Boolean(trackSockets.get(acc.usernameKey)?.size);
      return {
        username: acc.username,
        usernameKey: acc.usernameKey,
        isOwner: acc.usernameKey === OWNER_KEY,
        role: access.role,
        isBanned: access.isBanned,
        banReason: access.banReason,
        online,
        createdAt: acc.createdAt,
        updatedAt: acc.updatedAt,
      };
    });
    accounts.sort((a, b) => {
      if (a.isOwner !== b.isOwner) return a.isOwner ? -1 : 1;
      if (a.online !== b.online) return a.online ? -1 : 1;
      return b.updatedAt - a.updatedAt;
    });
    res.json({ accounts });
  });

  app.get('/api/admin/grants', requireAuth, requireUnbanned, requireStaffManager, (_req, res) => {
    res.json({ grants: Object.values(store.grants) });
  });

  app.post('/api/admin/grants', requireAuth, requireUnbanned, requireStaffManager, (req: AuthenticatedRequest, res) => {
    const rawUser = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
    if (!USERNAME_RE.test(rawUser)) {
      res.status(400).json({ error: 'Enter a valid guest username (3–24 letters, numbers, or _).' });
      return;
    }
    const targetKey = normalizeKey(rawUser);
    if (targetKey === OWNER_KEY) {
      res.status(400).json({ error: 'Owner already holds permanent 100% access.' });
      return;
    }
    if (store.bans[targetKey]) {
      res.status(400).json({ error: 'This player is currently banned. Unban them first before granting staff powers.' });
      return;
    }
    const caller = req.authAccount!;
    const callerIsOwner = req.authAccess!.isSuperAdmin;
    const requestedPerms = sanitizePermissions(req.body?.permissions);
    const resolvedRole = inferRole(requestedPerms, req.body?.role);
    const finalPerms = requestedPerms.length > 0 ? requestedPerms : defaultPermsForRole(resolvedRole);

    if (!callerIsOwner && resolvedRole === 'co_owner') {
      res.status(403).json({ error: 'Only the Owner can grant Co-Owner (99%) access.' });
      return;
    }
    if (!callerIsOwner && targetKey === caller.usernameKey) {
      res.status(403).json({ error: 'You cannot modify your own Co-Owner grant.' });
      return;
    }
    const existing = store.grants[targetKey];
    if (!callerIsOwner && existing?.role === 'co_owner') {
      res.status(403).json({ error: 'Only the Owner can modify or remove a Co-Owner.' });
      return;
    }

    const accountExists = Boolean(store.accounts[targetKey]);
    const displayUser = store.accounts[targetKey]?.username ?? rawUser;
    const entry: StoredGrant = {
      usernameKey: targetKey,
      username: displayUser,
      role: resolvedRole,
      permissions: finalPerms,
      grantedBy: caller.username,
      updatedAt: Date.now(),
    };
    store.grants[targetKey] = entry;
    flushStoreSync();
    notifyUserAccessChanged(targetKey);
    res.json({ grant: entry, accountExists });
  });

  app.patch(
    '/api/admin/grants/:usernameKey',
    requireAuth,
    requireUnbanned,
    requireStaffManager,
    (req: AuthenticatedRequest, res) => {
      const targetKey = normalizeKey(String(req.params.usernameKey || ''));
      const existing = store.grants[targetKey];
      if (!existing) {
        res.status(404).json({ error: 'Staff grant not found.' });
        return;
      }
      const callerIsOwner = req.authAccess!.isSuperAdmin;
      const callerKey = req.authAccount!.usernameKey;
      if (!callerIsOwner && (existing.role === 'co_owner' || targetKey === callerKey)) {
        res.status(403).json({ error: 'Only the Owner can modify a Co-Owner.' });
        return;
      }
      const perms = sanitizePermissions(req.body?.permissions);
      const role = inferRole(perms, req.body?.role ?? existing.role);
      if (!callerIsOwner && role === 'co_owner') {
        res.status(403).json({ error: 'Only the Owner can promote to Co-Owner.' });
        return;
      }
      existing.role = role;
      existing.permissions = perms;
      existing.updatedAt = Date.now();
      flushStoreSync();
      notifyUserAccessChanged(targetKey);
      res.json({ grant: existing });
    }
  );

  app.delete(
    '/api/admin/grants/:usernameKey',
    requireAuth,
    requireUnbanned,
    requireStaffManager,
    (req: AuthenticatedRequest, res) => {
      const targetKey = normalizeKey(String(req.params.usernameKey || ''));
      const existing = store.grants[targetKey];
      if (!existing) {
        res.json({ ok: true });
        return;
      }
      const callerIsOwner = req.authAccess!.isSuperAdmin;
      if (!callerIsOwner && existing.role === 'co_owner') {
        res.status(403).json({ error: 'Only the Owner can remove a Co-Owner.' });
        return;
      }
      delete store.grants[targetKey];
      flushStoreSync();
      notifyUserAccessChanged(targetKey);
      res.json({ ok: true });
    }
  );

  app.get('/api/admin/bans', requireAuth, requireUnbanned, requireStaffManager, (_req, res) => {
    res.json({ bans: Object.values(store.bans) });
  });

  app.post('/api/admin/bans', requireAuth, requireUnbanned, requireStaffManager, (req: AuthenticatedRequest, res) => {
    const rawTarget = typeof req.body?.target === 'string' ? req.body.target.trim() : '';
    const reason = typeof req.body?.reason === 'string' ? req.body.reason.trim().slice(0, 160) : '';
    const targetKey = normalizeKey(rawTarget);
    if (targetKey.length < 3 || targetKey.length > 32) {
      res.status(400).json({ error: 'Enter a valid guest username to ban.' });
      return;
    }
    const caller = req.authAccount!;
    const callerIsOwner = req.authAccess!.isSuperAdmin;
    if (targetKey === OWNER_KEY || targetKey === caller.usernameKey) {
      res.status(403).json({ error: 'You cannot ban the Owner or yourself.' });
      return;
    }
    const existingGrant = store.grants[targetKey];
    if (!callerIsOwner && existingGrant?.role === 'co_owner') {
      res.status(403).json({ error: 'Only the Owner can ban a Co-Owner.' });
      return;
    }

    const accountExists = Boolean(store.accounts[targetKey]);
    const displayUser = store.accounts[targetKey]?.username ?? rawTarget;
    const entry: StoredBan = {
      banKey: targetKey,
      targetType: 'username',
      targetValue: displayUser,
      reason,
      bannedBy: caller.username,
      bannedAt: Date.now(),
    };
    store.bans[targetKey] = entry;
    delete store.grants[targetKey];
    livePlayers.delete(targetKey);
    disconnectBannedUser(targetKey);
    flushStoreSync();
    broadcastTrackRosterToWatchers();
    res.json({ ban: entry, accountExists });
  });

  app.delete(
    '/api/admin/bans/:banKey',
    requireAuth,
    requireUnbanned,
    requireStaffManager,
    (req: AuthenticatedRequest, res) => {
      const banKey = normalizeKey(String(req.params.banKey || ''));
      delete store.bans[banKey];
      flushStoreSync();
      notifyUserAccessChanged(banKey);
      res.json({ ok: true });
    }
  );

  // --- Multiplayer Rooms Routes ---
  app.get('/api/rooms/worldwide', requireAuth, requireUnbanned, (_req, res) => {
    const rooms = Object.values(store.rooms)
      .filter((r) => r.visibility === 'worldwide' && r.status !== 'closed')
      .sort((a, b) => b.updatedAt - a.updatedAt)
      .slice(0, 30)
      .map(sanitizeRoomView);
    res.json({ rooms });
  });

  app.post('/api/rooms', requireAuth, requireUnbanned, (req: AuthenticatedRequest, res) => {
    const account = req.authAccount!;
    const visibility: RoomVisibility = req.body?.visibility === 'worldwide' ? 'worldwide' : 'private';
    const diff: DifficultyId =
      req.body?.difficulty === 'Hard' || req.body?.difficulty === 'Impossible'
        ? req.body.difficulty
        : 'Normal';
    const roomCode = generateRoomCode();
    const costPaid = visibility === 'worldwide' ? WORLDWIDE_ROOM_COST : PRIVATE_ROOM_COST;
    const rawName = typeof req.body?.name === 'string' ? req.body.name.trim().slice(0, 40) : '';
    const name = rawName || `${account.username.slice(0, 20)}'s Room`;
    const now = Date.now();

    const room: StoredRoom = {
      roomCode,
      name,
      hostUid: account.usernameKey,
      hostName: account.username,
      visibility,
      costPaid,
      difficulty: diff,
      waveNumber: 1,
      status: 'lobby',
      createdAt: now,
      updatedAt: now,
      members: {
        [account.usernameKey]: {
          uid: account.usernameKey,
          roomCode,
          displayName: account.username,
          status: 'approved',
          characterName: String(req.body?.characterName || 'Rookie').slice(0, 40),
          knifeLabel: String(req.body?.knifeLabel || 'Steel Dagger').slice(0, 50),
          x: 0,
          y: 0,
          z: 12,
          yaw: 0,
          health: 100,
          kills: 0,
          updatedAt: now,
        },
      },
    };
    store.rooms[roomCode] = room;
    schedulePersist();
    res.status(201).json({ room: sanitizeRoomView(room) });
  });

  app.post('/api/rooms/join', requireAuth, requireUnbanned, (req: AuthenticatedRequest, res) => {
    const account = req.authAccount!;
    const code = String(req.body?.roomCode || '')
      .trim()
      .toUpperCase()
      .replace(/[^A-Z0-9]/g, '');
    if (code.length < 4 || code.length > 12) {
      res.status(400).json({ error: 'Enter a valid 6-character room code.' });
      return;
    }
    const room = store.rooms[code];
    if (!room) {
      res.status(404).json({ error: `Room ${code} not found.` });
      return;
    }
    if (room.status === 'closed') {
      res.status(410).json({ error: 'This room has been closed by the host.' });
      return;
    }
    const existing = room.members[account.usernameKey];
    if (existing) {
      res.json({ room: sanitizeRoomView(room), myStatus: existing.status });
      return;
    }
    const desiredStatus: MemberStatus =
      room.hostUid === account.usernameKey || room.visibility === 'private' ? 'approved' : 'pending';
    room.members[account.usernameKey] = {
      uid: account.usernameKey,
      roomCode: code,
      displayName: account.username,
      status: desiredStatus,
      characterName: String(req.body?.characterName || 'Rookie').slice(0, 40),
      knifeLabel: String(req.body?.knifeLabel || 'Steel Dagger').slice(0, 50),
      x: 0,
      y: 0,
      z: 12,
      yaw: 0,
      health: 100,
      kills: 0,
      updatedAt: Date.now(),
    };
    room.updatedAt = Date.now();
    schedulePersist();
    res.json({ room: sanitizeRoomView(room), myStatus: desiredStatus });
  });

  app.get('/api/rooms/:code', requireAuth, requireUnbanned, (req: AuthenticatedRequest, res) => {
    const code = String(req.params.code || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
    const room = store.rooms[code];
    if (!room) {
      res.status(404).json({ error: 'Room not found.' });
      return;
    }
    const callerKey = req.authAccount!.usernameKey;
    const canMod =
      room.hostUid === callerKey ||
      Boolean(req.authAccess?.isSuperAdmin || req.authAccess?.permissions.includes('moderateRooms'));
    const members = Object.values(room.members).filter((m) =>
      canMod ? true : m.status === 'approved' || m.uid === callerKey
    );
    res.json({ room: sanitizeRoomView(room), members });
  });

  app.post('/api/rooms/:code/presence', requireAuth, requireUnbanned, (req: AuthenticatedRequest, res) => {
    const code = String(req.params.code || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
    const room = store.rooms[code];
    if (!room || room.status === 'closed') {
      res.status(404).json({ error: 'Room unavailable.' });
      return;
    }
    const member = room.members[req.authAccount!.usernameKey];
    if (!member || member.status !== 'approved') {
      res.status(403).json({ error: 'Not an approved member.' });
      return;
    }
    const clampNum = (v: unknown, min: number, max: number, fallback: number) => {
      const n = Number(v);
      return Number.isFinite(n) ? Math.max(min, Math.min(max, n)) : fallback;
    };
    member.characterName = String(req.body?.characterName || member.characterName).slice(0, 40);
    member.knifeLabel = String(req.body?.knifeLabel || member.knifeLabel).slice(0, 50);
    member.x = Number(clampNum(req.body?.x, -145, 145, 0).toFixed(2));
    member.y = Number(clampNum(req.body?.y, -5, 75, 0).toFixed(2));
    member.z = Number(clampNum(req.body?.z, -145, 145, 12).toFixed(2));
    member.yaw = Number(clampNum(req.body?.yaw, -99, 99, 0).toFixed(2));
    member.health = Math.round(clampNum(req.body?.health, 0, 1000, 100));
    member.kills = Math.round(clampNum(req.body?.kills, 0, 10_000_000, 0));
    member.updatedAt = Date.now();
    res.json({ ok: true });
  });

  app.post('/api/rooms/:code/member-status', requireAuth, requireUnbanned, (req: AuthenticatedRequest, res) => {
    const code = String(req.params.code || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
    const room = store.rooms[code];
    if (!room) {
      res.status(404).json({ error: 'Room not found.' });
      return;
    }
    const callerKey = req.authAccount!.usernameKey;
    const canMod =
      room.hostUid === callerKey ||
      Boolean(req.authAccess?.isSuperAdmin || req.authAccess?.permissions.includes('moderateRooms'));
    if (!canMod) {
      res.status(403).json({ error: 'Only host or room moderators can change member status.' });
      return;
    }
    const targetUid = normalizeKey(String(req.body?.memberUid || ''));
    const status = req.body?.status;
    if (!['approved', 'rejected', 'kicked'].includes(status)) {
      res.status(400).json({ error: 'Invalid status.' });
      return;
    }
    const member = room.members[targetUid];
    if (!member) {
      res.status(404).json({ error: 'Member not found.' });
      return;
    }
    member.status = status as MemberStatus;
    member.updatedAt = Date.now();
    room.updatedAt = Date.now();
    schedulePersist();
    res.json({ ok: true });
  });

  app.post('/api/rooms/:code/leave', requireAuth, (req: AuthenticatedRequest, res) => {
    const code = String(req.params.code || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
    const room = store.rooms[code];
    if (room) {
      delete room.members[req.authAccount!.usernameKey];
      room.updatedAt = Date.now();
      schedulePersist();
    }
    res.json({ ok: true });
  });

  app.post('/api/rooms/:code/close', requireAuth, requireUnbanned, (req: AuthenticatedRequest, res) => {
    const code = String(req.params.code || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
    const room = store.rooms[code];
    if (!room) {
      res.status(404).json({ error: 'Room not found.' });
      return;
    }
    const callerKey = req.authAccount!.usernameKey;
    const canMod =
      room.hostUid === callerKey ||
      Boolean(req.authAccess?.isSuperAdmin || req.authAccess?.permissions.includes('moderateRooms'));
    if (!canMod) {
      res.status(403).json({ error: 'Only host or moderators can close this room.' });
      return;
    }
    room.status = 'closed';
    room.updatedAt = Date.now();
    schedulePersist();
    res.json({ ok: true });
  });

  const server = http.createServer(app);
  const wss = new WebSocketServer({ noServer: true });
  const trackWss = new WebSocketServer({ noServer: true });

  // Live Player Tracking & Vision WS state
  const trackSockets = new Map<string, Set<WebSocket>>();
  const trackerWatchers = new Map<WebSocket, { uid: string; targetKey: string | null }>();
  const playerWatchActive = new Map<string, boolean>();
  const lastTrackFrameAt = new Map<string, number>();

  function sendWsJson(ws: WebSocket, type: string, payload: unknown): void {
    if (ws.readyState !== WebSocket.OPEN) return;
    try {
      ws.send(JSON.stringify({ type, payload }));
    } catch {
      // Ignore send errors on closing sockets
    }
  }

  function disconnectBannedUser(usernameKey: string): void {
    const sockets = trackSockets.get(usernameKey);
    if (sockets) {
      for (const s of sockets) {
        sendWsJson(s, 'track:banned', { banned: true, reason: store.bans[usernameKey]?.reason || '' });
        try {
          s.close(1008, 'Account banned');
        } catch {
          // Ignore close errors
        }
      }
      trackSockets.delete(usernameKey);
    }
    for (const room of pvpRooms.values()) {
      const pvpPl = room.players.get(usernameKey);
      if (pvpPl) {
        room.players.delete(usernameKey);
        try {
          pvpPl.ws.close(1008, 'Account banned');
        } catch {
          // Ignore close errors
        }
        broadcastPvpRoom(room, 'pvp:state', serializePvpState(room));
      }
    }
    for (const [watcherWs, state] of trackerWatchers.entries()) {
      if (state.uid === usernameKey) {
        trackerWatchers.delete(watcherWs);
      }
    }
    syncWatchStates();
  }

  function notifyUserAccessChanged(usernameKey: string): void {
    const access = computeAccess(usernameKey);
    const sockets = trackSockets.get(usernameKey);
    if (sockets) {
      for (const s of sockets) {
        sendWsJson(s, 'track:access_update', access);
      }
    }
    const live = livePlayers.get(usernameKey);
    if (live) {
      const acc = store.accounts[usernameKey];
      const saved = acc ? normalizeSaveData(acc.saveData) : null;
      live.role = access.isSuperAdmin
        ? 'owner'
        : access.role !== 'none'
          ? access.role
          : saved?.platinumEmperor || live.platinumEmperor
            ? 'emperor'
            : 'player';
    }
    syncWatchStates();
    broadcastTrackRosterToWatchers();
  }

  function syncWatchStates(): void {
    const watchedKeys = new Set<string>();
    for (const [watcherWs, state] of trackerWatchers.entries()) {
      if (watcherWs.readyState !== WebSocket.OPEN) {
        trackerWatchers.delete(watcherWs);
        continue;
      }
      const access = computeAccess(state.uid);
      if (!canViewPlayerVision(access)) {
        trackerWatchers.delete(watcherWs);
        continue;
      }
      if (state.targetKey) watchedKeys.add(state.targetKey);
    }

    for (const [uid, sockets] of trackSockets.entries()) {
      const shouldStream = watchedKeys.has(uid);
      const prev = playerWatchActive.get(uid) ?? false;
      if (prev !== shouldStream) {
        playerWatchActive.set(uid, shouldStream);
        for (const s of sockets) {
          sendWsJson(s, 'track:watch_state', { active: shouldStream });
        }
      }
    }
  }

  function broadcastTrackRosterToWatchers(): void {
    if (trackerWatchers.size === 0) return;
    const snapshot = serializeTrackedPlayers();
    const encoded = JSON.stringify({ type: 'track:players', payload: snapshot });
    for (const [watcherWs, state] of trackerWatchers.entries()) {
      if (watcherWs.readyState !== WebSocket.OPEN) {
        trackerWatchers.delete(watcherWs);
        continue;
      }
      const access = computeAccess(state.uid);
      if (!canViewPlayerVision(access)) {
        trackerWatchers.delete(watcherWs);
        continue;
      }
      try {
        watcherWs.send(encoded);
      } catch {
        // Ignore send errors
      }
    }
  }

  server.on('upgrade', (req, socket, head) => {
    try {
      const host = req.headers.host || 'localhost';
      const pathname = new URL(req.url || '/', `http://${host}`).pathname;
      if (pathname === '/ws/pvp') {
        wss.handleUpgrade(req, socket, head, (ws) => {
          wss.emit('connection', ws, req);
        });
        return;
      }
      if (pathname === '/ws/track') {
        trackWss.handleUpgrade(req, socket, head, (ws) => {
          trackWss.emit('connection', ws, req);
        });
        return;
      }
      // Leave non-app WebSocket upgrades (e.g. Vite HMR on "/") untouched
    } catch {
      socket.destroy();
    }
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const hmrDisabled = process.env.DISABLE_HMR === 'true';
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        allowedHosts: true,
        hmr: !hmrDisabled,
        ws: { server },
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('/{*splat}', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  interface PvpRoomPlayer {
    uid: string;
    displayName: string;
    characterName: string;
    knifeLabel: string;
    x: number;
    y: number;
    z: number;
    yaw: number;
    health: number;
    kills: number;
    deaths: number;
    streak: number;
    spawnIdx: number;
    ws: WebSocket;
  }

  interface PvpRoomState {
    roomCode: string;
    matchEndsAt: number;
    ended: boolean;
    winnerUid: string | null;
    winnerName: string | null;
    players: Map<string, PvpRoomPlayer>;
    lastHitAt: Map<string, number>;
  }

  const pvpRooms = new Map<string, PvpRoomState>();

  function getOrCreatePvpRoom(roomCode: string): PvpRoomState {
    const clean = roomCode.trim().toUpperCase().replace(/[^A-Z0-9_]/g, '').slice(0, 16) || 'PVP_ARENA';
    let room = pvpRooms.get(clean);
    if (!room) {
      room = {
        roomCode: clean,
        matchEndsAt: Date.now() + PVP_MATCH_DURATION_SEC * 1000,
        ended: false,
        winnerUid: null,
        winnerName: null,
        players: new Map(),
        lastHitAt: new Map(),
      };
      pvpRooms.set(clean, room);
    }
    return room;
  }

  function serializePvpState(room: PvpRoomState) {
    const remainingSec = Math.max(0, Math.ceil((room.matchEndsAt - Date.now()) / 1000));
    const players = Array.from(room.players.values())
      .map((p) => ({
        uid: p.uid,
        displayName: p.displayName,
        characterName: p.characterName,
        knifeLabel: p.knifeLabel,
        x: p.x,
        y: p.y,
        z: p.z,
        yaw: p.yaw,
        health: p.health,
        kills: p.kills,
        deaths: p.deaths,
        streak: p.streak,
        spawnIdx: p.spawnIdx,
      }))
      .sort((a, b) => b.kills - a.kills || a.deaths - b.deaths || a.displayName.localeCompare(b.displayName));

    return {
      roomCode: room.roomCode,
      matchEndsAt: room.matchEndsAt,
      remainingSec,
      ended: room.ended,
      winnerUid: room.winnerUid,
      winnerName: room.winnerName,
      players,
    };
  }

  function broadcastPvpRoom(room: PvpRoomState, type: string, payload: unknown, exceptUid?: string): void {
    const encoded = JSON.stringify({ type, payload });
    for (const [uid, player] of room.players.entries()) {
      if (exceptUid && uid === exceptUid) continue;
      if (player.ws.readyState === WebSocket.OPEN) {
        try {
          player.ws.send(encoded);
        } catch {
          // Ignore send failures
        }
      }
    }
  }

  function finalizePvpRoomIfExpired(room: PvpRoomState): boolean {
    if (room.ended || Date.now() < room.matchEndsAt) return false;
    room.ended = true;
    const ranked = Array.from(room.players.values()).sort(
      (a, b) => b.kills - a.kills || a.deaths - b.deaths || b.streak - a.streak
    );
    const winner = ranked[0] ?? null;
    room.winnerUid = winner ? winner.uid : null;
    room.winnerName = winner ? winner.displayName : 'No Winner';
    return true;
  }

  const pvpTicker = setInterval(() => {
    for (const [code, room] of pvpRooms.entries()) {
      if (room.players.size === 0) {
        if (Date.now() - room.matchEndsAt > 120_000) {
          pvpRooms.delete(code);
        }
        continue;
      }
      finalizePvpRoomIfExpired(room);
      broadcastPvpRoom(room, 'pvp:state', serializePvpState(room));
    }
  }, 1000);

  function extractWsToken(req: http.IncomingMessage): string | null {
    try {
      const host = req.headers.host || 'localhost';
      const url = new URL(req.url || '/ws/pvp', `http://${host}`);
      const qToken = url.searchParams.get('token');
      if (qToken && qToken.trim()) return qToken.trim();
    } catch {
      // Ignore URL parse issues
    }
    const auth = req.headers.authorization;
    if (auth && auth.startsWith('Bearer ')) {
      const t = auth.slice(7).trim();
      if (t) return t;
    }
    const cookieHeader = req.headers.cookie;
    if (cookieHeader) {
      for (const part of cookieHeader.split(';')) {
        const idx = part.indexOf('=');
        if (idx === -1) continue;
        const k = part.slice(0, idx).trim();
        const v = part.slice(idx + 1).trim();
        if (k === SESSION_COOKIE_NAME && v) {
          try {
            return decodeURIComponent(v);
          } catch {
            return v;
          }
        }
      }
    }
    return null;
  }

  wss.on('connection', (ws, req) => {
    const token = extractWsToken(req);
    const decoded = token ? verifySessionToken(token) : null;
    const account = decoded ? store.accounts[decoded.sub] : undefined;
    if (!account || store.bans[account.usernameKey]) {
      ws.close(1008, 'Authentication required');
      return;
    }

    const uid = account.usernameKey;
    let activeRoom: PvpRoomState | null = null;

    const removeFromActiveRoom = () => {
      if (!activeRoom) return;
      const existing = activeRoom.players.get(uid);
      if (existing && existing.ws === ws) {
        activeRoom.players.delete(uid);
        broadcastPvpRoom(activeRoom, 'pvp:state', serializePvpState(activeRoom));
      }
      activeRoom = null;
    };

    ws.on('message', (raw) => {
      let msg: { type?: string; payload?: Record<string, unknown> };
      try {
        msg = JSON.parse(String(raw || '{}'));
      } catch {
        return;
      }
      const p = msg.payload || {};

      if (msg.type === 'pvp:join') {
        removeFromActiveRoom();
        const roomCode = String(p.roomCode || 'PVP_ARENA');
        const room = getOrCreatePvpRoom(roomCode);
        if (room.ended) {
          room.matchEndsAt = Date.now() + PVP_MATCH_DURATION_SEC * 1000;
          room.ended = false;
          room.winnerUid = null;
          room.winnerName = null;
          for (const pl of room.players.values()) {
            pl.kills = 0;
            pl.deaths = 0;
            pl.streak = 0;
            pl.health = 100;
          }
        }
        const prev = room.players.get(uid);
        if (prev && prev.ws !== ws && prev.ws.readyState === WebSocket.OPEN) {
          try {
            prev.ws.close(1000, 'Replaced by newer connection');
          } catch {
            // Ignore close errors
          }
        }
        const spawnIdx = Math.floor(Math.random() * 10);
        const angle = (spawnIdx / 10) * Math.PI * 2;
        room.players.set(uid, {
          uid,
          displayName: account.username,
          characterName: String(p.characterName || 'Rookie').slice(0, 40),
          knifeLabel: String(p.knifeLabel || 'Steel Dagger').slice(0, 50),
          x: Number((Math.sin(angle) * 32).toFixed(2)),
          y: 0,
          z: Number((-240 + Math.cos(angle) * 32).toFixed(2)),
          yaw: Number(angle.toFixed(2)),
          health: 100,
          kills: prev?.kills ?? 0,
          deaths: prev?.deaths ?? 0,
          streak: prev?.streak ?? 0,
          spawnIdx,
          ws,
        });
        activeRoom = room;
        ensureLivePlayerEntry(account, computeAccess(uid), {
          mode: 'pvp',
          status: 'playing',
          roomCode: room.roomCode,
          x: Number((Math.sin(angle) * 32).toFixed(2)),
          y: 0,
          z: Number((-240 + Math.cos(angle) * 32).toFixed(2)),
          yaw: Number(angle.toFixed(2)),
          health: 100,
          kills: prev?.kills ?? 0,
        });
        broadcastPvpRoom(room, 'pvp:state', serializePvpState(room));
        broadcastTrackRosterToWatchers();
        return;
      }

      if (!activeRoom) return;
      const self = activeRoom.players.get(uid);
      if (!self) return;

      if (msg.type === 'pvp:move') {
        const clampN = (v: unknown, lo: number, hi: number, fallback: number) => {
          const n = Number(v);
          return Number.isFinite(n) ? Math.max(lo, Math.min(hi, n)) : fallback;
        };
        self.x = Number(clampN(p.x, -48, 48, self.x).toFixed(2));
        self.y = Number(clampN(p.y, -2, 32, self.y).toFixed(2));
        self.z = Number(clampN(p.z, -288, -192, self.z).toFixed(2));
        self.yaw = Number(clampN(p.yaw, -100, 100, self.yaw).toFixed(2));
        ensureLivePlayerEntry(account, computeAccess(uid), {
          mode: 'pvp',
          status: 'playing',
          roomCode: activeRoom.roomCode,
          x: self.x,
          y: self.y,
          z: self.z,
          yaw: self.yaw,
          health: self.health,
          kills: self.kills,
        });
        if (typeof p.characterName === 'string' && p.characterName.trim()) {
          self.characterName = p.characterName.trim().slice(0, 40);
        }
        if (typeof p.knifeLabel === 'string' && p.knifeLabel.trim()) {
          self.knifeLabel = p.knifeLabel.trim().slice(0, 50);
        }
        return;
      }

      if (msg.type === 'pvp:throw') {
        if (activeRoom.ended) return;
        const arr3 = (rawArr: unknown): [number, number, number] | null => {
          if (!Array.isArray(rawArr) || rawArr.length < 3) return null;
          const a = Number(rawArr[0]);
          const b = Number(rawArr[1]);
          const c = Number(rawArr[2]);
          if (!Number.isFinite(a) || !Number.isFinite(b) || !Number.isFinite(c)) return null;
          return [Number(a.toFixed(3)), Number(b.toFixed(3)), Number(c.toFixed(3))];
        };
        const origin = arr3(p.origin);
        const dir = arr3(p.dir);
        if (!origin || !dir) return;
        broadcastPvpRoom(
          activeRoom,
          'pvp:throw',
          {
            senderUid: uid,
            origin,
            dir,
            knifeType: Math.max(0, Math.min(10, Math.floor(Number(p.knifeType) || 0))),
            knifeSkin: Math.max(0, Math.min(200, Math.floor(Number(p.knifeSkin) || 0))),
          },
          uid
        );
        return;
      }

      if (msg.type === 'pvp:hit') {
        if (finalizePvpRoomIfExpired(activeRoom) || activeRoom.ended) {
          broadcastPvpRoom(activeRoom, 'pvp:state', serializePvpState(activeRoom));
          return;
        }
        const targetUid = normalizeKey(String(p.targetUid || ''));
        if (!targetUid || targetUid === uid) return;
        const target = activeRoom.players.get(targetUid);
        if (!target || target.health <= 0) return;

        const now = Date.now();
        const hitKey = `${uid}->${targetUid}`;
        const prevHit = activeRoom.lastHitAt.get(hitKey) || 0;
        if (now - prevHit < 160) return;
        activeRoom.lastHitAt.set(hitKey, now);

        const rawDmg = Number(p.damage);
        const dmg = Number.isFinite(rawDmg) ? Math.max(5, Math.min(150, Math.round(rawDmg))) : 25;
        target.health = Math.max(0, target.health - dmg);

        if (target.health <= 0) {
          self.kills += 1;
          self.streak += 1;
          target.deaths += 1;
          target.streak = 0;
          const respawnIdx = Math.floor(Math.random() * 10);
          const angle = (respawnIdx / 10) * Math.PI * 2;
          target.health = 100;
          target.spawnIdx = respawnIdx;
          target.x = Number((Math.sin(angle) * 32).toFixed(2));
          target.y = 0;
          target.z = Number((-240 + Math.cos(angle) * 32).toFixed(2));
          broadcastPvpRoom(activeRoom, 'pvp:killed', {
            roomCode: activeRoom.roomCode,
            killerUid: self.uid,
            killerName: self.displayName,
            victimUid: target.uid,
            victimName: target.displayName,
            killerKills: self.kills,
            killerStreak: self.streak,
            respawnIdx,
          });
        }
        broadcastPvpRoom(activeRoom, 'pvp:state', serializePvpState(activeRoom));
        return;
      }

      if (msg.type === 'pvp:rematch') {
        if (!activeRoom.ended && activeRoom.matchEndsAt - Date.now() > 5000) return;
        activeRoom.matchEndsAt = Date.now() + PVP_MATCH_DURATION_SEC * 1000;
        activeRoom.ended = false;
        activeRoom.winnerUid = null;
        activeRoom.winnerName = null;
        for (const pl of activeRoom.players.values()) {
          pl.kills = 0;
          pl.deaths = 0;
          pl.streak = 0;
          pl.health = 100;
          pl.spawnIdx = Math.floor(Math.random() * 10);
        }
        broadcastPvpRoom(activeRoom, 'pvp:state', serializePvpState(activeRoom));
      }
    });

    ws.on('close', removeFromActiveRoom);
    ws.on('error', removeFromActiveRoom);
  });

  // Real-time player presence & first-person vision WebSocket
  trackWss.on('connection', (ws, req) => {
    const token = extractWsToken(req);
    const decoded = token ? verifySessionToken(token) : null;
    const account = decoded ? store.accounts[decoded.sub] : undefined;
    if (!account || store.bans[account.usernameKey]) {
      ws.close(1008, 'Authentication required');
      return;
    }

    const uid = account.usernameKey;
    let sockets = trackSockets.get(uid);
    if (!sockets) {
      sockets = new Set();
      trackSockets.set(uid, sockets);
    }
    sockets.add(ws);

    // Seed live presence immediately so every connected player is visible right away
    ensureLivePlayerEntry(account, computeAccess(uid));
    broadcastTrackRosterToWatchers();

    // Inform newly connected tab if an Owner/Co-Owner/Admin is already watching this player
    const isAlreadyWatched = playerWatchActive.get(uid) ?? false;
    sendWsJson(ws, 'track:watch_state', { active: isAlreadyWatched });

    const cleanup = () => {
      const set = trackSockets.get(uid);
      if (set) {
        set.delete(ws);
        if (set.size === 0) {
          trackSockets.delete(uid);
          playerWatchActive.delete(uid);
          lastTrackFrameAt.delete(uid);
        }
      }
      if (trackerWatchers.has(ws)) {
        trackerWatchers.delete(ws);
        syncWatchStates();
      }
    };

    ws.on('message', (raw) => {
      let msg: { type?: string; payload?: Record<string, unknown> };
      try {
        msg = JSON.parse(String(raw || '{}'));
      } catch {
        return;
      }
      if (store.bans[uid]) {
        disconnectBannedUser(uid);
        return;
      }
      const p = msg.payload && typeof msg.payload === 'object' ? msg.payload : {};

      if (msg.type === 'track:heartbeat') {
        const now = Date.now();
        const prevFrameAt = lastTrackFrameAt.get(uid) ?? 0;
        const allowFrame = now - prevFrameAt >= 150;
        if (!allowFrame) {
          return;
        }
        lastTrackFrameAt.set(uid, now);
        const access = computeAccess(uid);
        const streaming = Boolean(playerWatchActive.get(uid));
        const prevEntry = livePlayers.get(uid);
        const result = ingestPlayerTelemetry(account, access, p, streaming);
        if (result.banned) {
          disconnectBannedUser(uid);
          return;
        }
        sendWsJson(ws, 'track:ack', { strikes: result.strikes, banned: false });

        // Push live updates immediately to authorized watchers:
        // - Watched target gets full ~5 FPS frames
        // - All other connected accounts push mode/status/position/thumbnail changes right away
        if (trackerWatchers.size > 0) {
          const stateChanged =
            !prevEntry ||
            prevEntry.mode !== result.entry.mode ||
            prevEntry.status !== result.entry.status ||
            prevEntry.wave !== result.entry.wave ||
            (!prevEntry.frameDataUrl && Boolean(result.entry.frameDataUrl));
          const encoded = JSON.stringify({ type: 'track:player_update', payload: result.entry });
          for (const [watcherWs, wState] of trackerWatchers.entries()) {
            if (watcherWs.readyState !== WebSocket.OPEN) continue;
            const wAccess = computeAccess(wState.uid);
            if (!canViewPlayerVision(wAccess)) continue;
            if (wState.targetKey === uid || stateChanged) {
              try {
                watcherWs.send(encoded);
              } catch {
                // Ignore send errors
              }
            }
          }
        }
        return;
      }

      if (msg.type === 'track:subscribe' || msg.type === 'track:watch') {
        const access = computeAccess(uid);
        if (!canViewPlayerVision(access)) {
          sendWsJson(ws, 'track:error', { error: 'Owner, Co-Owner, or Admin access required.' });
          return;
        }
        const rawTarget = typeof p.targetKey === 'string' ? normalizeKey(p.targetKey) : '';
        const prev = trackerWatchers.get(ws);
        trackerWatchers.set(ws, {
          uid,
          targetKey: msg.type === 'track:watch' ? (rawTarget || null) : (prev?.targetKey ?? null),
        });
        syncWatchStates();
        sendWsJson(ws, 'track:players', serializeTrackedPlayers());
        return;
      }

      if (msg.type === 'track:unsubscribe') {
        if (trackerWatchers.has(ws)) {
          trackerWatchers.delete(ws);
          syncWatchStates();
        }
      }
    });

    ws.on('close', cleanup);
    ws.on('error', cleanup);
  });

  const trackTicker = setInterval(() => {
    broadcastTrackRosterToWatchers();
  }, 1000);

  server.listen(PORT, '0.0.0.0', () => {
    console.log(`Blade Arena 3D server listening on http://0.0.0.0:${PORT}`);
  });

  const handleShutdown = () => {
    clearInterval(pvpTicker);
    clearInterval(trackTicker);
    wss.close();
    trackWss.close();
    flushStoreSync();
    server.close(() => process.exit(0));
  };
  process.on('SIGINT', handleShutdown);
  process.on('SIGTERM', handleShutdown);
}

startServer();
