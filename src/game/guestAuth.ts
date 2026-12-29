import {
  defaultSave,
  getAccountStorageKey,
  loadSave,
  normalizeSaveData,
  persistSave,
  type SaveData,
} from './gameData';
import type { AdminCommand, AdminRole } from './multiplayer';

export interface GuestAccount {
  username: string;
  usernameKey: string;
  isOwner: boolean;
  createdAt: number;
}

export interface GuestAccessState {
  isAdmin: boolean;
  isSuperAdmin: boolean;
  isCoOwner: boolean;
  role: AdminRole | 'owner' | 'none';
  isBanned: boolean;
  banReason: string;
  permissions: AdminCommand[];
}

export interface GuestAuthSession {
  account: GuestAccount;
  access: GuestAccessState;
  save: SaveData;
  offline?: boolean;
}

interface AuthApiResponse {
  account: GuestAccount;
  access: GuestAccessState;
  save: SaveData;
  token?: string;
}

interface OfflineAccountRecord {
  username: string;
  usernameKey: string;
  salt: string;
  passwordHash: string;
  isOwner: boolean;
  createdAt: number;
}

const OFFLINE_ACCOUNTS_KEY = 'blade_arena_offline_accounts_v1';
const OFFLINE_ACTIVE_KEY = 'blade_arena_offline_active_user_v1';
const OFFLINE_DIRTY_PREFIX = 'blade_arena_offline_dirty_v1_';
const OWNER_KEY = 'abhi_owner67';

// Keep token strictly in memory alongside HttpOnly cookie
let inMemoryToken: string | null = null;

export function setInMemoryAuthToken(token: string | null): void {
  inMemoryToken = token && token.trim() ? token.trim() : null;
}

export function getInMemoryAuthToken(): string | null {
  return inMemoryToken;
}

function normalizeUserKey(value: string): string {
  return value.trim().toLowerCase().replace(/[^a-z0-9_]/g, '');
}

async function hashOfflinePassword(password: string, salt: string): Promise<string> {
  const text = `${salt}:${password}:blade_arena_offline`;
  if (typeof crypto !== 'undefined' && crypto.subtle && typeof TextEncoder !== 'undefined') {
    const data = new TextEncoder().encode(text);
    const digest = await crypto.subtle.digest('SHA-256', data);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  // Fallback deterministic mixing if SubtleCrypto is unavailable
  let h = 2166136261;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0).toString(16);
}

function readOfflineAccounts(): Record<string, OfflineAccountRecord> {
  try {
    if (typeof localStorage === 'undefined') return {};
    const raw = localStorage.getItem(OFFLINE_ACCOUNTS_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? (parsed as Record<string, OfflineAccountRecord>) : {};
  } catch {
    return {};
  }
}

function writeOfflineAccounts(records: Record<string, OfflineAccountRecord>): void {
  try {
    if (typeof localStorage === 'undefined') return;
    localStorage.setItem(OFFLINE_ACCOUNTS_KEY, JSON.stringify(records));
  } catch {
    // Ignore storage quota errors
  }
}

function rememberOfflineAccount(username: string, usernameKey: string, isOwner: boolean, salt = '', passwordHash = ''): void {
  const accounts = readOfflineAccounts();
  const prev = accounts[usernameKey];
  accounts[usernameKey] = {
    username,
    usernameKey,
    salt: salt || prev?.salt || '',
    passwordHash: passwordHash || prev?.passwordHash || '',
    isOwner: isOwner || usernameKey === OWNER_KEY,
    createdAt: prev?.createdAt ?? Date.now(),
  };
  writeOfflineAccounts(accounts);
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(OFFLINE_ACTIVE_KEY, usernameKey);
    }
  } catch {
    // Ignore storage errors
  }
}

function buildOfflineAccess(isOwner: boolean): GuestAccessState {
  if (isOwner) {
    return {
      isAdmin: true,
      isSuperAdmin: true,
      isCoOwner: false,
      role: 'owner',
      isBanned: false,
      banReason: '',
      permissions: [],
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

function isNetworkError(err: unknown): boolean {
  if (typeof navigator !== 'undefined' && !navigator.onLine) return true;
  if (err instanceof TypeError) return true;
  const msg = err instanceof Error ? err.message : String(err ?? '');
  return /failed to fetch|networkerror|load failed|offline|503|502|504/i.test(msg);
}

export async function apiFetch<T>(url: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (!headers.has('Content-Type') && init.body && typeof init.body === 'string') {
    headers.set('Content-Type', 'application/json');
  }
  if (inMemoryToken && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${inMemoryToken}`);
  }
  const res = await fetch(url, {
    ...init,
    credentials: 'include',
    headers,
  });
  let body: unknown = null;
  try {
    body = await res.json();
  } catch {
    body = null;
  }
  if (!res.ok) {
    const msg =
      body && typeof body === 'object' && 'error' in body && typeof (body as { error?: unknown }).error === 'string'
        ? (body as { error: string }).error
        : `Request failed (${res.status})`;
    throw new Error(msg);
  }
  return body as T;
}

export async function fetchCurrentSession(): Promise<GuestAuthSession | null> {
  try {
    const data = await apiFetch<AuthApiResponse>('/api/auth/me');
    if (data.token) setInMemoryAuthToken(data.token);
    rememberOfflineAccount(data.account.username, data.account.usernameKey, data.account.isOwner);
    const localDirtyKey = `${OFFLINE_DIRTY_PREFIX}${data.account.usernameKey}`;
    let finalSave = normalizeSaveData(data.save);
    if (typeof localStorage !== 'undefined' && localStorage.getItem(localDirtyKey) === '1') {
      const localSave = loadSave(data.account.usernameKey);
      try {
        finalSave = await syncAccountSave(localSave, false, data.account.usernameKey);
      } catch {
        finalSave = localSave;
      }
    }
    return {
      account: data.account,
      access: data.access,
      save: finalSave,
      offline: false,
    };
  } catch (err) {
    if (!isNetworkError(err)) {
      setInMemoryAuthToken(null);
      return null;
    }
    // Offline fallback: restore last locally authenticated guest account
    try {
      if (typeof localStorage === 'undefined') return null;
      const activeKey = localStorage.getItem(OFFLINE_ACTIVE_KEY);
      if (!activeKey) return null;
      const rec = readOfflineAccounts()[activeKey];
      if (!rec) return null;
      return {
        account: {
          username: rec.username,
          usernameKey: rec.usernameKey,
          isOwner: rec.isOwner,
          createdAt: rec.createdAt,
        },
        access: buildOfflineAccess(rec.isOwner),
        save: loadSave(rec.usernameKey),
        offline: true,
      };
    } catch {
      return null;
    }
  }
}

export async function registerGuestAccount(username: string, password: string): Promise<GuestAuthSession> {
  const cleanName = username.trim();
  const key = normalizeUserKey(cleanName);
  const salt = `${key}_${Date.now()}`;
  const hash = await hashOfflinePassword(password, salt);

  try {
    const data = await apiFetch<AuthApiResponse>('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({ username: cleanName, password }),
    });
    if (data.token) setInMemoryAuthToken(data.token);
    rememberOfflineAccount(data.account.username, data.account.usernameKey, data.account.isOwner, salt, hash);
    return {
      account: data.account,
      access: data.access,
      save: normalizeSaveData(data.save),
      offline: false,
    };
  } catch (err) {
    if (!isNetworkError(err)) throw err;
    const accounts = readOfflineAccounts();
    if (accounts[key] || key === OWNER_KEY) {
      throw new Error('That guest username is already registered locally. Switch to Sign In.');
    }
    rememberOfflineAccount(cleanName, key, false, salt, hash);
    const starter = defaultSave();
    persistSave(starter, key);
    return {
      account: {
        username: cleanName,
        usernameKey: key,
        isOwner: false,
        createdAt: Date.now(),
      },
      access: buildOfflineAccess(false),
      save: starter,
      offline: true,
    };
  }
}

export async function loginGuestAccount(username: string, password: string): Promise<GuestAuthSession> {
  const cleanName = username.trim();
  const key = normalizeUserKey(cleanName);

  try {
    const data = await apiFetch<AuthApiResponse>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username: cleanName, password }),
    });
    if (data.token) setInMemoryAuthToken(data.token);
    const salt = `${key}_cached`;
    const hash = await hashOfflinePassword(password, salt);
    rememberOfflineAccount(data.account.username, data.account.usernameKey, data.account.isOwner, salt, hash);
    return {
      account: data.account,
      access: data.access,
      save: normalizeSaveData(data.save),
      offline: false,
    };
  } catch (err) {
    if (!isNetworkError(err)) throw err;
    const accounts = readOfflineAccounts();
    const rec = accounts[key];
    if (!rec || !rec.passwordHash) {
      throw new Error('Offline mode: sign in with a guest account previously used on this device or create a new offline guest.');
    }
    const candidateHash = await hashOfflinePassword(password, rec.salt);
    if (candidateHash !== rec.passwordHash) {
      throw new Error('Incorrect password.');
    }
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(OFFLINE_ACTIVE_KEY, rec.usernameKey);
    }
    return {
      account: {
        username: rec.username,
        usernameKey: rec.usernameKey,
        isOwner: rec.isOwner,
        createdAt: rec.createdAt,
      },
      access: buildOfflineAccess(rec.isOwner),
      save: loadSave(rec.usernameKey),
      offline: true,
    };
  }
}

export async function logoutGuestAccount(): Promise<void> {
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.removeItem(OFFLINE_ACTIVE_KEY);
    }
    await apiFetch<{ ok: boolean }>('/api/auth/logout', { method: 'POST' });
  } catch {
    // Offline logout clears local active marker gracefully
  } finally {
    setInMemoryAuthToken(null);
  }
}

export async function syncAccountSave(
  save: SaveData,
  keepalive = false,
  accountKey?: string | null
): Promise<SaveData> {
  const dirtyKey = accountKey ? `${OFFLINE_DIRTY_PREFIX}${accountKey}` : null;
  if (typeof navigator !== 'undefined' && !navigator.onLine) {
    if (dirtyKey && typeof localStorage !== 'undefined') {
      localStorage.setItem(dirtyKey, '1');
    }
    return normalizeSaveData(save);
  }
  try {
    const res = await apiFetch<{ ok: boolean; save: SaveData }>('/api/save', {
      method: 'PUT',
      keepalive,
      body: JSON.stringify({ save }),
    });
    if (dirtyKey && typeof localStorage !== 'undefined') {
      localStorage.removeItem(dirtyKey);
    }
    return normalizeSaveData(res.save);
  } catch (err) {
    if (isNetworkError(err)) {
      if (dirtyKey && typeof localStorage !== 'undefined') {
        localStorage.setItem(dirtyKey, '1');
      }
      return normalizeSaveData(save);
    }
    throw err;
  }
}

export async function flushOfflineSaveQueue(accountKey: string | null): Promise<void> {
  if (!accountKey || typeof localStorage === 'undefined' || !navigator.onLine) return;
  const dirtyKey = `${OFFLINE_DIRTY_PREFIX}${accountKey}`;
  if (localStorage.getItem(dirtyKey) !== '1') return;
  const localSave = normalizeSaveData(JSON.parse(localStorage.getItem(getAccountStorageKey(accountKey)) || '{}'));
  try {
    await syncAccountSave(localSave, false, accountKey);
  } catch {
    // Will retry next online event
  }
}
