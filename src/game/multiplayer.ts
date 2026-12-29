import { OWNER_USERNAME_KEY, type DifficultyId } from './gameData';
import {
  apiFetch,
  getInMemoryAuthToken,
  isBackendUnavailableMode,
  type GuestAccount,
} from './guestAuth';

export type RoomVisibility = 'private' | 'worldwide';
export type RoomStatus = 'lobby' | 'active' | 'closed';
export type MemberStatus = 'pending' | 'approved' | 'rejected' | 'kicked';

export const ADMIN_COMMANDS = [
  { id: 'coins', label: 'Coins', desc: 'Add coins' },
  { id: 'crates', label: 'Crates', desc: 'Grant crates' },
  { id: 'skills', label: 'Skills', desc: 'Grant/roll/refill skills' },
  { id: 'weapons', label: 'Weapons', desc: 'Unlock/equip weapon skins' },
  { id: 'characters', label: 'Characters', desc: 'Unlock/equip characters' },
  { id: 'levels', label: 'Levels', desc: 'Set Armor/Dmg/Gun/Skill Lv.' },
  { id: 'waves', label: 'Waves', desc: 'Jump to any wave' },
  { id: 'repair', label: 'Repair', desc: 'Full heal + armor + guns' },
  { id: 'unlockAll', label: 'Unlock All', desc: 'Unlock everything button' },
  { id: 'moderateRooms', label: 'Mod Rooms', desc: 'Kick/allow/close rooms' },
] as const;

export type AdminCommand = (typeof ADMIN_COMMANDS)[number]['id'];

export type AdminRole = 'helper' | 'admin' | 'co_owner';

export interface AdminRolePreset {
  role: AdminRole;
  label: string;
  powerPct: number;
  desc: string;
  permissions: AdminCommand[];
}

export const HELPER_COMMANDS: AdminCommand[] = ['coins', 'crates', 'repair'];
export const ADMIN_TIER_COMMANDS: AdminCommand[] = [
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
export const ALL_ADMIN_COMMAND_IDS: AdminCommand[] = ADMIN_COMMANDS.map((c) => c.id);

export const ADMIN_ROLE_PRESETS: Record<AdminRole, AdminRolePreset> = {
  helper: {
    role: 'helper',
    label: 'Tester',
    powerPct: 25,
    desc: 'Basic testing: add coins, crates, and full repair',
    permissions: [...HELPER_COMMANDS],
  },
  admin: {
    role: 'admin',
    label: 'Admin',
    powerPct: 75,
    desc: 'Full gameplay & room moderation commands (no Unlock All / role control)',
    permissions: [...ADMIN_TIER_COMMANDS],
  },
  co_owner: {
    role: 'co_owner',
    label: 'Co-Owner',
    powerPct: 99,
    desc: 'All commands, Tester/Admin role control, bans, live balance & server config (cannot remove Owner)',
    permissions: [...ALL_ADMIN_COMMAND_IDS],
  },
};

const ALLOWED_COMMAND_SET = new Set<string>(ADMIN_COMMANDS.map((c) => c.id));
const ALLOWED_ROLE_SET = new Set<string>(['helper', 'admin', 'co_owner']);

export function inferRoleFromPermissions(perms: readonly AdminCommand[], rawRole?: unknown): AdminRole {
  if (typeof rawRole === 'string' && ALLOWED_ROLE_SET.has(rawRole)) {
    return rawRole as AdminRole;
  }
  if (perms.includes('unlockAll') || perms.length >= ALL_ADMIN_COMMAND_IDS.length) {
    return 'co_owner';
  }
  if (perms.length > HELPER_COMMANDS.length || perms.includes('moderateRooms') || perms.includes('waves')) {
    return 'admin';
  }
  return 'helper';
}

function sanitizePermissions(raw: unknown): AdminCommand[] {
  if (!Array.isArray(raw)) return [];
  const out: AdminCommand[] = [];
  for (const item of raw) {
    if (typeof item === 'string' && ALLOWED_COMMAND_SET.has(item) && !out.includes(item as AdminCommand)) {
      out.push(item as AdminCommand);
    }
    if (out.length >= ADMIN_COMMANDS.length) break;
  }
  return out;
}

export interface AdminGrantDoc {
  usernameKey: string;
  username: string;
  role: AdminRole;
  permissions: AdminCommand[];
  grantedBy: string;
}

export interface BanEntryDoc {
  banKey: string;
  targetType: 'username';
  targetValue: string;
  reason: string;
  bannedBy: string;
}

export interface AccessState {
  isAdmin: boolean;
  isSuperAdmin: boolean;
  isCoOwner: boolean;
  role: AdminRole | 'owner' | 'none';
  isBanned: boolean;
  banReason: string;
  permissions: AdminCommand[];
}

export interface RoomDoc {
  roomCode: string;
  name: string;
  hostUid: string;
  hostName: string;
  visibility: RoomVisibility;
  costPaid: number;
  difficulty: DifficultyId;
  waveNumber: number;
  status: RoomStatus;
}

export interface RoomMemberDoc {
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
}

export function isOwnerAccount(account: GuestAccount | null): boolean {
  if (!account) return false;
  return account.isOwner || account.usernameKey === OWNER_USERNAME_KEY;
}

export function subscribeMyAccess(
  account: GuestAccount,
  onChange: (state: AccessState) => void,
  initialAccess?: AccessState
): () => void {
  if (initialAccess) {
    onChange(initialAccess);
  }
  if (isBackendUnavailableMode()) {
    return () => {};
  }
  let stopped = false;
  const poll = async () => {
    if (stopped || isBackendUnavailableMode()) return;
    try {
      const next = await apiFetch<AccessState>('/api/admin/access');
      if (!stopped) onChange(next);
    } catch {
      // Keep current state on transient network hiccup or static fallback
    }
  };
  if (!initialAccess) {
    poll();
  }
  const timer = window.setInterval(poll, account.isOwner ? 15000 : 5000);
  return () => {
    stopped = true;
    window.clearInterval(timer);
  };
}

export async function listAdminGrants(): Promise<AdminGrantDoc[]> {
  const res = await apiFetch<{ grants: AdminGrantDoc[] }>('/api/admin/grants');
  return (res.grants || []).map((g) => {
    const permissions = sanitizePermissions(g.permissions);
    return {
      usernameKey: String(g.usernameKey),
      username: String(g.username),
      role: inferRoleFromPermissions(permissions, g.role),
      permissions,
      grantedBy: String(g.grantedBy ?? ''),
    };
  });
}

export async function grantAdminByUsername(
  username: string,
  permissions: AdminCommand[],
  role?: AdminRole
): Promise<AdminGrantDoc> {
  const clean = username.trim();
  const cleanPerms = sanitizePermissions(permissions);
  const resolvedRole = inferRoleFromPermissions(cleanPerms, role);
  const res = await apiFetch<{ grant: AdminGrantDoc }>('/api/admin/grants', {
    method: 'POST',
    body: JSON.stringify({
      username: clean,
      permissions: cleanPerms,
      role: resolvedRole,
    }),
  });
  return res.grant;
}

export async function updateAdminPermissions(
  usernameKey: string,
  permissions: AdminCommand[],
  role?: AdminRole
): Promise<AdminCommand[]> {
  const cleanPerms = sanitizePermissions(permissions);
  const resolvedRole = inferRoleFromPermissions(cleanPerms, role);
  const res = await apiFetch<{ grant: AdminGrantDoc }>(
    `/api/admin/grants/${encodeURIComponent(usernameKey)}`,
    {
      method: 'PATCH',
      body: JSON.stringify({ permissions: cleanPerms, role: resolvedRole }),
    }
  );
  return sanitizePermissions(res.grant.permissions);
}

export async function revokeAdminByKey(usernameKey: string): Promise<void> {
  await apiFetch<{ ok: boolean }>(`/api/admin/grants/${encodeURIComponent(usernameKey)}`, {
    method: 'DELETE',
  });
}

export async function listBans(): Promise<BanEntryDoc[]> {
  const res = await apiFetch<{ bans: BanEntryDoc[] }>('/api/admin/bans');
  return res.bans || [];
}

export async function banTargetId(rawTarget: string, rawReason = ''): Promise<BanEntryDoc> {
  const res = await apiFetch<{ ban: BanEntryDoc }>('/api/admin/bans', {
    method: 'POST',
    body: JSON.stringify({ target: rawTarget.trim(), reason: rawReason.trim() }),
  });
  return res.ban;
}

export async function unbanByKey(banKey: string): Promise<void> {
  await apiFetch<{ ok: boolean }>(`/api/admin/bans/${encodeURIComponent(banKey)}`, {
    method: 'DELETE',
  });
}

export interface AntiCheatEvent {
  reason: string;
  severity: 'warn' | 'critical';
  at: number;
}

export interface AntiCheatRecord {
  usernameKey: string;
  username: string;
  strikes: number;
  lastReason: string;
  lastDetectedAt: number;
  autoBanned: boolean;
  events: AntiCheatEvent[];
}

export interface LivePlayerTelemetry {
  usernameKey: string;
  username: string;
  role: AdminRole | 'owner' | 'emperor' | 'player';
  mode: string;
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
  kills: number;
  platinumEmperor: boolean;
  frameDataUrl: string;
  strikes: number;
  lastFlag: string;
  updatedAt: number;
}

export async function sendPlayerHeartbeat(payload: {
  mode: string;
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
  kills: number;
  platinumEmperor: boolean;
  frameDataUrl: string;
  tamperFlags: string[];
}): Promise<{ ok: boolean; strikes: number; banned: boolean } | null> {
  if (isBackendUnavailableMode()) return null;
  try {
    return await apiFetch<{ ok: boolean; strikes: number; banned: boolean }>('/api/telemetry/heartbeat', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  } catch {
    return null;
  }
}

export async function fetchAdminLivePlayers(): Promise<{
  players: LivePlayerTelemetry[];
  antiCheatRecords: AntiCheatRecord[];
}> {
  return apiFetch<{ players: LivePlayerTelemetry[]; antiCheatRecords: AntiCheatRecord[] }>(
    '/api/admin/players'
  );
}

export async function performAntiCheatAction(
  usernameKey: string,
  action: 'clear_strikes' | 'reset_save' | 'ban',
  reason?: string
): Promise<void> {
  await apiFetch<{ ok: boolean }>('/api/admin/anticheat/action', {
    method: 'POST',
    body: JSON.stringify({ usernameKey, action, reason }),
  });
}

export async function createMultiplayerRoom(params: {
  name: string;
  visibility: RoomVisibility;
  difficulty: DifficultyId;
  hostName: string;
  characterName: string;
  knifeLabel: string;
}): Promise<RoomDoc> {
  const res = await apiFetch<{ room: RoomDoc }>('/api/rooms', {
    method: 'POST',
    body: JSON.stringify(params),
  });
  return res.room;
}

export async function listWorldwideRooms(): Promise<RoomDoc[]> {
  const res = await apiFetch<{ rooms: RoomDoc[] }>('/api/rooms/worldwide');
  return res.rooms || [];
}

export async function joinRoomByCode(params: {
  roomCode: string;
  displayName: string;
  characterName: string;
  knifeLabel: string;
}): Promise<{ room: RoomDoc; myStatus: MemberStatus }> {
  return apiFetch<{ room: RoomDoc; myStatus: MemberStatus }>('/api/rooms/join', {
    method: 'POST',
    body: JSON.stringify(params),
  });
}

export async function setMemberStatus(
  roomCode: string,
  memberUid: string,
  status: MemberStatus
): Promise<void> {
  await apiFetch<{ ok: boolean }>(`/api/rooms/${encodeURIComponent(roomCode)}/member-status`, {
    method: 'POST',
    body: JSON.stringify({ memberUid, status }),
  });
}

export async function pushMyPresence(
  roomCode: string,
  payload: {
    displayName: string;
    characterName: string;
    knifeLabel: string;
    x: number;
    y: number;
    z: number;
    yaw: number;
    health: number;
    kills: number;
  }
): Promise<void> {
  try {
    await apiFetch<{ ok: boolean }>(`/api/rooms/${encodeURIComponent(roomCode)}/presence`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  } catch {
    // Non-fatal sync skip
  }
}

export async function leaveRoom(roomCode: string): Promise<void> {
  await apiFetch<{ ok: boolean }>(`/api/rooms/${encodeURIComponent(roomCode)}/leave`, {
    method: 'POST',
  });
}

export async function closeRoom(roomCode: string): Promise<void> {
  await apiFetch<{ ok: boolean }>(`/api/rooms/${encodeURIComponent(roomCode)}/close`, {
    method: 'POST',
  });
}

export function subscribeRoomState(
  roomCode: string,
  onData: (room: RoomDoc | null, members: RoomMemberDoc[]) => void
): () => void {
  let stopped = false;
  const poll = async () => {
    try {
      const res = await apiFetch<{ room: RoomDoc; members: RoomMemberDoc[] }>(
        `/api/rooms/${encodeURIComponent(roomCode)}`
      );
      if (stopped) return;
      if (!res.room || res.room.status === 'closed') {
        onData(null, []);
        return;
      }
      onData(res.room, res.members || []);
    } catch {
      if (!stopped) onData(null, []);
    }
  };
  poll();
  const timer = window.setInterval(poll, 1200);
  return () => {
    stopped = true;
    window.clearInterval(timer);
  };
}

export interface PvpPlayerState {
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
}

export interface PvpMatchState {
  roomCode: string;
  matchEndsAt: number;
  remainingSec: number;
  ended: boolean;
  winnerUid: string | null;
  winnerName: string | null;
  players: PvpPlayerState[];
}

export interface PvpKillEvent {
  roomCode: string;
  killerUid: string;
  killerName: string;
  victimUid: string;
  victimName: string;
  killerKills: number;
  killerStreak: number;
  respawnIdx: number;
}

export interface PvpThrowEvent {
  senderUid: string;
  origin: [number, number, number];
  dir: [number, number, number];
  knifeType: number;
  knifeSkin: number;
}

export interface PvpClientHandlers {
  onMatchState?: (state: PvpMatchState) => void;
  onRemoteThrow?: (evt: PvpThrowEvent) => void;
  onKilled?: (evt: PvpKillEvent) => void;
  onConnectionChange?: (connected: boolean) => void;
}

export class PvpRealtimeClient {
  private ws: WebSocket | null = null;
  private handlers: PvpClientHandlers;
  private roomCode = 'PVP_ARENA';
  private characterName = 'Rookie';
  private knifeLabel = 'Steel Dagger';
  private closedManually = false;
  private lastMoveSentAt = 0;

  constructor(handlers: PvpClientHandlers) {
    this.handlers = handlers;
  }

  public connect(roomCode: string, characterName: string, knifeLabel: string): void {
    this.disconnect();
    this.closedManually = false;
    this.roomCode = roomCode.trim().toUpperCase() || 'PVP_ARENA';
    this.characterName = characterName;
    this.knifeLabel = knifeLabel;

    if (typeof window === 'undefined' || !navigator.onLine) {
      this.handlers.onConnectionChange?.(false);
      return;
    }

    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const token = getInMemoryAuthToken();
    const qs = token ? `?token=${encodeURIComponent(token)}` : '';
    const url = `${proto}//${window.location.host}/ws/pvp${qs}`;

    try {
      const ws = new WebSocket(url);
      this.ws = ws;
      ws.onopen = () => {
        if (this.closedManually) {
          ws.close();
          return;
        }
        this.handlers.onConnectionChange?.(true);
        this.send('pvp:join', {
          roomCode: this.roomCode,
          characterName: this.characterName,
          knifeLabel: this.knifeLabel,
        });
      };
      ws.onmessage = (event) => {
        try {
          const msg = JSON.parse(String(event.data || '{}')) as { type?: string; payload?: unknown };
          if (msg.type === 'pvp:state' && msg.payload) {
            this.handlers.onMatchState?.(msg.payload as PvpMatchState);
          } else if (msg.type === 'pvp:throw' && msg.payload) {
            this.handlers.onRemoteThrow?.(msg.payload as PvpThrowEvent);
          } else if (msg.type === 'pvp:killed' && msg.payload) {
            this.handlers.onKilled?.(msg.payload as PvpKillEvent);
          }
        } catch {
          // Ignore malformed WS message
        }
      };
      ws.onclose = () => {
        this.handlers.onConnectionChange?.(false);
      };
      ws.onerror = () => {
        this.handlers.onConnectionChange?.(false);
      };
    } catch {
      this.handlers.onConnectionChange?.(false);
    }
  }

  public sendMove(payload: {
    x: number;
    y: number;
    z: number;
    yaw: number;
    characterName: string;
    knifeLabel: string;
  }): void {
    const now = performance.now();
    if (now - this.lastMoveSentAt < 50) return;
    this.lastMoveSentAt = now;
    this.send('pvp:move', payload);
  }

  public sendThrow(payload: {
    origin: [number, number, number];
    dir: [number, number, number];
    knifeType: number;
    knifeSkin: number;
  }): void {
    this.send('pvp:throw', payload);
  }

  public sendHit(targetUid: string, damage: number): void {
    this.send('pvp:hit', { targetUid, damage });
  }

  public sendRematch(): void {
    this.send('pvp:rematch', { roomCode: this.roomCode });
  }

  private send(type: string, payload: unknown): void {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    try {
      this.ws.send(JSON.stringify({ type, payload }));
    } catch {
      // Ignore send errors on closing sockets
    }
  }

  public disconnect(): void {
    this.closedManually = true;
    if (this.ws) {
      try {
        this.ws.close();
      } catch {
        // Ignore close errors
      }
      this.ws = null;
    }
    this.handlers.onConnectionChange?.(false);
  }
}

