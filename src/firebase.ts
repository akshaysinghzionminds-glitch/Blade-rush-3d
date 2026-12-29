export const OWNER_USERNAME = 'Abhi_owner67';
export const OWNER_USERNAME_KEY = 'abhi_owner67';
export const PRIVATE_ROOM_COST = 10_000;
export const WORLDWIDE_ROOM_COST = 500_000;

export function normalizeUsernameKey(username: string): string {
  return username.trim().toLowerCase().replace(/[^a-z0-9_]/g, '');
}
