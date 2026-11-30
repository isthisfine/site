// Gravatar public profiles (REST API v3, GET https://api.gravatar.com/v3/profiles/{slug-or-sha256}),
// verified live 2026-11-24: the response carries display_name, avatar_url, profile_url and more.
// We keep only the display name and the avatar (PLAN.md §8.6). Never email, bio, job or location.
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { get, getJson } from './http.mjs';

export const GRAVATAR_API = 'https://api.gravatar.com/v3/profiles';
export const AVATAR_SIZE = 160;

/** Normalise a Gravatar profile URL to https://gravatar.com/<slug>. Returns null if it isn't one. */
export function normalizeGravatarUrl(input) {
  const m = String(input ?? '').trim().match(/^(?:https?:\/\/)?(?:(?:www|en|[a-z]{2})\.)?gravatar\.com\/([A-Za-z0-9._-]+)\/?$/i);
  if (!m || ['avatar', 'profile', 'site', 'support', 'connect'].includes(m[1].toLowerCase())) return null;
  return `https://gravatar.com/${m[1]}`;
}

export const gravatarSlug = (url) => normalizeGravatarUrl(url)?.split('/').pop() ?? null;

/** { displayName, avatarUrl, profileUrl } or null when the profile doesn't exist (404). */
export async function fetchProfile(slugOrHash, { fetch } = {}) {
  const headers = process.env.GRAVATAR_API_KEY ? { Authorization: `Bearer ${process.env.GRAVATAR_API_KEY}` } : {};
  const p = await getJson(`${GRAVATAR_API}/${encodeURIComponent(slugOrHash)}`, { fetch, headers });
  if (!p) return null;
  const displayName = typeof p.display_name === 'string' ? p.display_name.trim() : '';
  const avatarUrl = typeof p.avatar_url === 'string' && /^https:\/\/([a-z0-9-]+\.)*gravatar\.com\/avatar\/[0-9a-f]+$/i.test(p.avatar_url) ? p.avatar_url : null;
  return { displayName: displayName || null, avatarUrl, profileUrl: typeof p.profile_url === 'string' ? p.profile_url : null };
}

const isJpeg = (b) => b.length > 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff;
const isPng = (b) => b.length > 8 && b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));

/** macOS `sips` converts a PNG/GIF/WebP avatar to JPEG. Returns null when unavailable. */
function toJpegWithSips(buf) {
  const dir = mkdtempSync(join(tmpdir(), 'itf-avatar-'));
  try {
    writeFileSync(join(dir, 'in'), buf);
    const r = spawnSync('sips', ['-s', 'format', 'jpeg', join(dir, 'in'), '--out', join(dir, 'out.jpg')], { encoding: 'utf8' });
    if (r.status !== 0) return null;
    const out = readFileSync(join(dir, 'out.jpg'));
    return isJpeg(out) ? out : null;
  } catch {
    return null;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/**
 * Download the avatar at 160 px. Returns { jpeg: Buffer } or { jpeg: null, reason }.
 * `d=404` means "no default image", so a profile without an avatar gets initials on the site.
 */
export async function downloadAvatar(avatarUrl, { fetch, convert = toJpegWithSips } = {}) {
  if (!avatarUrl) return { jpeg: null, reason: 'profile has no avatar' };
  const r = await get(`${avatarUrl}?s=${AVATAR_SIZE}&d=404`, { fetch, headers: { Accept: 'image/jpeg,image/*' } });
  if (r.status === 404) return { jpeg: null, reason: 'no avatar image set' };
  if (isJpeg(r.body)) return { jpeg: r.body };
  const converted = isPng(r.body) || r.body.length ? convert(r.body) : null;
  return converted ? { jpeg: converted } : { jpeg: null, reason: 'avatar is not a JPEG and could not be converted' };
}
