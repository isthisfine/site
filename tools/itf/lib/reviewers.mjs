// Reviewer registration and profile refresh (PLAN.md §8.6). Stores only id, displayName, the
// profile URLs, the avatar path and refreshedAt. Visitors' browsers never contact Gravatar:
// avatars are copied to site/assets/reviewers/<id>.jpg.
import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { downloadAvatar, fetchProfile, gravatarSlug, normalizeGravatarUrl } from './gravatar.mjs';
import { stamp } from './history.mjs';
import { paths, readJson, writeJson } from './repo.mjs';

export function normalizeLinkedinUrl(input) {
  const m = String(input ?? '').trim().match(/^(?:https?:\/\/)?(?:[a-z]{2,3}\.)?linkedin\.com\/in\/([A-Za-z0-9_%-]+)\/?(?:[?#].*)?$/i);
  return m ? `https://www.linkedin.com/in/${m[1]}` : null;
}

/** A reviewer id (^[a-z0-9]+(-[a-z0-9]+)*$, ≤ 40) from a slug or name, unique among `taken`. */
export function reviewerId(source, taken = new Set()) {
  const base =
    String(source ?? '')
      .normalize('NFKD')
      .replace(/[̀-ͯ]/g, '')
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 34)
      .replace(/-+$/g, '') || 'admin';
  let id = base;
  for (let n = 2; taken.has(id); n++) id = `${base}-${n}`;
  return id;
}

/** Look up a Gravatar profile for the user to confirm. { displayName, avatarUrl } or null. */
export async function lookupGravatar(url, { fetch } = {}) {
  const slug = gravatarSlug(url);
  if (!slug) throw new Error(`Not a Gravatar profile URL: ${url} (expected https://gravatar.com/<name>)`);
  return fetchProfile(slug, { fetch });
}

function writeAvatarIfChanged(root, id, jpeg) {
  const dir = paths(root).avatars;
  const file = join(dir, `${id}.jpg`);
  if (existsSync(file) && readFileSync(file).equals(jpeg)) return false;
  mkdirSync(dir, { recursive: true });
  writeFileSync(file, jpeg);
  return true;
}

/**
 * Register a new human contributor or admin. At least one of linkedinUrl / gravatarUrl is required.
 * With Gravatar, displayName defaults to the profile's (the user must have confirmed it).
 * Returns { reviewer, warnings }.
 */
export async function registerReviewer(root, { displayName, linkedinUrl, gravatarUrl, now = new Date(), fetch } = {}) {
  const li = linkedinUrl ? normalizeLinkedinUrl(linkedinUrl) : null;
  const gr = gravatarUrl ? normalizeGravatarUrl(gravatarUrl) : null;
  if (linkedinUrl && !li) throw new Error(`Not a LinkedIn profile URL: ${linkedinUrl} (expected https://www.linkedin.com/in/<slug>)`);
  if (gravatarUrl && !gr) throw new Error(`Not a Gravatar profile URL: ${gravatarUrl} (expected https://gravatar.com/<slug>)`);
  if (!li && !gr) throw new Error('A LinkedIn or Gravatar profile URL is required.');
  const p = paths(root);
  const reviewers = existsSync(p.reviewers) ? readJson(p.reviewers) : [];
  const warnings = [];
  let profile = null;
  if (gr) {
    profile = await lookupGravatar(gr, { fetch });
    if (!profile) throw new Error(`Gravatar has no public profile at ${gr}.`);
  }
  const name = String(displayName ?? profile?.displayName ?? '').trim();
  if (!name) throw new Error('A display name is required (LinkedIn profiles are not fetched; type the name to show).');
  if (name.length > 80) throw new Error('Display names are limited to 80 characters.');
  const taken = new Set(reviewers.map((r) => r.id));
  const id = reviewerId(gr ? gravatarSlug(gr) : li.split('/').pop(), taken);
  const reviewer = { id, kind: 'human', displayName: name, linkedinUrl: li, gravatarUrl: gr, avatar: null, profileSource: gr ? 'gravatar' : 'manual', refreshedAt: stamp(now) };
  if (gr && profile?.avatarUrl) {
    try {
      const a = await downloadAvatar(profile.avatarUrl, { fetch });
      if (a.jpeg) {
        writeAvatarIfChanged(root, id, a.jpeg);
        reviewer.avatar = `assets/reviewers/${id}.jpg`;
      } else warnings.push(`No avatar saved (${a.reason}); the site will show initials.`);
    } catch (err) {
      warnings.push(`Could not download the avatar (${err.message}); the site will show initials.`);
    }
  }
  writeJson(p.reviewers, [...reviewers, reviewer]);
  return { reviewer, warnings };
}

/**
 * Refresh every reviewer with a Gravatar link (PLAN.md §8.6, run on every publish).
 * Only files whose content changed are written; refreshedAt moves only when something changed.
 * Failures keep the saved copy and warn; they never block a publish.
 * Returns { changed: [id], warnings: [string], manual: [reviewer] }.
 */
export async function refreshReviewers(root, { now = new Date(), fetch } = {}) {
  const p = paths(root);
  const reviewers = readJson(p.reviewers);
  const changed = [];
  const warnings = [];
  const next = [];
  for (const r of reviewers) {
    if (!r.gravatarUrl) {
      next.push(r);
      continue;
    }
    let profile;
    try {
      profile = await lookupGravatar(r.gravatarUrl, { fetch });
    } catch (err) {
      warnings.push(`${r.id}: Gravatar unreachable (${err.message}); kept the saved name and avatar.`);
      next.push(r);
      continue;
    }
    if (!profile) {
      warnings.push(`${r.id}: the Gravatar profile is gone; kept the saved name and avatar.`);
      next.push(r);
      continue;
    }
    const updated = { ...r };
    if (profile.displayName && profile.displayName !== r.displayName && profile.displayName.length <= 80) updated.displayName = profile.displayName;
    let avatarChanged = false;
    if (profile.avatarUrl) {
      try {
        const a = await downloadAvatar(profile.avatarUrl, { fetch });
        if (a.jpeg) {
          avatarChanged = writeAvatarIfChanged(root, r.id, a.jpeg);
          updated.avatar = `assets/reviewers/${r.id}.jpg`;
        } else warnings.push(`${r.id}: ${a.reason}; kept the saved avatar.`);
      } catch (err) {
        warnings.push(`${r.id}: avatar download failed (${err.message}); kept the saved avatar.`);
      }
    }
    const fieldsChanged = updated.displayName !== r.displayName || updated.avatar !== r.avatar;
    if (fieldsChanged || avatarChanged) {
      updated.refreshedAt = stamp(now);
      changed.push(r.id);
    }
    next.push(updated);
  }
  if (changed.length) writeJson(p.reviewers, next);
  return { changed, warnings, manual: reviewers.filter((r) => r.kind === 'human' && !r.gravatarUrl) };
}
