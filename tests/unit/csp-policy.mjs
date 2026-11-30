// Which CSP sources the site may ever list (CLAUDE.md rule 3, PLAN.md §2 rule 3, owner 2026-11-24).
// Shared by tests/unit/security-static.test.mjs (repo CSPs) and tests/live/headers.mjs (served headers).

/** PLAN.md §2 rule 3: the only third-party hosts a feature may add, exactly as the plan writes them. */
export const ALLOWED_HOSTS = Object.freeze([
  'spacefast.com', '*.spacefast.com', '*.space.fast',
  'gravatar.com', '*.gravatar.com', 'wordpress.com', '*.wordpress.com', '*.wp.com',
  'linkedin.com', '*.linkedin.com', '*.licdn.com',
]);

/**
 * Wildcards whose subdomains anyone can publish to (every Spacefast Space is a *.space.fast host, every
 * WordPress.com site a *.wordpress.com host). As script, connect or frame sources they would let any
 * stranger's content run as ours, so they're allowed only where nothing executes (img-src, media-src).
 */
export const USER_CONTENT_WILDCARDS = Object.freeze(['*.space.fast', '*.wordpress.com']);
const PASSIVE = new Set(['img-src', 'media-src']);

const KEYWORDS = new Set(["'self'", "'none'"]);
const hostOf = (src) => src.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').replace(/[/:].*$/, '').toLowerCase();

/** Is this host (or CSP wildcard) inside one of the allowed patterns? */
export function hostAllowed(host) {
  return ALLOWED_HOSTS.some((p) => {
    if (host === p) return true;
    if (p.startsWith('*.')) {
      const base = p.slice(2);
      // A concrete subdomain of an allowed wildcard; a narrower wildcard (*.x.base) is fine too.
      return host.endsWith(`.${base}`) && (!host.startsWith('*') || host.startsWith('*.'));
    }
    return false;
  });
}

/** Problems with one CSP string, as readable messages. Empty when every source is allowed. */
export function cspSourceProblems(csp) {
  const problems = [];
  for (const part of String(csp).split(';')) {
    const [directive, ...sources] = part.trim().split(/\s+/).filter(Boolean);
    if (!directive) continue;
    const d = directive.toLowerCase();
    if (['frame-ancestors', 'base-uri', 'form-action'].includes(d) && sources.some((s) => s !== "'none'")) {
      problems.push(`${d} must stay 'none'`);
      continue;
    }
    for (const src of sources) {
      const s = src.toLowerCase();
      if (KEYWORDS.has(s)) continue;
      if (s.startsWith("'")) { problems.push(`${d} ${src}: only 'self' and 'none' are allowed (no inline, eval, nonces or hashes)`); continue; }
      if (s === 'data:') { if (d !== 'img-src') problems.push(`${d} data: (data: is allowed only in img-src)`); continue; }
      if (s === '*' || /^[a-z][a-z0-9+.-]*:$/.test(s)) { problems.push(`${d} ${src}: scheme-wide or * sources are never allowed`); continue; }
      const scheme = (/^([a-z][a-z0-9+.-]*):\/\//.exec(s) ?? [])[1];
      if (!scheme) { problems.push(`${d} ${src}: name the scheme (https:// or, for connect-src, wss://)`); continue; }
      if (!(scheme === 'https' || (scheme === 'wss' && d === 'connect-src'))) { problems.push(`${d} ${src}: only https:// (and wss:// in connect-src)`); continue; }
      if (/:\*/.test(s.slice(scheme.length + 3))) { problems.push(`${d} ${src}: no port wildcards`); continue; }
      const host = hostOf(s);
      if (!hostAllowed(host)) { problems.push(`${d} ${src}: ${host} is not a PLAN.md §2 rule 3 host`); continue; }
      if (USER_CONTENT_WILDCARDS.includes(host) && !PASSIVE.has(d)) problems.push(`${d} ${src}: anyone can publish under ${host}; list the exact host instead`);
    }
  }
  return problems;
}
