// Read-only HTTP for the itf helper (contribute/ and admin/ workflows): timeouts, retries, a sliding-window throttle, and a
// generic User-Agent (no personal details ever go to outside services).
// Every helper takes an injectable `fetch`, so unit tests never touch the network.

export const USER_AGENT = 'isthisfine-itf/1.0 (+https://isthisfine.com/agents/)';

export class HttpError extends Error {
  constructor(message, { status = null, url = null } = {}) {
    super(message);
    this.name = 'HttpError';
    this.status = status;
    this.url = url;
  }
}

const realSleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** At most `limit` calls per `windowMs` (NVD: 5 per 30 s without a key, 50 with one). */
export class Throttle {
  constructor({ limit, windowMs, now = () => Date.now(), sleep = realSleep }) {
    Object.assign(this, { limit, windowMs, now, sleep, stamps: [] });
  }
  async wait() {
    for (;;) {
      const t = this.now();
      this.stamps = this.stamps.filter((s) => t - s < this.windowMs);
      if (this.stamps.length < this.limit) {
        this.stamps.push(t);
        return;
      }
      await this.sleep(this.windowMs - (t - this.stamps[0]) + 50);
    }
  }
}

function assertOnline() {
  if (process.env.ISTHISFINE_OFFLINE === '1') throw new HttpError('network disabled (ISTHISFINE_OFFLINE=1)');
}

/**
 * GET a URL. Returns { status, headers, body (Buffer) }. 404 is returned, not thrown, so callers can
 * treat "not found" as data. Other non-2xx statuses throw after retries (429/5xx are retried).
 */
export async function get(url, { headers = {}, fetch = globalThis.fetch, timeoutMs = 30_000, retries = 2, throttle = null, sleep = realSleep } = {}) {
  if (fetch === globalThis.fetch) assertOnline();
  let lastErr;
  for (let attempt = 0; attempt <= retries; attempt++) {
    if (throttle) await throttle.wait();
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await fetch(url, { headers: { 'User-Agent': USER_AGENT, Accept: 'application/json', ...headers }, signal: ctrl.signal, redirect: 'follow' });
      const body = Buffer.from(await res.arrayBuffer());
      if (res.ok || res.status === 404) return { status: res.status, headers: res.headers, body };
      lastErr = new HttpError(`GET ${redact(url)} → HTTP ${res.status}`, { status: res.status, url: redact(url) });
      if (res.status !== 429 && res.status < 500) throw lastErr;
    } catch (err) {
      lastErr = err instanceof HttpError ? err : new HttpError(`GET ${redact(url)} failed: ${err.name === 'AbortError' ? 'timed out' : err.message}`, { url: redact(url) });
      if (err instanceof HttpError && err.status && err.status !== 429 && err.status < 500) throw err;
    } finally {
      clearTimeout(timer);
    }
    if (attempt < retries) await sleep(1000 * 2 ** attempt);
  }
  throw lastErr;
}

export async function getJson(url, opts = {}) {
  const r = await get(url, opts);
  if (r.status === 404) return null;
  try {
    return JSON.parse(r.body.toString('utf8'));
  } catch {
    throw new HttpError(`GET ${redact(url)} returned invalid JSON`, { url: redact(url) });
  }
}

/** Never print API keys that might sit in a query string. */
export function redact(url) {
  return String(url).replace(/([?&](?:api_?key|key|token)=)[^&]+/gi, '$1[redacted]');
}
