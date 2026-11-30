// Design v2 CVE block (PLAN.md §5.3–5.4, V5): axe in every verdict state, the four verdicts, the slim
// verdict bar (shows only over the empty stretch of the right column, never covers anything, never
// leaves focus under it or drops it), the "Skip to the questions" link, and answers on the home page
// staying in the browser. Reduced motion throughout, so nothing is caught mid-fade.
import AxeBuilder from '@axe-core/playwright';
import { test, expect, cveRecords, verdictPaths, answerAll, instrument, qaFindings } from './helpers.mjs';

test.use({ reducedMotion: 'reduce' });

const TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'];
const records = cveRecords();
const PATHS = verdictPaths();
const VERDICTS = ['fine', 'remediate', 'likely-affected', 'not-enough-info'];

async function axe(page) {
  const r = await new AxeBuilder({ page }).withTags(TAGS).analyze();
  return r.violations.map((v) => `${v.id}: ${v.nodes.slice(0, 4).map((n) => n.target.join(' ')).join(' | ')}`);
}
const openFolds = (page) => page.evaluate(() => document.querySelectorAll('main details').forEach((d) => { d.open = true; }));
const frames = (page) => page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));
/** After a scroll or focus move: wait for the bar's class update (rAF) and its 0.01ms reduced-motion transition. */
async function settle(page) {
  await frames(page);
  await page.waitForFunction(() => [...document.querySelectorAll('.verdict-bar')].every((b) => b.classList.contains('is-shown') === (getComputedStyle(b).visibility === 'visible')));
}
const twoColumns = (page) => page.evaluate(() => {
  const a = document.querySelector('.block__aside'), l = document.querySelector('.block__lead');
  return !!a && !!l && a.getBoundingClientRect().left >= l.getBoundingClientRect().right;
});

/** Content the bar covers in its column (text and controls, not empty padding): [] means nothing. */
const underBar = (page) => page.evaluate(() => [...document.querySelectorAll('.verdict-bar.is-shown')].flatMap((bar) => {
  const b = bar.getBoundingClientRect();
  const content = [...bar.closest('.block__aside').querySelectorAll('*')].filter((c) => !bar.contains(c)
    && (c.matches('a, button, input, textarea, select, summary, img, svg') || (!c.children.length && c.textContent.trim())));
  return content.filter((c) => {
    const r = c.getBoundingClientRect();
    return r.height && Math.min(r.bottom, b.bottom) - Math.max(r.top, b.top) > 0.5 && Math.min(r.right, b.right) - Math.max(r.left, b.left) > 0.5;
  }).map((c) => `${bar.closest('.block').id || 'block'}: ${c.localName}.${c.className} "${(c.textContent || '').trim().slice(0, 30)}"`);
}));

/** OpenSSH-style setup: a record whose follow-ups make the interview long enough for the bar to pin. */
async function longInterview(page, record) {
  // Answer every testCase question that is visible, preferring the case that shows the most questions.
  const tc = [...record.testCases].sort((a, b) => Object.keys(b.answers).length - Object.keys(a.answers).length)[0];
  const first = record.questions.find((q) => q.showIf != null && q.id in tc.answers);
  const gate = Object.fromEntries(record.questions.slice(0, first ? record.questions.indexOf(first) : 1).filter((q) => q.id in tc.answers).map((q) => [q.id, tc.answers[q.id]]));
  await answerAll(page, record, gate);
  await openFolds(page);
}

test.describe('verdict states', () => {
  for (const v of VERDICTS) {
    test(`"${v}": verdict box, block, bar and axe agree`, async ({ page }) => {
      test.skip(!PATHS[v], `no testCase reaches ${v}`);
      const { record, answers } = PATHS[v];
      await instrument(page);
      await page.goto(`/cve/${record.id}/`, { waitUntil: 'networkidle' });
      await expect(page.locator('.verdict-bar')).toHaveAttribute('data-status', 'pending');
      await expect(page.locator('.verdict-bar__label')).toHaveText('No verdict yet');
      await answerAll(page, record, answers);
      await expect(page.locator('#verdict [data-verdict]')).toHaveAttribute('data-verdict', v);
      await expect(page.locator('article.block')).toHaveAttribute('data-verdict', v);
      await expect(page.locator('.verdict-bar')).toHaveAttribute('data-status', v);
      await expect(page.locator('.verdict-bar__label')).toHaveText(/^Verdict: .+/);
      await openFolds(page);
      expect(await axe(page), `axe, ${record.id} ${v}`).toEqual([]);
      const qa = await qaFindings(page);
      expect(qa.csp).toEqual([]);
      expect(qa.htmlApis).toEqual([]);
    });

    test(`"${v}" in a home-page block (prefixed ids)`, async ({ page }) => {
      test.skip(!PATHS[v], `no testCase reaches ${v}`);
      const { record, answers } = PATHS[v];
      await page.goto('/', { waitUntil: 'networkidle' });
      await page.locator(`[id="${record.id}"] .block__toggle`).click();
      await answerAll(page, record, answers, `${record.id}-`);
      await expect(page.locator(`[id="${record.id}-verdict"] [data-verdict]`)).toHaveAttribute('data-verdict', v);
      await expect(page.locator(`[id="${record.id}"] .verdict-bar`)).toHaveAttribute('data-status', v);
    });
  }

  test('axe on the home page with every block and fold open', async ({ page }) => {
    await page.goto('/', { waitUntil: 'networkidle' });
    const closed = page.locator('.block__toggle[aria-expanded="false"]');
    while (await closed.count()) await closed.first().click();
    for (const r of records) await expect(page.locator(`[id="${r.id}-check"]`)).toBeVisible();
    await openFolds(page);
    expect(await axe(page)).toEqual([]);
  });
});

test.describe('slim verdict bar', () => {
  // Step-by-step scroll sweeps and keyboard walks over every record take 30-40s on a busy machine.
  test.describe.configure({ timeout: 90_000 });
  for (const record of records) {
    test(`${record.id}: shows only over empty space while the interview is on screen; no layout shift`, async ({ page }) => {
      await page.addInitScript(() => {
        window.__shifts = [];
        new PerformanceObserver((l) => { for (const e of l.getEntries()) if (!e.hadRecentInput) window.__shifts.push(e.value); }).observe({ type: 'layout-shift', buffered: true });
      });
      await page.goto(`/cve/${record.id}/`, { waitUntil: 'networkidle' });
      await longInterview(page, record);
      const wide = await twoColumns(page);
      await page.waitForTimeout(600);   // let input-driven shifts age out
      await page.evaluate(() => { window.scrollTo(0, 0); window.__shifts = []; });
      const H = await page.evaluate(() => document.documentElement.scrollHeight);
      const covered = new Set(); const wrong = []; let shown = 0;
      for (let y = 0; y <= H; y += 40) {
        await page.evaluate((y) => window.scrollTo(0, y), y);
        await settle(page);
        const s = await page.evaluate(() => {
          const bar = document.querySelector('.verdict-bar'); if (!bar) return null;
          const iv = document.querySelector('#check').getBoundingClientRect();
          const full = document.querySelector('#verdict').getBoundingClientRect();
          return { shown: bar.classList.contains('is-shown') && getComputedStyle(bar).visibility === 'visible', ivOn: iv.bottom > 0 && iv.top < innerHeight, fullOn: full.bottom > 0 && full.top < innerHeight };
        });
        if (!s) break;
        if (s.shown) {
          shown++;
          if (!wide) wrong.push(`${y}: shown in one column`);
          if (!s.ivOn) wrong.push(`${y}: shown with the interview off screen`);
          if (s.fullOn) wrong.push(`${y}: shown while the full verdict is on screen`);
          for (const c of await underBar(page)) covered.add(c);
        }
      }
      expect(wrong).toEqual([]);
      expect([...covered], 'aside content under the bar').toEqual([]);
      expect(await page.evaluate(() => window.__shifts.reduce((a, v) => a + v, 0)), 'layout shift while scrolling').toBe(0);
      if (!wide) expect(shown, 'never in one column').toBe(0);
    });
  }

  test('focus walks: never under the bar, never lost, never on a hidden bar link', async ({ page }) => {
    for (const record of records) {
      await page.goto(`/cve/${record.id}/`, { waitUntil: 'networkidle' });
      await longInterview(page, record);
      for (const dir of ['Tab', 'Shift+Tab']) {
        await page.locator('.block__toggle').focus();
        if (dir === 'Shift+Tab') {
          // Start from the last focusable in the block and walk back to the toggle.
          await page.evaluate(() => { const f = [...document.querySelectorAll('article.block :is(a[href], button, input, textarea, summary)')].filter((e) => e.getClientRects().length && getComputedStyle(e).visibility !== 'hidden'); f.at(-1).focus(); });
        }
        const bad = [];
        for (let i = 0; i < 400; i++) {
          await page.keyboard.press(dir);
          await settle(page);
          const r = await page.evaluate(() => {
            const a = document.activeElement;
            if (a === document.body || !a) return { lost: true };
            if (!a.closest('article.block')) return { out: true };
            const ar = a.getBoundingClientRect();
            const bar = document.querySelector('.verdict-bar');
            const shown = bar?.classList.contains('is-shown');
            if (bar?.contains(a)) return { onBar: true, hidden: !shown || getComputedStyle(bar).visibility !== 'visible' };
            let hit = false;
            if (shown) { const b = bar.getBoundingClientRect(); hit = Math.min(ar.bottom, b.bottom) - Math.max(ar.top, b.top) > 0 && Math.min(ar.right, b.right) - Math.max(ar.left, b.left) > 0; }
            const what = `${a.localName}.${a.className} "${(a.textContent || a.value || '').trim().slice(0, 25)}"`;
            return { hit: hit && what, offscreen: (ar.bottom <= 0 || ar.top >= innerHeight) && what, toggle: a.matches('.block__toggle') };
          });
          if (r.lost) { bad.push(`${dir} #${i}: focus lost to <body>`); break; }
          if (r.out || (r.toggle && i > 0)) break;
          if (r.onBar && r.hidden) bad.push(`${dir} #${i}: focus on a hidden bar link`);
          if (r.hit) bad.push(`${dir} #${i}: under the bar: ${r.hit}`);
          if (r.offscreen) bad.push(`${dir} #${i}: off screen: ${r.offscreen}`);
        }
        expect(bad, `${record.id} ${dir}`).toEqual([]);
      }
    }
  });

  test('Tab or Shift+Tab onto the bar link: focus stays on a visible bar that covers nothing; Enter goes to the full verdict', async ({ page }) => {
    let exercised = 0;
    for (const record of records) {
      await page.goto(`/cve/${record.id}/`, { waitUntil: 'networkidle' });
      if (!(await twoColumns(page))) continue;
      await longInterview(page, record);
      const H = await page.evaluate(() => document.documentElement.scrollHeight);
      const ys = [];
      for (let y = 0; y <= H; y += 20) {
        await page.evaluate((y) => window.scrollTo(0, y), y); await frames(page);
        if (await page.locator('.verdict-bar.is-shown').count()) ys.push(y);
      }
      // The edges of the shown range are where a scroll-on-focus could hide the bar (R4-1). Reach the
      // link from both neighbours, as a keyboard user would.
      for (const y of [...new Set([ys[0], ys[1], ys.at(-2), ys.at(-1)].filter((v) => v !== undefined))]) {
        for (const dir of ['Tab', 'Shift+Tab']) {
          await page.evaluate((y) => window.scrollTo(0, y), y); await settle(page);
          await page.evaluate((dir) => {
            const all = [...document.querySelectorAll('article.block :is(a[href], button, input, textarea, summary)')].filter((e) => e.closest('.verdict-bar') || (e.getClientRects().length && getComputedStyle(e).visibility !== 'hidden'));
            const link = document.querySelector('.verdict-bar a');
            all[all.indexOf(link) + (dir === 'Tab' ? -1 : 1)].focus({ preventScroll: true });
          }, dir);
          // A person's focus sits there for a while before the next key; a key in the same frame races the page.
          await page.waitForTimeout(250);
          await page.keyboard.press(dir); await settle(page);
          const st = await page.evaluate(() => {
            const a = document.activeElement, bar = document.querySelector('.verdict-bar');
            return { onLink: a === bar.querySelector('a') || `${a.localName}.${a.className} "${a.textContent.trim().slice(0, 30)}"`, shown: bar.classList.contains('is-shown'), visible: getComputedStyle(bar).visibility === 'visible' };
          });
          expect(st, `${record.id} ${dir} at y=${y}`).toEqual({ onLink: true, shown: true, visible: true });
          expect(await underBar(page), `${record.id} ${dir} at y=${y}: content under the bar while its link has focus`).toEqual([]);
          exercised++;
        }
      }
      if (ys.length) {
        await page.locator('.verdict-bar a').focus();
        await page.keyboard.press('Enter');
        await expect(page.locator('#verdict')).toBeFocused();
        await expect(page.locator('#verdict')).toBeInViewport();
        await expect(page.locator('#verdict')).toHaveAttribute('tabindex', '-1');
        expect(await page.locator('.verdict-bar a').evaluate((a) => a.getAttribute('href'))).toBe('#verdict');
      }
    }
    test.skip(exercised === 0, 'the bar never pins at this viewport (one column, or no long interview)');
  });

  test('the bar link has a unique, plain name', async ({ page }) => {
    await page.goto('/', { waitUntil: 'networkidle' });
    const closed = page.locator('.block__toggle[aria-expanded="false"]');
    while (await closed.count()) await closed.first().click();
    for (const r of records) {
      const link = page.locator(`[id="${r.id}"] .verdict-bar a`);
      await expect(link).toHaveAttribute('href', `#${r.id}-verdict`);
      expect(await link.evaluate((a) => a.querySelector('[aria-hidden="true"]')?.textContent.trim())).toBe('↑');
      // Hidden bars are out of the accessibility tree; read the name the bar will have when shown.
      await link.evaluate((a) => a.closest('.verdict-bar').classList.add('is-shown'));
      await expect(link).toHaveAccessibleName(`Full verdict for ${r.id}`);
    }
  });
});

test.describe('"Skip to the questions"', () => {
  for (const where of ['cve', 'home']) {
    test(`${where}: first stop after the toggle, shown on focus without shifting, lands on the questions`, async ({ page }) => {
      const record = records[0];
      const P = where === 'home' ? `${record.id}-` : '';
      if (where === 'home') {
        await page.goto('/', { waitUntil: 'networkidle' });
        await page.locator(`[id="${record.id}"] .block__toggle`).click();
      } else await page.goto(`/cve/${record.id}/`, { waitUntil: 'networkidle' });
      const block = where === 'home' ? page.locator(`[id="${record.id}"]`) : page.locator('article.block');
      const toggle = block.locator('.block__toggle');
      await expect(toggle).toHaveAttribute('aria-expanded', 'true');
      const jump = block.locator('a.jump');
      await expect(jump).toHaveText('Skip to the questions');
      await expect(jump).toHaveAttribute('href', `#${P}check-title`);
      const box = await jump.boundingBox();
      expect(box.width * box.height, 'hidden until focused').toBeLessThanOrEqual(1);
      const lead = block.locator('.block__lead > :not(.jump)').first();
      const before = await lead.evaluate((e) => e.getBoundingClientRect().top + scrollY);
      // The first Tab stop past the block head (the ID link on the home page) is the skip link.
      await toggle.focus();
      for (let i = 0; i < 10; i++) {
        await page.keyboard.press('Tab');
        if (!(await page.evaluate(() => !!document.activeElement.closest('.block__head')))) break;
      }
      await expect(jump).toBeFocused();
      const shown = await jump.boundingBox();
      expect(shown.height, 'visible when focused').toBeGreaterThanOrEqual(24);
      expect(await lead.evaluate((e) => e.getBoundingClientRect().top + scrollY), 'no layout shift').toBe(before);
      await page.keyboard.press('Enter');
      await expect(page.locator(`[id="${P}check-title"]`)).toBeFocused();
      await page.keyboard.press('Tab');
      await expect(page.locator(`[id="${P}check"] input[type="radio"]`).first()).toBeFocused();
    });
  }
});

test.describe('home-page answers stay in the browser', () => {
  test('answering in every block sends nothing and stores nothing', async ({ page, baseURL }) => {
    const origin = new URL(baseURL).origin;
    await page.goto('/', { waitUntil: 'networkidle' });
    const closed = page.locator('.block__toggle[aria-expanded="false"]');
    while (await closed.count()) await closed.first().click();
    await page.waitForLoadState('networkidle');
    const url = page.url();
    const after = [];
    page.on('request', (r) => after.push(r));
    for (const r of records) await answerAll(page, r, r.testCases[0].answers, `${r.id}-`);
    await page.waitForTimeout(300);
    const qids = records.flatMap((r) => r.questions.map((q) => q.id));
    for (const req of after) {
      expect(new URL(req.url()).origin, 'request after answering').toBe(origin);
      expect(req.method()).toBe('GET');
      expect(req.postData()).toBeNull();
      for (const id of qids) expect(req.url(), `answer id ${id} in a URL`).not.toContain(id);
    }
    expect(page.url(), 'answers never change the address').toBe(url);
    const state = await page.evaluate(() => ({ cookie: document.cookie, local: Object.keys(localStorage), session: Object.keys(sessionStorage) }));
    expect(state.cookie).toBe('');
    expect(state.local.filter((k) => k !== 'itf-theme')).toEqual([]);
    expect(state.session).toEqual([]);
  });
});
