// Accessibility and presentation checks (PLAN.md §5.11, §9; Front-end craft skill).
import AxeBuilder from '@axe-core/playwright';
import { test, expect, pagePaths, pageTypes, projectTheme } from './helpers.mjs';

const WCAG_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];

async function axe(page) {
  const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
  return results.violations.map((v) => `${v.id} (${v.impact}): ${v.help}\n      ${v.nodes.slice(0, 5).map((n) => n.target.join(' ')).join('\n      ')}`);
}

// Theme comes from the Playwright project (chromium-light, chromium-dark, mobile) via helpers' `test`.
for (const path of pagePaths()) {
  test(`axe WCAG 2.2 AA: ${path}`, async ({ page }, info) => {
    await page.goto(path, { waitUntil: 'networkidle' });
    await expect(page.locator('html'), 'the project theme is applied').toHaveAttribute('data-theme', projectTheme(info));
    expect(await axe(page)).toEqual([]);
  });
}

for (const path of pageTypes()) {
  test.describe(`page type ${path}`, () => {
    test('document basics: lang, one h1, unique title, description, landmarks, skip link', async ({ page }) => {
      await page.goto(path, { waitUntil: 'networkidle' });
      const info = await page.evaluate(() => ({
        lang: document.documentElement.lang,
        h1: document.querySelectorAll('h1').length,
        title: document.title,
        desc: document.querySelector('meta[name="description"]')?.content ?? '',
        main: document.querySelectorAll('main').length,
        header: !!document.querySelector('header'), footer: !!document.querySelector('footer'), nav: !!document.querySelector('nav'),
        skip: (() => { const a = document.querySelector('a[href^="#"]'); return a ? a.getAttribute('href') : null; })(),
        levels: [...document.querySelectorAll('h1,h2,h3,h4,h5,h6')].map((h) => Number(h.tagName[1])),
      }));
      expect(info.lang).toMatch(/^en/);
      expect(info.h1, 'exactly one <h1>').toBe(1);
      expect(info.title.length).toBeGreaterThan(5);
      expect(info.desc.length, 'meta description').toBeGreaterThan(20);
      expect(info.main).toBe(1);
      expect(info.header && info.footer && info.nav).toBe(true);
      expect(info.skip, 'first in-page link is a skip link').toBeTruthy();
      for (let i = 1; i < info.levels.length; i++) {
        expect(info.levels[i] - info.levels[i - 1], `heading levels skip at #${i}: ${info.levels.join(',')}`).toBeLessThanOrEqual(1);
      }
    });

    test('keyboard: skip link is first, focus is always visible', async ({ page }) => {
      await page.goto(path, { waitUntil: 'networkidle' });
      await page.keyboard.press('Tab');
      const first = await page.evaluate(() => ({ tag: document.activeElement?.localName, href: document.activeElement?.getAttribute('href') }));
      expect(first.tag).toBe('a');
      expect(first.href).toMatch(/^#/);
      // Tab through the page and check each focused element shows an outline or box-shadow.
      const invisible = [];
      for (let i = 0; i < 40; i++) {
        const f = await page.evaluate(() => {
          const el = document.activeElement;
          if (!el || el === document.body) return null;
          const s = getComputedStyle(el);
          const ring = (st) => (st.outlineStyle !== 'none' && parseFloat(st.outlineWidth) > 0) || (st.boxShadow && st.boxShadow !== 'none');
          // A CVE block draws its toggle's ring on the whole card (.block:has(.block__toggle:focus-visible)).
          const card = el.matches('.block__toggle') && el.matches(':focus-visible') ? el.closest('.block') : null;
          const visible = ring(s) || (card && ring(getComputedStyle(card)));
          return { visible, desc: `${el.localName}${el.id ? '#' + el.id : ''} "${(el.textContent || '').trim().slice(0, 30)}"` };
        });
        if (f && !f.visible) invisible.push(f.desc);
        await page.keyboard.press('Tab');
      }
      expect(invisible, 'focused elements with no visible focus style').toEqual([]);
    });

    test('no horizontal scroll at 320px', async ({ page }, info) => {
      test.skip(info.project.name === 'chromium-dark', 'layout check runs in light and mobile');
      await page.setViewportSize({ width: 320, height: 800 });
      await page.goto(path, { waitUntil: 'networkidle' });
      const over = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      expect(over).toBeLessThanOrEqual(0);
    });

    test('light by default whatever the system says; the toggle switches and persists', async ({ browser }, info) => {
      test.skip(info.project.name !== 'chromium-light', 'theme switching runs once');
      // A fresh context, so the project fixture's saved choice doesn't apply.
      const ctx = await browser.newContext({ colorScheme: 'dark' });
      const page = await ctx.newPage();
      const bg = () => page.evaluate(() => getComputedStyle(document.body).backgroundColor);
      await page.goto(path, { waitUntil: 'networkidle' });
      await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
      const light = await bg();
      await page.emulateMedia({ colorScheme: 'light' });
      expect(await bg(), 'the system scheme does not change the theme').toBe(light);
      const toggle = page.getByRole('button', { name: /theme|dark|light|mode/i }).first();
      await expect(toggle).toBeVisible();
      await expect(toggle).toHaveAttribute('aria-pressed', 'false');
      await toggle.click();
      await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
      await expect(toggle).toHaveAttribute('aria-pressed', 'true');
      const dark = await bg();
      expect(dark, 'toggle changes the theme').not.toBe(light);
      await page.reload({ waitUntil: 'networkidle' });
      expect(await bg(), 'theme choice persists').toBe(dark);
      await page.getByRole('button', { name: /theme|dark|light|mode/i }).first().click();
      expect(await bg(), 'and toggles back').toBe(light);
      await ctx.close();
    });

    test('reduced motion: nothing animates', async ({ page }) => {
      await page.emulateMedia({ reducedMotion: 'reduce' });
      await page.goto(path, { waitUntil: 'networkidle' });
      const moving = await page.evaluate(() => document.getAnimations()
        .filter((a) => a.playState === 'running')
        .map((a) => {
          const t = a.effect?.getTiming?.();
          const d = typeof t?.duration === 'number' ? t.duration : 0;
          return { d, iter: t?.iterations, name: a.animationName || a.transitionProperty || 'anim', el: a.effect?.target?.localName };
        })
        .filter((a) => a.d > 10 || a.iter === Infinity));
      expect(moving, 'running animations under prefers-reduced-motion: reduce').toEqual([]);
    });
  });
}

// Spacefast serves the root 404.html with status 404 for any unknown path; a direct request for
// /404.html gets 200, so that page must be noindex (PLAN.md §14, C4). serve.mjs emulates this.
test('unknown paths get the 404 page with status 404 and one h1', async ({ page }) => {
  for (const p of ['/does-not-exist/', '/cve/CVE-1999-0000/', '/learn/nope']) {
    const res = await page.goto(p);
    expect(res.status(), p).toBe(404);
    expect(await page.locator('h1').count(), `${p}: one h1`).toBe(1);
  }
  expect(await axe(page)).toEqual([]);
});

test('/404.html itself is noindex', async ({ page }) => {
  await page.goto('/404.html');
  await expect(page.locator('meta[name="robots"]')).toHaveAttribute('content', /noindex/);
});
