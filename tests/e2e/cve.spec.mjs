// CVE page flows (PLAN.md §5.4, §4.4, §5.5, §9): every testCase reaches its verdict in the real UI,
// follow-ups appear and clear, glossary pop-ups, copy prompt, banners and no-JS fallback.
import { test, expect, cveRecords, publishedJson, instrument, qaFindings } from './helpers.mjs';
import { refVisible, refEvaluate, optionValues } from '../unit/oracle.mjs';

const UNKNOWN_LABEL = /^I don.t know$/;
const records = cveRecords();

const fieldset = (page, qid) => page.locator(`#question-${qid}`);
const verdict = (page) => page.locator('#verdict [data-verdict]');
const optionLabel = (q, value) => (value === 'unknown' ? UNKNOWN_LABEL : q.options.find((o) => o.value === value).label);

async function answer(page, record, qid, value) {
  const q = record.questions.find((x) => x.id === qid);
  const fs = fieldset(page, qid);
  await expect(fs, `${qid} visible before answering`).toBeVisible();
  const label = optionLabel(q, value);
  await fs.getByLabel(label, { exact: typeof label === 'string' }).check();
}

/** Answer in array order, so follow-ups are visible when we reach them (as a person would). */
async function answerAll(page, record, answers) {
  for (const q of record.questions) if (q.id in answers) await answer(page, record, q.id, answers[q.id]);
}

test.describe.configure({ mode: 'parallel' });

for (const record of records) {
  test.describe(record.id, () => {
    test.beforeEach(async ({ page }) => {
      await instrument(page);
      await page.goto(`/cve/${record.id}/`, { waitUntil: 'networkidle' });
    });

    test.afterEach(async ({ page }) => {
      const qa = await qaFindings(page);
      expect(qa.csp, 'CSP violations').toEqual([]);
      expect(qa.htmlApis, 'innerHTML-family APIs used').toEqual([]);
    });

    test('starts with basic questions shown, follow-ups hidden, and no verdict', async ({ page }) => {
      for (const q of record.questions) {
        if (q.showIf == null) await expect(fieldset(page, q.id)).toBeVisible();
        else await expect(fieldset(page, q.id)).toBeHidden();
      }
      await expect(verdict(page)).toHaveAttribute('data-verdict', 'pending');
    });

    test('every question offers "I don\'t know" unless allowUnknown is false', async ({ page }) => {
      for (const q of record.questions.filter((x) => x.showIf == null)) {
        const n = await fieldset(page, q.id).getByLabel(UNKNOWN_LABEL).count();
        expect(n, q.id).toBe(q.allowUnknown === false ? 0 : 1);
      }
    });

    record.testCases.forEach((tc, i) => {
      test(`testCases[${i}] reaches "${tc.expect}"`, async ({ page }) => {
        await answerAll(page, record, tc.answers);
        await expect(verdict(page)).toHaveAttribute('data-verdict', tc.expect);
        // The live status announces the verdict.
        await expect(page.locator('#check [aria-live="polite"]')).toContainText(/Verdict/i);
        if (tc.expect === 'not-enough-info') {
          // Lists each "I don't know" question, in question order; no list when none were unknown.
          const unknown = refVisible(record.questions, tc.answers).visible.filter((id) => tc.answers[id] === 'unknown');
          for (const id of unknown) await expect(page.locator(`#verdict [data-verdict="not-enough-info"] a[href="#question-${id}"]`), `lists ${id} as missing`).toHaveCount(1);
          const listed = await page.locator('#verdict [data-verdict="not-enough-info"] a[href^="#question-"]').evaluateAll((as) => as.map((a) => a.getAttribute('href').slice('#question-'.length)));
          expect(listed, 'exactly the unknown questions, in question order').toEqual(unknown);
        }
        if (tc.expect === 'remediate') {
          const rule = refEvaluate(record, tc.answers).rule;
          expect(rule.actions.length).toBeGreaterThan(0);
          await expect(page.locator('#verdict [data-verdict="remediate"] li').first()).toBeVisible();
        }
      });
    });

    test('verdict stays pending until every visible question is answered', async ({ page }) => {
      const tc = record.testCases.find((t) => Object.keys(t.answers).length > 1) ?? record.testCases[0];
      const ids = record.questions.map((q) => q.id).filter((id) => id in tc.answers);
      const partial = Object.fromEntries(ids.slice(0, -1).map((id) => [id, tc.answers[id]]));
      await answerAll(page, record, partial);
      const ref = refEvaluate(record, partial);
      if (!ref.complete) await expect(verdict(page)).toHaveAttribute('data-verdict', 'pending');
    });

    test('follow-ups appear when unlocked, hide when the gate changes, and come back cleared', async ({ page }) => {
      let checked = 0;
      for (const fu of record.questions.filter((q) => q.showIf != null)) {
        const tc = record.testCases.find((t) => fu.id in t.answers);
        if (!tc) continue;
        await page.reload({ waitUntil: 'networkidle' });
        const before = record.questions.slice(0, record.questions.indexOf(fu));
        const gateAnswers = Object.fromEntries(before.filter((q) => q.id in tc.answers).map((q) => [q.id, tc.answers[q.id]]));
        await answerAll(page, record, gateAnswers);
        await expect(fieldset(page, fu.id)).toBeVisible();
        await answer(page, record, fu.id, tc.answers[fu.id]);
        // Find a gate change that hides it, per the oracle.
        let flipped = null;
        for (const g of before.filter((q) => q.id in gateAnswers && q.showIf == null)) {
          for (const v of optionValues(g)) {
            if (v === gateAnswers[g.id]) continue;
            if (!refVisible(record.questions, { ...gateAnswers, [g.id]: v }).visible.includes(fu.id)) { flipped = [g, v]; break; }
          }
          if (flipped) break;
        }
        if (!flipped) continue;
        const [g, v] = flipped;
        await answer(page, record, g.id, v);
        await expect(fieldset(page, fu.id)).toBeHidden();
        await answer(page, record, g.id, gateAnswers[g.id]);
        // Flipping g also hid (and cleared) any follow-ups between g and fu, so answer those again in order.
        for (const q of before) {
          if (q.id === g.id || !(q.id in gateAnswers)) continue;
          if ((await fieldset(page, q.id).locator('input:checked').count()) === 0) await answer(page, record, q.id, gateAnswers[q.id]);
        }
        await expect(fieldset(page, fu.id)).toBeVisible();
        await expect(fieldset(page, fu.id).locator('input:checked'), `${fu.id} answer was cleared`).toHaveCount(0);
        checked++;
      }
      test.skip(checked === 0, 'no follow-up with a hiding gate in this record');
    });

    test('"Clear my answers" resets the questionnaire', async ({ page }) => {
      await answerAll(page, record, record.testCases[0].answers);
      await page.getByRole('button', { name: 'Clear my answers' }).click();
      await expect(page.locator('#check input:checked')).toHaveCount(0);
      await expect(verdict(page)).toHaveAttribute('data-verdict', 'pending');
    });

    test('radios work from the keyboard', async ({ page }) => {
      const q = record.questions.find((x) => x.showIf == null);
      await fieldset(page, q.id).locator('input').first().focus();
      await page.keyboard.press('Space');
      await expect(fieldset(page, q.id).locator('input:checked')).toHaveCount(1);
      await page.keyboard.press('ArrowDown');
      await expect(fieldset(page, q.id).locator('input:checked')).toHaveCount(1);
    });

    test('glossary pop-up: opens by keyboard, Esc closes it and returns focus', async ({ page }) => {
      const term = page.locator('button.term[aria-expanded]').first();
      test.skip((await term.count()) === 0, 'no glossary terms on this page');
      await term.focus();
      await page.keyboard.press('Enter');
      await expect(term).toHaveAttribute('aria-expanded', 'true');
      const popId = await term.getAttribute('aria-controls');
      const pop = page.locator(`#${popId}`);
      await expect(pop).toBeVisible();
      await expect(pop).toHaveAttribute('role', 'dialog');
      await expect(pop).toHaveAccessibleName(/.+/);
      await page.keyboard.press('Escape');
      await expect(pop).toBeHidden();
      await expect(term).toHaveAttribute('aria-expanded', 'false');
      await expect(term).toBeFocused();
    });

    test('glossary: each term auto-links at most once per section', async ({ page }) => {
      const dupes = await page.evaluate(() => {
        const out = [];
        for (const s of document.querySelectorAll('main section')) {
          const ids = [...s.querySelectorAll(':scope button.term[data-term]')].filter((b) => !b.closest('section section') || b.closest('section') === s).map((b) => b.dataset.term);
          const seen = new Set();
          for (const id of ids) { if (seen.has(id)) out.push(`${s.id || s.className}: ${id}`); seen.add(id); }
        }
        return out;
      });
      expect(dupes).toEqual([]);
      expect(await page.locator('code button.term, a button.term, button.term button.term').count(), 'terms inside code/links').toBe(0);
    });

    test('copy prompt copies the published agent prompt', async ({ page }) => {
      const want = publishedJson(record.id).agentPrompt.text;
      await page.evaluate(() => {
        window.__copied = null;
        const orig = navigator.clipboard?.writeText?.bind(navigator.clipboard);
        navigator.clipboard.writeText = async (t) => { window.__copied = t; return orig ? orig(t).catch(() => {}) : undefined; };
      });
      // Design v2: the prompt is always shown, next to the verdict.
      await expect(page.locator('#prompt')).toBeVisible();
      await expect(page.locator('#prompt')).toHaveValue(want);
      await page.getByRole('button', { name: 'Copy prompt' }).click();
      await expect.poll(() => page.evaluate(() => window.__copied)).toBe(want);
      expect(want).not.toMatch(/lame name|roast|trumpet/i);
    });

    test('copy prompt falls back to selecting the text when the clipboard is blocked', async ({ page }) => {
      await page.evaluate(() => { navigator.clipboard.writeText = () => Promise.reject(new DOMException('blocked', 'NotAllowedError')); });
      await page.getByRole('button', { name: 'Copy prompt' }).click();
      await expect(page.getByText(/Selected\. Press Ctrl\+C/)).toBeVisible();
      const selected = await page.evaluate(() => String(window.getSelection()));
      expect(selected.replace(/\s+/g, ' ').trim()).toBe(publishedJson(record.id).agentPrompt.text.replace(/\s+/g, ' ').trim());
    });

    test('draft banner, noindex, review summary and history', async ({ page }) => {
      if (record.status === 'draft') {
        await expect(page.locator('.banner--draft')).toBeVisible();
        await expect(page.getByText(/Pending human review/i).first()).toBeVisible();
        await expect(page.locator('.block__head .status-tag')).toHaveText(/Draft, pending review/);
        await expect(page.locator('meta[name="robots"]')).toHaveAttribute('content', /noindex/);
      }
      // History is a collapsed fold, newest first.
      const summary = page.locator('details#history > summary');
      await expect(summary).toContainText('Review history');
      await expect(page.locator('details#history')).not.toHaveAttribute('open', '');
      await summary.click();
      await expect(page.locator('#history ol.history > li').first()).toBeVisible();
      const times = await page.locator('#history ol.history > li time').evaluateAll((els) => els.map((e) => e.getAttribute('datetime')));
      expect(times.length).toBe(record.history.length);
      expect([...times]).toEqual([...times].sort().reverse());
      // AI involvement is credited.
      if (record.history.some((h) => h.aiSuggested)) await expect(page.getByText(/AI/).first()).toBeVisible();
    });

    // All starting records are drafts, so rewrite the served JSON to exercise the published states (schema/README.md §5.1).
    for (const [label, review, expected] of [
      ['never reviewed', { lastReviewedAt: null }, /No person has reviewed this yet\./],
      ['reviewed 200 days ago', { lastReviewedAt: new Date(Date.now() - 200 * 864e5).toISOString().slice(0, 10), staleAfterDays: 90 }, /Last reviewed 2\d\d days ago\./],
      ['reviewed recently', { lastReviewedAt: new Date(Date.now() - 2 * 864e5).toISOString().slice(0, 10), staleAfterDays: 90 }, null],
    ]) {
      test(`published and ${label}: stale notice ${expected ? 'shown' : 'absent'}`, async ({ page }) => {
        const pub = publishedJson(record.id);
        await page.route(`**/cves/${record.id}.json`, (route) => route.fulfill({
          contentType: 'application/json',
          body: JSON.stringify({ ...pub, status: 'published', review: { ...pub.review, ...review } }),
        }));
        await page.reload({ waitUntil: 'networkidle' });
        const banner = page.locator('.banner--stale');
        if (!expected) return expect(banner).toHaveCount(0);
        await expect(banner).toBeVisible();
        await expect(banner).toContainText(expected);
        await expect(banner).toContainText('Check the vendor advisory');
        await expect(page.getByText(/Pending human review/i)).toHaveCount(0);
      });
    }

    test('headline vs reality shows the official score and vector, with citations', async ({ page }) => {
      await expect(page.getByText(String(record.official.cvss.baseScore)).first()).toBeVisible();
      await expect(page.getByText(record.official.cvss.vector).first()).toBeVisible();
      const cites = page.locator('a.cite[href^="#ref-"]');
      expect(await cites.count()).toBeGreaterThan(0);
      // Every citation points at a reference that exists on the page.
      for (const href of await cites.evaluateAll((as) => [...new Set(as.map((a) => a.getAttribute('href')))])) {
        await expect(page.locator(href), `${href} target`).toHaveCount(1);
      }
    });

    test('references open externally and safely', async ({ page }) => {
      for (const r of record.references) {
        const a = page.locator(`a[href="${r.url}"]`).first();
        await expect(a, r.id).toHaveAttribute('target', '_blank');
        await expect(a, r.id).toHaveAttribute('rel', /noopener/);
        await expect(a, r.id).toHaveAttribute('rel', /noreferrer/);
      }
    });

    test('Lame Name box only with fun, labelled "just for fun", and kept out of the prompt', async ({ page }) => {
      // Design v2: the box is the Lame Name fold, rendered only with both a trade name and `fun`.
      const fold = page.locator('details#lame-name');
      const box = page.getByText('Just for fun: this has no effect on your risk.');
      if (!(record.fun && record.tradeName)) {
        await expect(fold).toHaveCount(0);
        await expect(box).toHaveCount(0);
      } else {
        await fold.locator(':scope > summary').click();
        await expect(box).toBeVisible();
      }
    });

    test('with a Lame Name Score: hype chip, fold labelled "just for fun", prompt unchanged', async ({ page }) => {
      test.skip(!record.tradeName, 'the Lame Name box needs a trade name');
      const pub = publishedJson(record.id);
      const fun = { lameNameScore: 4, roast: 'QA roast: a name with more marketing than code.' };
      await page.route(`**/cves/${record.id}.json`, (route) => route.fulfill({ contentType: 'application/json', body: JSON.stringify({ ...pub, fun }) }));
      await page.reload({ waitUntil: 'networkidle' });
      await expect(page.locator('.block__head .hype')).toContainText('4/5');
      await expect(page.locator('.block__head .hype .vh')).toHaveText(/just for fun, no effect on your risk/i);
      const fold = page.locator('details#lame-name');
      await expect(fold).toHaveCount(1);
      await fold.locator(':scope > summary').click();
      await expect(page.getByText('Just for fun: this has no effect on your risk.')).toBeVisible();
      await expect(fold).toContainText(fun.roast);
      // The score never reaches the agent prompt or the verdict.
      await expect(page.locator('#prompt')).toHaveValue(pub.agentPrompt.text);
      await expect(page.locator('#prompt')).not.toHaveValue(/roast|lame name|hype/i);
    });

    test('per-CVE Atom feed is linked', async ({ page }) => {
      await expect(page.locator(`a[href$="/cves/${record.id}.xml"]`).first()).toBeVisible();
      await expect(page.locator(`link[rel="alternate"][type="application/atom+xml"]`).first()).toHaveCount(1);
    });
  });

  test(`${record.id}: without JavaScript the stub still says what this is`, async ({ browser }) => {
    const ctx = await browser.newContext({ javaScriptEnabled: false });
    const page = await ctx.newPage();
    await page.goto(`/cve/${record.id}/`);
    await expect(page).toHaveTitle(new RegExp(record.id));
    // Text matchers skip <noscript>, so read what actually renders with JS off.
    await expect(page.locator('main h1')).toContainText(record.id);
    const text = await page.locator('main').evaluate((m) => m.innerText);
    expect(text.length, 'the no-JS page has a real summary').toBeGreaterThan(100);
    await ctx.close();
  });
}
