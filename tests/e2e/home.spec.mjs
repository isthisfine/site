// Home and CVE list (PLAN.md §5.2–5.3): sorting, search, filters. Design v2: one block per CVE.
import { test, expect, cveRecords, publishedJson, instrument, qaFindings, answerAll } from './helpers.mjs';

const records = cveRecords();
// Filtering re-appends only the matching blocks, so the list holds exactly the shown CVEs.
const rows = (page) => page.locator('#cve-list-app .blocks > article.block');
const rowIds = (page) => rows(page).evaluateAll((els) => (els[0]?.parentElement.hidden ? [] : els.map((e) => e.id)));

async function setFilter(page, label, value) {
  const control = page.getByLabel(label, { exact: true });
  const tag = await control.evaluate((el) => `${el.localName}:${el.type || ''}`);
  if (tag.startsWith('select')) await control.selectOption(value);
  else if (tag.endsWith('checkbox')) await (value ? control.check() : control.uncheck());
  else throw new Error(`unexpected control for ${label}: ${tag}`);
}

test.beforeEach(async ({ page }) => {
  await instrument(page);
  await page.goto('/', { waitUntil: 'networkidle' });
});
test.afterEach(async ({ page }) => {
  const qa = await qaFindings(page);
  expect(qa.csp).toEqual([]);
  expect(qa.htmlApis).toEqual([]);
});

test('home has the masthead, the dog-head mark and the list, loaded from /cves/index.json', async ({ page }) => {
  await expect(page.locator('h1')).toHaveCount(1);
  await expect(page.locator('h1')).toHaveClass(/masthead__title/);
  await expect(page.locator('header svg').first()).toBeVisible();
  await expect(rows(page)).toHaveCount(records.length);
  await expect(page.locator('#cve-count')).toHaveText(`${records.length} CVE${records.length === 1 ? '' : 's'}`);
});

test('the list comes from /cves/index.json, and a block body loads only when opened', async ({ page }) => {
  const got = [];
  page.on('request', (r) => got.push(new URL(r.url()).pathname));
  await page.reload({ waitUntil: 'networkidle' });
  expect(got).toContain('/cves/index.json');
  expect(got.filter((p) => /^\/cves\/CVE-.*\.json$/.test(p)), 'no per-CVE JSON before a block opens').toEqual([]);
  const r = records[0];
  await page.locator(`[id="${r.id}"] .block__toggle`).click();
  await expect(page.locator(`[id="${r.id}-check"]`)).toBeVisible();
  expect(got).toContain(`/cves/${r.id}.json`);
});

test('list is sorted by lastUpdatedAt, newest first', async ({ page }) => {
  const want = records
    .map((r) => ({ id: r.id, at: publishedJson(r.id).review.lastUpdatedAt }))
    .sort((a, b) => (a.at < b.at ? 1 : a.at > b.at ? -1 : 0))
    .map((x) => x.id);
  expect(await rowIds(page)).toEqual(want);
});

test('each block head shows the ID, trade name, title, official score and the site take', async ({ page }) => {
  for (const r of records) {
    const card = page.locator(`[id="${r.id}"]`);
    await expect(card).toHaveCount(1);
    await expect(card.locator('.block__id')).toHaveText(r.id);
    await expect(card.locator(`a.block__id[href$="/cve/${r.id}/"]`)).toHaveCount(1);
    if (r.tradeName) await expect(card.locator('.block__trade')).toHaveText(r.tradeName);
    await expect(card.locator('.block__name')).toHaveText(r.title);
    await expect(card.locator('.block__take')).toHaveText(r.assessment.takeaway);
    await expect(card.locator('.block__facts')).toContainText(`Official CVSS ${r.official.cvss.baseScore}`);
    if (r.kev.listed) await expect(card.locator('.block__facts')).toContainText('On CISA KEV');
    if (r.status === 'draft') await expect(card.locator('.status-tag')).toHaveText(/Draft, pending review/);
    // Collapsed by default; the toggle names the CVE.
    await expect(card.locator('.block__toggle')).toHaveAttribute('aria-expanded', 'false');
  }
});

test('the toggle opens and closes a block, and /#<ID> opens it on load', async ({ page }) => {
  const r = records.at(-1);
  const toggle = page.locator(`[id="${r.id}"] .block__toggle`);
  await toggle.click();
  await expect(toggle).toHaveAttribute('aria-expanded', 'true');
  await expect(page.locator(`[id="${r.id}-check"]`)).toBeVisible();
  await toggle.click();
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
  await expect(page.locator(`[id="${r.id}-check"]`)).toBeHidden();
  await page.goto(`/#${r.id}`, { waitUntil: 'networkidle' });
  await expect(page.locator(`[id="${r.id}"] .block__toggle`)).toHaveAttribute('aria-expanded', 'true');
  await expect(page.locator(`[id="${r.id}-check"]`)).toBeVisible();
});

test('filtering keeps open blocks and their answers', async ({ page }) => {
  const r = records.find((x) => x.testCases.length);
  await page.locator(`[id="${r.id}"] .block__toggle`).click();
  const tc = r.testCases[0];
  await answerAll(page, r, tc.answers, `${r.id}-`);
  await expect(page.locator(`[id="${r.id}-verdict"] [data-verdict]`)).toHaveAttribute('data-verdict', tc.expect);
  await page.getByLabel('Search', { exact: true }).fill('zzz-no-such-thing-qa');
  await expect(rows(page)).toHaveCount(0);
  await page.getByRole('button', { name: 'Clear filters' }).click();
  await expect(rows(page)).toHaveCount(records.length);
  await expect(page.locator(`[id="${r.id}"] .block__toggle`)).toHaveAttribute('aria-expanded', 'true');
  await expect(page.locator(`[id="${r.id}-verdict"] [data-verdict]`)).toHaveAttribute('data-verdict', tc.expect);
});

test('filters are kept in the address bar and restored on load', async ({ page }) => {
  const kev = records.filter((r) => r.kev.listed).map((r) => r.id).sort();
  await page.getByLabel('Actively exploited (KEV)', { exact: true }).check();
  await page.getByLabel('Search', { exact: true }).fill(records[0].id);
  expect(new URL(page.url()).searchParams.get('kev')).toBe('1');
  await page.reload({ waitUntil: 'networkidle' });
  await expect(page.getByLabel('Actively exploited (KEV)', { exact: true })).toBeChecked();
  await expect(page.getByLabel('Search', { exact: true })).toHaveValue(records[0].id);
  expect((await rowIds(page)).sort()).toEqual(kev.filter((id) => id === records[0].id));
});

const SEARCHES = [
  ...records.map((r) => [r.id, [r.id]]),
  ...records.filter((r) => r.tradeName).map((r) => [r.tradeName.toLowerCase(), [r.id]]),
  ...records.flatMap((r) => (r.aliases ?? []).map((a) => [a.toUpperCase(), [r.id]])),
  ...records.flatMap((r) => r.affected.map((a) => [a.product, records.filter((x) => x.affected.some((y) => y.product === a.product)).map((x) => x.id)])),
  // §5.3 also searches vendors.
  ...[...new Set(records.flatMap((r) => r.affected.map((a) => a.vendor)).filter(Boolean))].map((v) => [v.toLowerCase(), records.filter((x) => x.affected.some((y) => y.vendor === v)).map((x) => x.id)]),
];
for (const [q, want] of [...new Map(SEARCHES.map((x) => [x[0], x])).values()]) {
  test(`search "${q}"`, async ({ page }) => {
    await page.getByLabel('Search', { exact: true }).fill(q);
    const got = await rowIds(page);
    for (const id of want) expect(got, `${id} for "${q}"`).toContain(id);
  });
}

test('a search with no hits says so', async ({ page }) => {
  await page.getByLabel('Search', { exact: true }).fill('zzz-no-such-thing-qa');
  await expect(rows(page)).toHaveCount(0);
  await expect(page.getByText('No CVEs match these filters.')).toBeVisible();
  await expect(page.locator('#cve-count')).toHaveText(`0 of ${records.length} CVEs`);
  await page.getByRole('button', { name: 'Clear filters' }).click();
  await expect(rows(page)).toHaveCount(records.length);
  await expect(page.getByLabel('Search', { exact: true })).toHaveValue('');
});

test('"Actively exploited (KEV)" shows only KEV-listed CVEs', async ({ page }) => {
  await setFilter(page, 'Actively exploited (KEV)', true);
  const want = records.filter((r) => r.kev.listed).map((r) => r.id).sort();
  expect((await rowIds(page)).sort()).toEqual(want);
});

for (const [label, field] of [['Impact', 'impact'], ['Who can reach it', 'access'], ['Time to exploit', 'timeToExploit']]) {
  test(`filter "${label}" matches the data`, async ({ page }) => {
    const control = page.getByLabel(label, { exact: true });
    const tag = await control.evaluate((el) => el.localName);
    test.skip(tag !== 'select', `${label} is not a <select>; extend this test`);
    const values = await control.locator('option').evaluateAll((os) => os.map((o) => o.value).filter(Boolean));
    expect(values.length).toBeGreaterThan(0);
    for (const v of values) {
      await control.selectOption(v);
      const want = records.filter((r) => {
        const a = r.assessment;
        if (field === 'impact') return a.impact.includes(v);
        if (field === 'access') return a.access === v;
        return a.timeToExploit.bucket === v;
      }).map((r) => r.id).sort();
      expect((await rowIds(page)).sort(), `${label}=${v}`).toEqual(want);
    }
  });
}

test('Lame Name Score never changes list order or filters', async ({ page }) => {
  // The score is fun only (PLAN.md §5.9): there is no control for it on the list.
  const controls = page.locator('main form, main [role="search"], main .filters').first();
  await expect(controls.getByLabel(/lame|hype|trumpet/i)).toHaveCount(0);
  await expect(controls.getByRole('combobox', { name: /sort/i })).toHaveCount(0);
});
