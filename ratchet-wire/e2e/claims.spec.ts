import { test, expect, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

/*
 * Research-note claims. Expected strings come from the cited source, not from
 * this lab's wording:
 *   - ID, authors and submission date: https://eprint.iacr.org/2026/3014
 *     (received 2026-11-24; authors Singh, Ginesin, Gancher, Parno).
 *   - "non-adaptive compromise": §1 "Limitations" of the paper.
 *   - session storage / out-of-order messages not verified, 18 existing
 *     functions: §6 "Integration Scope" and §7.2 of the paper.
 */
const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(here, '..', '..');
const EPRINT = 'https://eprint.iacr.org/2026/3014';
const PRIMITIVES = /(ML-KEM|X25519|AES|Kyber|HKDF|Ed25519|Double Ratchet|Signal|PQXDH|SPQR)/;
const BREAK_WORDS = /\b(broken|break|breaks|insecure)\b/i;

/** Removes the Owl note (its heading and everything after it in the section). */
const removeOwlNote = () => {
  const h = [...document.querySelectorAll('h4')].find(
    (e) => e.textContent?.trim() === 'What the Signal/Owl proof covers',
  );
  let n: Element | null = h ?? null;
  while (n) {
    const next: Element | null = n.nextElementSibling;
    n.remove();
    n = next;
  }
};

/**
 * Makes `innerText` engine-independent. `innerText` of a `<select>` is not
 * interoperable: Chromium includes every `<option>` label, Firefox and WebKit
 * include none. The baseline was taken in Chromium, so each select is replaced
 * by inline text listing its options in order, which is what Chromium already
 * reports. The option labels stay covered in every engine.
 */
const flattenSelects = () => {
  for (const sel of [...document.querySelectorAll('select')]) {
    const span = document.createElement('span');
    span.textContent = ` ${[...sel.options].map((o) => o.text).join(' ')} `;
    sel.replaceWith(span);
  }
};

/** Per-load random values (key digests, identity fingerprint) are masked. */
const normalise = (s: string) =>
  s
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/\b[0-9A-Fa-f]{8,}\b/g, '<hex>')
    .replace(/(?:\b[0-9A-F]{2}\b ){7}\b[0-9A-F]{2}\b/g, '<fingerprint>');

async function owlNoteText(page: Page) {
  const note = page.locator('#owl-note');
  await expect(note).toHaveCount(1);
  return (await note.innerText()).replace(/\s+/g, ' ');
}

test.describe('Owl / Signal research note (ePrint 2026/3014)', () => {
  test.beforeEach(async ({ page }) => {
    await page.goto('./');
  });

  test('(a) cites the source ID with the official ePrint link', async ({ page }) => {
    const text = await owlNoteText(page);
    expect(text).toContain('ePrint 2026/3014');
    expect(text).toContain('Singh, Ginesin, Gancher and Parno');
    expect(text).toContain('24 November 2026');
    const hrefs = await page.locator('#owl-note a').evaluateAll((as) =>
      as.map((a) => a.getAttribute('href')),
    );
    expect(hrefs).toContain(EPRINT);
    for (const h of hrefs) {
      expect(h).not.toMatch(/opencryptology|utm_/);
    }
  });

  test('(b) carries the date and classification label', async ({ page }) => {
    const text = await owlNoteText(page);
    expect(text).toContain('Research update (8 December 2026)');
    expect(text).toContain('Preprint · model-conditional');
  });

  test('(c) states the scope caveats the paper gives', async ({ page }) => {
    const text = await owlNoteText(page);
    expect(text).toContain('symbolic');
    expect(text).toContain('computational');
    expect(text).toContain('non-adaptive compromise');
    expect(text).toContain('session storage');
    expect(text).toContain('out-of-order');
    expect(text).toContain('18 existing functions');
    expect(text).toContain('Neither analysis verifies this browser demo');
  });

  test('(d) no break/insecure wording next to a standardized primitive', async ({ page }) => {
    const text = await owlNoteText(page);
    for (const sentence of text.split(/(?<=[.;:])\s+/)) {
      if (PRIMITIVES.test(sentence)) expect(sentence).not.toMatch(BREAK_WORDS);
    }
  });

  test('(e) lab outputs are unchanged apart from the note', async ({ page }) => {
    const baseline = JSON.parse(readFileSync(join(here, 'claims-baseline.json'), 'utf8'));
    await page.waitForTimeout(800);
    const references = JSON.parse(readFileSync(join(here, '..', 'src', 'reading.json'), 'utf8')) as {
      label: string; citation: string; doi: string | null; note: string;
      officialSource?: string; linkLabel?: string;
    }[];
    const reading = page.locator('#further-reading');
    await expect(reading).toBeVisible();
    expect(await reading.evaluate(el => el.closest('main, details, [hidden]'))).toBeNull();
    await expect(reading.locator('li')).toHaveCount(references.length);
    for (const [i, reference] of references.entries()) {
      const item = reading.locator('li').nth(i);
      const linkText = reference.doi ? `doi:${reference.doi}` : reference.linkLabel!;
      const href = reference.doi ? `https://doi.org/${reference.doi}` : reference.officialSource!;
      await expect(item.locator('a')).toHaveAttribute('href', href);
      await expect(item.locator('a')).toHaveText(linkText);
      expect((await item.innerText()).replace(/\s+/g, ' ').trim()).toBe(
        `${reference.label}. ${reference.citation} ${linkText}. ${reference.note}`.replace(/\s+/g, ' ').trim(),
      );
    }
    // Verify every added reference, then retain the original page-copy snapshot.
    await reading.evaluate(el => el.remove());
    // Related demos is generated from src/related.json like the reading list, so it is outside the snapshot too.
    await page.locator('.related-demos').evaluate(el => el.remove());
    // The shared page layout's own text is pinned here and then left out of the snapshot: the scripture
    // footer, which replaced the old footer (its related-demo links are now Related demos), and the
    // strip's two-digit exhibit numbers. The baseline is the pre-layout page with its old footer removed.
    const footer = page.locator('footer.scripture-footer');
    await expect(footer).toHaveCount(1);
    expect((await footer.innerText()).replace(/\s+/g, ' ').trim()).toBe(
      'So whether you eat or drink or whatever you do, do it all for the glory of God. — 1 Corinthians 10:31',
    );
    await expect(page.locator('.exhibit-strip-num')).toHaveText(['01', '02', '03', '04', '05', '06', '07', '08', '09']);
    await footer.evaluate(el => el.remove());
    await page.evaluate(() => document.querySelectorAll('.exhibit-strip-num').forEach((n) => n.remove()));
    // The Challenge (27 December 2026) has its own tests in challenge.spec.ts.
    await expect(page.locator('.challenge-callout')).toHaveCount(1);
    await page.evaluate(() => document.querySelectorAll('.challenge-callout, #tab-challenge, #challenge').forEach((n) => n.remove()));
    const raw = await page.evaluate(
      `(${removeOwlNote.toString()})(), (${flattenSelects.toString()})(), document.body.innerText`,
    );
    const all = await page.evaluate(`document.body.textContent`);
    const sha = (s: string) => createHash('sha256').update(normalise(s)).digest('hex');
    // Pin the revised scope sentence and compare all other text with the original snapshot.
    const current = 'The attacker loses access. Quantum computers exist today. Even a fault-tolerant machine can be too small or slow to break X25519. This scenario assumes the attacker lacks that practical capability, sometimes called Q-Day for X25519.';
    const previous = 'The attacker loses access and does not have a quantum computer that can solve X25519.';
    expect(String(all)).toContain(current);
    expect(sha(String(raw).replace(current, previous))).toBe(baseline.sha256);
    expect(sha(String(all).replace(current, previous))).toBe(baseline.textContentSha256);
  });
});

test('(f) README carries the same citation', () => {
  const readme = readFileSync(join(repoRoot, 'README.md'), 'utf8');
  expect(readme).toContain(`[Singh, Ginesin, Gancher and Parno, ePrint 2026/3014](${EPRINT})`);
  expect(readme).toContain('Preprint · model-conditional');
  expect(readme).toContain('non-adaptive compromise');
  expect(readme).toContain('Neither analysis verifies this browser demo');
  expect(readme).not.toMatch(/opencryptology\.org|utm_/);
});
