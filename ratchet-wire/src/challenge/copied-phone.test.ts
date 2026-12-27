import { describe, expect, it } from 'vitest';

import fixture from '../../python/fixtures/histories.json';
import { LEAST, MESSAGES, createCopiedPhoneGame, drawHistory, readHistory, replay, type Step } from './copied-phone';

/** Conversations with answers worked out by hand. The Python kit reproduces the same file. */
const histories = fixture.histories as { why: string; history: Step[]; readable: boolean[] }[];

interface Info { messages: string[]; history: { event: string; by?: string; phone?: string; message?: string }[] }

/** A student's program, written again here from the rules of the game: number the chains. */
function follow(info: Info, chainsMore = 1): boolean[] {
  const sends: Record<string, number> = { Alice: 1, Bob: 0 };
  const knows: Record<string, number> = { Alice: 0, Bob: 0 };
  const place = new Map<string, { by: string; chain: number }>();
  const used = new Set<string>();
  let copy: { phone: string; sends: number; knows: number; used: Set<string> } | undefined;
  for (const step of info.history) {
    if (step.event === 'send') {
      place.set(step.message!, { by: step.by!, chain: sends[step.by!]! });
      if (!copy) used.add(`${step.by}/${step.message}`);
    } else if (step.event === 'receive') {
      if (!copy) used.add(`${step.by}/${step.message}`);
      const chain = place.get(step.message!)!.chain;
      if (chain > knows[step.by!]!) { knows[step.by!] = chain; sends[step.by!]! += 1; }
    } else copy = { phone: step.phone!, sends: sends[step.phone!]!, knows: knows[step.phone!]!, used: new Set(used) };
  }
  return info.messages.map((name) => {
    if (copy!.used.has(`${copy!.phone}/${name}`)) return false;
    const { by, chain } = place.get(name)!;
    return chain <= (by === copy!.phone ? copy!.sends : copy!.knows + chainsMore);
  });
}

describe('Copied phone Challenge', () => {
  it('reproduces every conversation that was worked out by hand, with the real ratchet', async () => {
    expect(histories).toHaveLength(6);
    for (const { why, history, readable } of histories) {
      expect((await replay(history)).map((one) => one.answer), why).toEqual(readable);
      expect(readHistory(history).map((one) => one.readable), why).toEqual(readable);
    }
  });

  it('gives the program the whole history and nothing about the outcome', async () => {
    const { history } = histories[1]!;
    expect(await createCopiedPhoneGame(history).oracles.info!(null)).toEqual({ messages: [...MESSAGES], history });
  });

  it('is won in fresh games by numbering the chains, and never by forgetting the next chain', async () => {
    for (let trial = 0; trial < 15; trial += 1) {
      const history = drawHistory();
      const game = createCopiedPhoneGame(history);
      const info = await game.oracles.info!(null) as unknown as Info;
      expect(await game.finish(game.parseResult(follow(info)))).toMatchObject({ won: true, title: 'All 8 predictions are right' });
      const careless = createCopiedPhoneGame(history);
      const lost = await careless.finish(careless.parseResult(follow(info, 0)));
      expect(lost.won).toBe(false);
      expect(lost.detail).toMatch(/^Your program predicted that the attacker cannot read it\. The message starts from a new key pair of the other phone/);
    }
  });

  it('draws conversations in which many lists of answers occur and all five careless rules fail', () => {
    const lists = new Set<string>();
    for (let draw = 0; draw < 1500; draw += 1) {
      const history = drawHistory();
      const reading = readHistory(history);
      const answers = reading.map((one) => one.readable);
      const yes = answers.filter(Boolean).length;
      expect(yes >= LEAST && MESSAGES.length - yes >= LEAST).toBe(true);
      expect(history.filter((step) => step.event === 'copy_state')).toHaveLength(1);
      expect(history.filter((step) => step.event === 'send')).toHaveLength(MESSAGES.length);
      for (const rule of ['noNextChain', 'everythingLater', 'nothingEarlier', 'otherPhoneAlways', 'outAfterOneMessage'] as const) {
        expect(reading.some((one) => one.careless[rule] !== one.readable), rule).toBe(true);
      }
      lists.add(answers.join());
    }
    // 238 lists are equally likely. 1,500 draws miss one of them about once in two runs, and 20 never.
    expect(lists.size).toBeGreaterThan(218);
  });

  it('says how each message opened, and keeps that in the record', async () => {
    const late = await replay(histories[2]!.history);
    expect(late.map((one) => one.why)).toContain('Bob’s phone still held the stored key of this late message when it was copied.');
    const next = await replay(histories[1]!.history);
    const text = next.map((one) => one.why).join(' ');
    expect(text).toContain('the copied private key of Bob’s phone was enough to compute this chain.');
    expect(text).toContain('Bob’s phone had already used and deleted the key of this message when it was copied.');
    expect(text).toContain('a key pair that was made after the copy');
    const mine = await replay(histories[3]!.history);
    expect(mine.map((one) => (one.evidence as { opened_with: string }).opened_with)).toContain('receiving');
  });
});
