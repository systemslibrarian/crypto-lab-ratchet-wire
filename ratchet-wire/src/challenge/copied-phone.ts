/**
 * Challenge game: predict what a copied phone can still read.
 *
 * Every game is a new conversation of eight messages, some of them late or out of order. An attacker
 * records every encrypted message and copies all the keys of one phone at one moment. The student
 * receives the history and predicts, for every message, whether the attacker can read it. Then the
 * lab plays the conversation with its own Double Ratchet and lets the attacker try every message.
 */
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';

import type { RatchetState } from '../crypto/dh-ratchet';
import { decrypt, encrypt, type Message, type SkippedKeys } from '../crypto/double-ratchet';
import { generateSigningKeyPair } from '../crypto/ed25519';
import {
  acceptSessionX3DH,
  createAliceRatchetState,
  createBobPrekeyBundle,
  createBobRatchetState,
  initiateSessionX3DH,
} from '../crypto/session-init';
import { generateKeyPair } from '../crypto/x25519';
import {
  createScenarioGame,
  drawAnswers,
  pick,
  randomBelow,
  shuffled,
  yesOrNo,
  type Outcome,
  type ScenarioRound,
} from './scenario-game';

export const MESSAGES = ['red', 'blue', 'green', 'gold', 'grey', 'pink', 'teal', 'brown'] as const;
/** At least this many messages can be read, and at least this many cannot. */
export const LEAST = 2;

const PHONES = ['Alice', 'Bob'] as const;
type Phone = (typeof PHONES)[number];

export type Step =
  | { readonly event: 'send'; readonly by: Phone; readonly message: string }
  | { readonly event: 'receive'; readonly by: Phone; readonly message: string }
  /** The attacker copies all the keys that this phone holds at this moment. */
  | { readonly event: 'copy_state'; readonly phone: Phone };

export const rules = yesOrNo({
  exercise: 'copied-phone',
  noun: 'message',
  shape: 'True if the attacker can read the message, False if not.',
  yes: 'that the attacker can read it',
  no: 'that the attacker cannot read it',
});

export interface Reading {
  readonly readable: boolean;
  readonly careless: {
    /** A new chain of the other phone shuts the attacker out at once. */
    readonly noNextChain: boolean;
    readonly everythingLater: boolean;
    readonly nothingEarlier: boolean;
    readonly otherPhoneAlways: boolean;
    readonly outAfterOneMessage: boolean;
  };
}

/** Follow the chains on paper. For each message: the right answer, and five careless ones. */
export function readHistory(history: readonly Step[]): Reading[] {
  const own = { Alice: 1, Bob: 0 };
  const known = { Alice: 0, Bob: 0 };
  const sent = new Map<string, { sender: Phone; chain: number; after: boolean; out: boolean }>();
  const received = new Set<string>();
  let copied: { phone: Phone; own: number; known: number; late: Set<string> } | undefined;
  let moved = false;
  for (const step of history) {
    if (step.event === 'send') {
      sent.set(step.message, { sender: step.by, chain: own[step.by], after: copied !== undefined, out: moved });
    } else if (step.event === 'receive') {
      received.add(step.message);
      if (step.by === copied?.phone) moved = true;
      const { chain } = sent.get(step.message)!;
      if (chain > known[step.by]) {
        known[step.by] = chain;
        own[step.by] += 1;
      }
    } else {
      copied = {
        phone: step.phone,
        own: own[step.phone],
        known: known[step.phone],
        late: new Set([...sent.keys()].filter((name) => !received.has(name))),
      };
    }
  }
  const at = copied!;
  return MESSAGES.map((name) => {
    const { sender, chain, after, out } = sent.get(name)!;
    const mine = sender === at.phone;
    const unused = mine ? after : after || at.late.has(name);
    const readable = unused && chain <= (mine ? at.own : at.known + 1);
    return {
      readable,
      careless: {
        noNextChain: unused && chain <= (mine ? at.own : at.known),
        everythingLater: after,
        nothingEarlier: readable && after,
        otherPhoneAlways: unused && (!mine || readable),
        outAfterOneMessage: unused && !out,
      },
    };
  });
}

/** One random conversation, or undefined when nobody copied a phone before the last message. */
function randomHistory(): Step[] | undefined {
  const names: string[] = [...MESSAGES];
  const onTheWay: { sender: Phone; message: string }[] = [];
  const history: Step[] = [];
  const copyAfter = 1 + randomBelow(5);
  let bobCanSend = false;
  let copied = false;
  while (names.length > 0) {
    if (!copied && MESSAGES.length - names.length >= copyAfter && randomBelow(2) === 1) {
      history.push({ event: 'copy_state', phone: pick(PHONES) });
      copied = true;
    } else if (onTheWay.length > 0 && randomBelow(5) < 3) {
      // Often the oldest message arrives first, but the network can also change the order.
      const place = randomBelow(2) === 1 ? 0 : randomBelow(onTheWay.length);
      const [{ sender, message }] = onTheWay.splice(place, 1) as [{ sender: Phone; message: string }];
      const by = sender === 'Alice' ? 'Bob' : 'Alice';
      if (by === 'Bob') bobCanSend = true;
      history.push({ event: 'receive', by, message });
    } else {
      const by = bobCanSend ? pick(PHONES) : 'Alice';
      const message = names.shift()!;
      onTheWay.push({ sender: by, message });
      history.push({ event: 'send', by, message });
    }
  }
  return copied ? history : undefined;
}

/** Draw the answers first, then a history that has them and in which every careless rule is wrong somewhere. */
export function drawHistory(): Step[] {
  const answers = drawAnswers(MESSAGES.length, LEAST);
  const wanted = answers.filter(Boolean).length;
  for (;;) {
    const history = randomHistory();
    if (!history) continue;
    const reading = readHistory(history);
    if (reading.filter((one) => one.readable).length !== wanted) continue;
    const names = Object.keys(reading[0]!.careless) as (keyof Reading['careless'])[];
    if (!names.every((name) => reading.some((one) => one.careless[name] !== one.readable))) continue;
    // Give the messages new names, so that the readable ones stand where the answers say.
    const yes = shuffled(MESSAGES.filter((_, place) => answers[place]));
    const no = shuffled(MESSAGES.filter((_, place) => !answers[place]));
    const name = new Map(MESSAGES.map((message, place) => [message as string, (reading[place]!.readable ? yes : no).pop()!]));
    return history.map((step) => ('message' in step ? { ...step, message: name.get(step.message)! } : step));
  }
}

/* ---------- Running it ---------- */

/** Everything one phone holds: its ratchet state and the stored keys of late messages. */
interface Held { state: RatchetState; skipped: SkippedKeys }

async function newPhones(): Promise<Record<Phone, Held>> {
  const identityKeyPair = await generateKeyPair();
  const ephemeralKeyPair = await generateKeyPair();
  const bob = {
    identityKeyPair: await generateKeyPair(),
    identitySigningKeyPair: await generateSigningKeyPair(),
    signedPreKeyPair: await generateKeyPair(),
    oneTimePreKeyPair: await generateKeyPair(),
  };
  const alices = await initiateSessionX3DH({ identityKeyPair, ephemeralKeyPair }, await createBobPrekeyBundle(bob));
  const bobs = await acceptSessionX3DH(bob, identityKeyPair.publicKey, ephemeralKeyPair.publicKey);
  return {
    Alice: { state: await createAliceRatchetState(alices, await generateKeyPair(), bob.signedPreKeyPair.publicKey), skipped: new Map() },
    Bob: { state: createBobRatchetState(bobs, bob.signedPreKeyPair), skipped: new Map() },
  };
}

type Way = 'sending' | 'receiving' | 'stored' | 'private';
const base64 = (value: Uint8Array | null): string => btoa(String.fromCharCode(...(value ?? [])));

/** Try one recorded message with the copied keys. A wrong key is refused by AES-GCM. */
async function open(stolen: Held, message: Message): Promise<{ readonly text: string; readonly way: Way } | undefined> {
  const { state, skipped } = stolen;
  const attempt = async (view: RatchetState, stored: SkippedKeys) => {
    try {
      return await decrypt(view, message, stored);
    } catch {
      return undefined;
    }
  };
  const received = await attempt(state, skipped);
  if (received) {
    const way = received.skippedKeys.size < skipped.size ? 'stored' : base64(state.theirDHPublicKey) === message.header.dhPublicKey ? 'receiving' : 'private';
    return { text: received.plaintext, way };
  }
  // Messages of the copied phone itself: read its own sending chain forward.
  const own = await attempt({ ...state, receivingChain: state.sendingChain, theirDHPublicKey: state.myDHKeyPair.publicKey }, new Map());
  return own && { text: own.plaintext, way: 'sending' };
}

/** Play the conversation with real keys, then let the attacker try every recorded message. */
export async function replay(history: readonly Step[]): Promise<Outcome<boolean>[]> {
  const phones = await newPhones();
  const wire = new Map<string, { readonly after: boolean; readonly message: Message }>();
  let stolen: { readonly phone: Phone; readonly held: Held } | undefined;
  for (const step of history) {
    if (step.event === 'copy_state') {
      stolen = { phone: step.phone, held: structuredClone(phones[step.phone]) };
      continue;
    }
    const phone = phones[step.by];
    if (step.event === 'send') {
      const { message, newState } = await encrypt(phone.state, `text of ${step.message}`);
      phone.state = newState;
      wire.set(step.message, { after: stolen !== undefined, message });
    } else {
      const result = await decrypt(phone.state, wire.get(step.message)!.message, phone.skipped);
      if (result.plaintext !== `text of ${step.message}`) throw new Error(`${step.by} could not read the message ${step.message}. Run again.`);
      phone.state = result.newState;
      phone.skipped = result.skippedKeys;
    }
  }
  const { phone, held } = stolen!;
  const ways: Record<Way, string> = {
    sending: `The copied sending chain key of ${phone}’s phone leads forward to the key of this message.`,
    receiving: `The copied receiving chain key of ${phone}’s phone leads forward to the key of this message.`,
    stored: `${phone}’s phone still held the stored key of this late message when it was copied.`,
    private: `The message starts from a new key pair of the other phone, and the copied private key of ${phone}’s phone was enough to compute this chain.`,
  };
  const outcomes: Outcome<boolean>[] = [];
  for (const name of MESSAGES) {
    const { after, message } = wire.get(name)!;
    const opened = await open(held, message);
    const answer = opened?.text === `text of ${name}`;
    outcomes.push({
      answer,
      why: answer
        ? ways[opened!.way]
        : after
          ? 'The keys of this message come from a key pair that was made after the copy, so the copied state cannot compute them.'
          : `${phone}’s phone had already used and deleted the key of this message when it was copied.`,
      evidence: { header_message_number: message.header.messageNumber, opened_with: opened?.way ?? 'nothing' },
    });
  }
  return outcomes;
}

export function roundOf(history: readonly Step[]): ScenarioRound<boolean> {
  return {
    info: { messages: [...MESSAGES], history: history.map((step) => ({ ...step })) },
    names: MESSAGES.map((message) => `message ${message}`),
    run: () => replay(history),
  };
}

/** One fresh game for the browser Challenge. */
export function createCopiedPhoneGame(history: readonly Step[] = drawHistory()): StudentGame<boolean[]> {
  return createScenarioGame(rules, roundOf(history));
}
