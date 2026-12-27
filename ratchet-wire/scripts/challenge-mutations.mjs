/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/copied-phone.ts';
export const testFile = 'src/challenge';

const frame = 'src/challenge/scenario-game.ts';
const byHand = "reproduces every conversation that was worked out by hand, with the real ratchet";

export const mutations = [
  // The win and lose check.
  { name: 'a game with a wrong prediction is won', owner: 'is won only when every prediction is right', file: frame,
    before: 'won: right === cases.length',
    after: 'won: right >= cases.length - 1' },
  { name: 'a wrong prediction counts as right', owner: 'is won only when every prediction is right', file: frame,
    before: 'prediction === answer,',
    after: 'prediction !== answer,' },
  // The lab's own outcome.
  { name: "the attacker does not get the stored keys", owner: byHand,
    before: "const received = await attempt(state, skipped);",
    after: "const received = await attempt(state, new Map());" },
  { name: "the attacker does not get the sending chain of the copied phone", owner: byHand,
    before: "{ ...state, receivingChain: state.sendingChain,",
    after: "{ ...state, receivingChain: null," },
  { name: "the phone is copied at the end and not at its moment", owner: byHand,
    before: "held: structuredClone(phones[step.phone])",
    after: "held: phones[step.phone]" },
];
