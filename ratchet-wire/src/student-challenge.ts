import starter from '../python/starters/copied_phone.py?raw';
import solution from '../python/solutions/copied_phone.py?raw';
import { mountScenarioPanel } from './challenge/panel';
import { createCopiedPhoneGame } from './challenge/copied-phone';

export function mountRatchetWireChallenge(panel: HTMLElement, reveal: () => void): void {
  mountScenarioPanel(panel, {
    lab: 'ratchet-wire',
    level: 'Intermediate',
    goal: 'Predict which messages an attacker can read after it copied all the keys in one phone.',
    intro:
      'In the exhibits above, stolen keys gave access to some messages and not to others. Now you get whole conversations, in which messages also arrive late or in the wrong order. You write the rule that says what the attacker can read. Then the lab plays the conversation with real encryption, gives the attacker the copied phone and lets it try every message.',
    rules:
      'Every game is a new conversation with 8 messages. At least 2 of them can be read by the attacker and at least 2 cannot. There are 238 possible lists of answers and all are equally likely, so guessing wins about 1 game in 238. You win a game when all 8 predictions are right. An exception, a wrong return type or a timeout stops the run as an error, and an error is never counted as a win.',
    exercise: {
      id: 'copied-phone',
      label: 'Follow the chains of two phones',
      description:
        'Alice and Bob send eight messages. The attacker records every encrypted message on the network. At one moment it also copies all the keys that one phone holds, and after that it only listens. Your program must decide for each message whether the attacker can read it.',
      inputHint:
        'Return a list of 8 answers, in the order of "messages": True if the attacker can read the message, False if not.',
      apiHint:
        'def predict(scenario) -> list[bool]. Call scenario.info() with nothing between the parentheses. It returns a dictionary with "messages", the list of message names, and with "history", a list of steps in the order in which they happened. Each step is a dictionary with "event". A "send" step and a "receive" step have "by", the phone, and "message". A "copy_state" step has "phone", the phone that was copied. The names of the messages are colors and say nothing about the order.',
      explanation:
        'The success rate is the percentage of fresh conversations for which all your predictions were right. The result is about an attacker that copies one phone once and then only listens. An attacker that also sends messages in the name of the copied phone can do more. The rate says nothing about how likely such an attack is.',
      card: {
        construction:
          'At the start, Alice has a sending chain and Bob has only the private key that opens it. A phone uses one chain key step for each message and deletes the message key at once. When earlier messages are missing, the receiver stores their keys. When the first message of a new chain arrives, the phone opens that chain with its private key. It then makes a new key pair at once and starts a new chain for its own messages.',
        game: 'The copy holds the root key, the current private key, both chain keys and the stored keys of late messages. It holds no used keys and no texts. The attacker never sends or changes anything. Some messages may still be on their way at the end.',
        budget: 'Reading the scenario is free, and you may do it up to 8 times. You get one list of answers per game.',
        predict:
          'Suppose that Bob’s phone is copied, and then Alice answers with a new key pair. Before you run anything, decide whether the attacker can read this answer, and whether it can read the one after Bob’s next reply.',
        notes: [
          'Bob can send only after a message from Alice has arrived.',
          'A phone starts a new chain when it receives, not when it sends.',
          'The exhibit Break-In Recovery copies only the root key and the chain keys. Here the attacker also gets the private key.',
        ],
        links: [
          { href: 'https://signal.org/docs/specifications/doubleratchet/', label: 'The Double Ratchet specification, sections 2 and 3' },
        ],
      },
      starter,
      solution,
      solutionTitle: 'Number the chains.',
      prediction: 'Every fresh game is won: 100% success.',
      solutionExplanation:
        'The program gives every chain a number. It remembers in which chain each phone sends, and which chain of the other phone it knows. A phone starts a new chain of its own when it receives the first message of a new chain. At the copy, the program writes down the two numbers of the copied phone. Messages that this phone had already sent or received are safe, because their keys were deleted. Of its own later messages, only those in the same chain can be read. Of the other phone’s messages, the attacker reads the known chain and one chain more, because the copied private key opens the next one. After that, the copied phone uses a key pair that the attacker never had. A program that forgets this one more chain is wrong in every game here.',
      createGame: () => createCopiedPhoneGame(),
    },
    returnShape:
      'In this lab, <code>predict(scenario)</code> returns a list of 8 answers, for example <code>return [True, False, False, True, False, False, True, False]</code>.',
    classroom: {
      steps: [
        'Run the starter without changing it. Take one history and write down for every message its sender and the number of its chain.',
        'Mark the keys that the copied phone held at the moment of the copy. Write down your eight answers before you change the program.',
        'Finish the program and compare your measured success with your prediction.',
        'Change the solution so that it opens only the chains known at the copy. Find a message that it gets wrong and name the key that opens it.',
        'Write a conversation in which the attacker never loses access, and say why.',
      ],
      handIn: 'Hand in your program, the exported results and your answers to the last two steps.',
    },
  }, reveal);
}
