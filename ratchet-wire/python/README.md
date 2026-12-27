# Ratchet Wire Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-ratchet-wire/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/copied_phone.py` and read it. It prints the conversation and writes down who sent each message.
2. Run it. It says that nothing can be read, so it wins no games yet.

   ```sh
   python3 run_game.py starters/copied_phone.py
   ```

3. Handle the other steps, so that your program names exactly the messages that the attacker can read.

On Windows, type `py` instead of `python3`.

## The exercise

Alice and Bob exchange eight messages with the Double Ratchet. An attacker records every encrypted
message on the network. At one moment the attacker also copies all the keys in one phone. After that
moment it only listens. Which messages can the attacker read?

`scenario.info()` returns a dictionary:

| Name | Value |
| --- | --- |
| `messages` | the list of the eight message names. The names are colors and say nothing about the order |
| `history` | a list of steps, in the order in which they happened |

Each step is a dictionary with `event` and two more entries:

| Event | Other entries | What happens |
| --- | --- | --- |
| `send` | `by`, `message` | this phone sends the message, in its newest chain |
| `receive` | `by`, `message` | the message arrives at this phone, which reads it |
| `copy_state` | `phone` | the attacker copies all the keys that this phone holds now |

Messages can arrive late or in another order, and some are still on their way at the end.

What a phone does with its keys:

- Before the first step, Alice has a key pair, a sending chain and Bob's public key. Bob has the
  private key that fits, but no chain. He can write only after a message from Alice has arrived.
- Each sent message uses one key of the sending chain. The phone deletes that key at once.
- Each received message uses one key of the receiving chain. The phone deletes that key at once.
- When a message arrives and earlier ones are missing, the phone stores the keys of the missing ones.
- When the first message of a new chain arrives, the phone uses its private key to open that chain.
  At once it makes a new key pair and starts a new sending chain, and the old private key is gone.

`predict(scenario)` must return a list of eight answers, in the same order as `messages`: `True` if
the attacker can read the message, `False` if not.

You win a game when all eight answers are right. At least two messages can be read and at least two
cannot. Guessing wins about 1 game in 238. You may call `scenario.info()` up to 8 times per game.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the scenario.
The keys stay in the other process, and the attacker's attempt runs only after your answer is in. Your
program may use 4 seconds for each game. An error, a broken rule or more time than that ends the whole
run, and the stopped game is not a win and not a loss.

## Two differences from the page

The page seals messages with AES-256-GCM. Python has no AES of its own, so this kit seals them with
HMAC-SHA-256: one part makes a keystream and another part makes a tag. A message still opens only with
its own key. The page also starts with a handshake that gives both phones the first root key. Here that
key is random. The X25519 key pairs, the root key and the chains work as on the page, so the right
answers are the same.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the conversations, the two phones and the attacker.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: the frame of the game, X25519, the separate process and small helper functions. You do
  not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This is a teaching program and nobody has audited it. Do not use it to protect real messages. Real
systems should use a maintained and reviewed library.
