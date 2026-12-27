"""The Ratchet Wire game: a short conversation, one copied phone, and eight messages.

Your job is to predict which messages the attacker can read.

This file is a separate Python version of the game on the page. The Double Ratchet here is complete:
X25519 key pairs, a root key, sending and receiving chains, and stored keys for late messages.
Two parts are simpler than on the page. The first root key is random, where the page makes it with a
handshake. And Python has no AES, so a message is sealed with HMAC-SHA-256 instead of AES-256-GCM:
one part makes a keystream, another part makes a tag. A message still opens only with its own key.
"""

import copy
import hmac
import secrets
from collections import namedtuple

from labkit.scenario import Game, Outcome, Round, draw_answers, shuffled, yes_or_no
from labkit.x25519 import new_key_pair, x25519

EXERCISES = ("copied-phone",)
PHONES = ["Alice", "Bob"]
MESSAGES = ["red", "blue", "green", "gold", "grey", "pink", "teal", "brown"]
LEAST = 2  # at least this many messages can be read, and at least this many cannot

RULES = yes_or_no("message", "True if the attacker can read the message, False if not.",
                  "that the attacker can read it", "that the attacker cannot read it")

Sealed = namedtuple("Sealed", "ratchet_key number previous nonce body tag")


# ---------- Keys and sealing ----------

def hkdf(key, salt, info, size=32):
    """HKDF-SHA-256, RFC 5869: extract, then expand."""
    inner, out, last = hmac.digest(salt or bytes(32), key, "sha256"), b"", b""
    while len(out) < size:
        last = hmac.digest(inner, last + info + bytes([len(out) // 32 + 1]), "sha256")
        out += last
    return out[:size]


def next_root(root, dh_value):
    """A new root key and a new chain key, from the old root key and one DH value."""
    both = hkdf(dh_value, root, b"ratchet-wire-root", 64)
    return both[:32], both[32:]


def step_chain(chain_key):
    """The key of one message, and the chain key that replaces the old one."""
    return hkdf(chain_key, b"\x01", b"ratchet-wire-message"), hkdf(chain_key, b"\x02", b"ratchet-wire-chain")


def _parts(key, nonce, text, header):
    stream = b"".join(hmac.digest(key, b"stream" + nonce + bytes([block]), "sha256") for block in range(len(text) // 32 + 1))
    return bytes(a ^ b for a, b in zip(text, stream)), lambda body: hmac.digest(key, b"tag" + header + nonce + body, "sha256")


def _header(ratchet_key, number, previous):
    return ratchet_key + number.to_bytes(4, "big") + previous.to_bytes(4, "big")


def seal(key, text, ratchet_key, number, previous):
    nonce = secrets.token_bytes(12)
    body, tag = _parts(key, nonce, text.encode(), _header(ratchet_key, number, previous))
    return Sealed(ratchet_key, number, previous, nonce, body, tag(body))


def unseal(key, sealed):
    """Return the text, or None when the tag does not fit this key."""
    text, tag = _parts(key, sealed.nonce, sealed.body, _header(*sealed[:3]))
    return text.decode() if hmac.compare_digest(sealed.tag, tag(sealed.body)) else None


# ---------- One phone ----------

class Phone:
    """Everything one phone keeps. Used message keys and read texts are not kept."""

    def __init__(self, root, pair, their_key=None):
        self.root, self.pair, self.their_key = root, pair, their_key
        self.sending = self.receiving = None  # (chain key, number of the next message)
        self.previous = 0                     # the length of the sending chain before this one
        self.stored = {}                      # keys of late messages: (ratchet key, number) -> key

    def start_sending_chain(self):
        self.root, chain = next_root(self.root, x25519(self.pair[0], self.their_key))
        self.previous = self.sending[1] if self.sending else 0
        self.sending = (chain, 0)

    def send(self, text):
        chain, number = self.sending
        key, chain = step_chain(chain)
        self.sending = (chain, number + 1)
        return seal(key, text, self.pair[1], number, self.previous)

    def _store_until(self, number):
        while self.receiving and self.receiving[1] < number:
            chain, place = self.receiving
            self.stored[self.their_key, place], chain = step_chain(chain)
            self.receiving = (chain, place + 1)

    def receive(self, sealed):
        """Read one message and move the ratchets, or return None and change nothing."""
        after = copy.copy(self)
        after.stored = dict(self.stored)
        key = after.stored.pop((sealed.ratchet_key, sealed.number), None)
        if key is None:
            if sealed.ratchet_key != after.their_key:  # a new chain of the other phone
                after._store_until(sealed.previous)
                after.their_key = sealed.ratchet_key
                after.root, chain = next_root(after.root, x25519(after.pair[0], after.their_key))
                after.receiving = (chain, 0)
                after.pair = new_key_pair()
                after.start_sending_chain()
            after._store_until(sealed.number)
            if not after.receiving:
                return None
            key, chain = step_chain(after.receiving[0])
            after.receiving = (chain, after.receiving[1] + 1)
        text = unseal(key, sealed)
        if text is not None:
            self.__dict__ = after.__dict__
        return text


def new_phones():
    root, bobs_pair = secrets.token_bytes(32), new_key_pair()
    alice = Phone(root, new_key_pair(), bobs_pair[1])
    alice.start_sending_chain()
    return {"Alice": alice, "Bob": Phone(root, bobs_pair)}


# ---------- Drawing a history ----------

def read_history(history):
    """Follow the chains on paper. For each message: the right answer, and five careless ones.

    The careless ones: "a new chain shuts the attacker out at once", "everything sent after the copy
    can be read", "everything sent before the copy is safe", "the attacker can always read what the
    other phone sends" and "the attacker is out when the copied phone receives its next message".
    """
    own, known = {"Alice": 1, "Bob": 0}, {"Alice": 0, "Bob": 0}
    where, received, victim, late, moved = {}, set(), None, set(), False
    for step in history:
        event, name = step["event"], step.get("message")
        if event == "send":
            where[name] = (step["by"], own[step["by"]], victim is not None, moved)
        elif event == "receive":
            received.add(name)
            moved = moved or step["by"] == victim
            if where[name][1] > known[step["by"]]:
                known[step["by"]] = where[name][1]
                own[step["by"]] += 1
        else:
            victim = step["phone"]
            own_chain, their_chain, late = own[victim], known[victim], set(where) - received
    result = {}
    for name, (sender, chain, after, out) in where.items():
        if sender == victim:
            unused, last = after, own_chain
        else:
            unused, last = after or name in late, their_chain + 1
        right = unused and chain <= last
        result[name] = (right, unused and chain <= (own_chain if sender == victim else their_chain), after,
                        right and after, unused and (sender != victim or right), unused and not out)
    return [result[name] for name in MESSAGES]


def _random_history():
    names, on_the_way, history = list(MESSAGES), [], []
    copy_after = 1 + secrets.randbelow(5)  # the phone is copied when this many messages have been sent
    bob_can_send = copied = False
    while names:
        if not copied and len(MESSAGES) - len(names) >= copy_after and secrets.randbelow(2):
            history.append({"event": "copy_state", "phone": secrets.choice(PHONES)})
            copied = True
        elif on_the_way and secrets.randbelow(5) < 3:
            # Often the oldest message arrives first, but the network can also change the order.
            place = 0 if secrets.randbelow(2) else secrets.randbelow(len(on_the_way))
            sender, name = on_the_way.pop(place)
            receiver = "Bob" if sender == "Alice" else "Alice"
            bob_can_send = bob_can_send or receiver == "Bob"
            history.append({"event": "receive", "by": receiver, "message": name})
        else:
            sender = secrets.choice(PHONES) if bob_can_send else "Alice"
            name = names.pop(0)
            on_the_way.append((sender, name))
            history.append({"event": "send", "by": sender, "message": name})
    return history if copied else None


def draw_history():
    """Draw the answers first, then a history that has them and that catches all five careless answers."""
    answers = draw_answers(len(MESSAGES), LEAST)
    while True:
        history = _random_history()
        if history is None:
            continue
        right, *careless = zip(*read_history(history))
        if sum(right) != sum(answers) or right in careless:
            continue
        yes = shuffled([name for name, answer in zip(MESSAGES, answers) if answer])
        no = shuffled([name for name, answer in zip(MESSAGES, answers) if not answer])
        new = {name: (yes if can_read else no).pop() for name, can_read in zip(MESSAGES, right)}
        return [{**step, "message": new[step["message"]]} if "message" in step else step for step in history]


# ---------- Running it ----------

def attack(stolen, sealed):
    """Try one recorded message with a copied phone. Return how it opened, or None."""
    if stolen.sending and sealed.ratchet_key == stolen.pair[1]:
        # A message from the copied phone itself: walk its sending chain forward.
        chain, place = stolen.sending
        while place < sealed.number:
            _, chain = step_chain(chain)
            place += 1
        return "sending" if unseal(step_chain(chain)[0], sealed) is not None else None
    way = "stored" if (sealed.ratchet_key, sealed.number) in stolen.stored else \
        "receiving" if sealed.ratchet_key == stolen.their_key else "private"
    return way if copy.copy(stolen).receive(sealed) is not None else None


def replay(history):
    """Play the conversation with real keys, then let the attacker try every recorded message."""
    phones, wire, stolen = new_phones(), {}, None
    for step in history:
        event, name = step["event"], step.get("message")
        if event == "send":
            wire[name] = (step["by"], stolen is not None, phones[step["by"]].send(f"text of {name}"))
        elif event == "receive":
            if phones[step["by"]].receive(wire[name][2]) != f"text of {name}":
                raise RuntimeError(f"{step['by']} could not read {name}. Run again.")
        else:
            victim, stolen = step["phone"], copy.deepcopy(phones[step["phone"]])
    ways = {
        "sending": f"The copied sending chain key of {victim}'s phone leads forward to the key of this message.",
        "receiving": f"The copied receiving chain key of {victim}'s phone leads forward to the key of this message.",
        "stored": f"{victim}'s phone still held the stored key of this late message when it was copied.",
        "private": f"The message starts from a new key pair of the other phone, and the copied private key of {victim}'s phone was enough to compute this chain.",
    }
    outcomes = []
    for name in MESSAGES:
        sender, after, sealed = wire[name]
        way = attack(stolen, sealed)
        if way:
            why = ways[way]
        elif after:
            why = "The keys of this message come from a key pair that was made after the copy, so the copied state cannot compute them."
        else:
            why = f"{victim}'s phone had already used and deleted the key of this message when it was copied."
        outcomes.append(Outcome(way is not None, why))
    return outcomes


def create_game(exercise, history=None):
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    history = history or draw_history()
    info = {"messages": list(MESSAGES), "history": history}
    return Game(RULES, Round(info, [f"message {name}" for name in MESSAGES], lambda: replay(history)))
