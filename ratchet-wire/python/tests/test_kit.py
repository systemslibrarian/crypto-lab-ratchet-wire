"""Checks for the take-home kit. Run from the kit's folder: python3 -m unittest discover -s tests"""

import json
import unittest
from collections import Counter

from kit_checks import ROOT, FrameChecks, oracle, run_game
from labkit.x25519 import public_key, x25519

FIXTURE = json.loads((ROOT / "fixtures" / "histories.json").read_text(encoding="utf-8"))


class RatchetWireTests(FrameChecks, unittest.TestCase):
    EXERCISE = "copied-phone"
    SOLUTION = STARTER = "copied_phone.py"
    # This program thinks that a new chain of the other phone shuts the attacker out at once.
    CONTROL = ("newest + 1", "newest")
    WRONG_ITEMS = (1, 0, "True", None, [True])

    def test_conversations_worked_out_by_hand_are_reproduced(self):
        self.assertEqual(FIXTURE["messages"], oracle.MESSAGES)
        for one in FIXTURE["histories"]:
            with self.subTest(one["why"]):
                self.assertEqual([outcome.answer for outcome in oracle.replay(one["history"])], one["readable"])
                self.assertEqual([reading[0] for reading in oracle.read_history(one["history"])], one["readable"])
                game = oracle.create_game(self.EXERCISE, one["history"])
                self.assertEqual(self.program()(run_game.open_oracle(game)[0]), one["readable"])

    def test_every_conversation_makes_sense_and_all_answers_are_equally_likely(self):
        answers = Counter()
        for _ in range(1000):
            sender, received, copies = {}, set(), 0
            history = oracle.draw_history()
            for step in history:
                event, name = step["event"], step.get("message")
                if event == "send":
                    self.assertNotIn(name, sender)
                    # Bob cannot write before he has received something from Alice.
                    self.assertTrue(step["by"] == "Alice" or any(sender[other] == "Alice" for other in received))
                    sender[name] = step["by"]
                elif event == "receive":
                    self.assertTrue(name in sender and name not in received and sender[name] != step["by"])
                    received.add(name)
                else:
                    self.assertTrue(event == "copy_state" and step["phone"] in oracle.PHONES)
                    copies += 1
            self.assertEqual((set(sender), copies), (set(oracle.MESSAGES), 1))
            right, *careless = zip(*oracle.read_history(history))
            self.assertNotIn(right, careless)
            answers.update(name for name, answer in zip(oracle.MESSAGES, right) if answer)
            answers[right] += 1
        # 2^8 - 2 * (1 + 8) = 238 lists. About 235 of them appear in 1000 games, each about 4 times.
        lists = {key: count for key, count in answers.items() if isinstance(key, tuple)}
        self.assertTrue(all(2 <= sum(key) <= 6 for key in lists))
        self.assertGreater(len(lists), 210)
        self.assertLess(max(lists.values()), 20)
        self.assertTrue(all(410 < answers[name] < 590 for name in oracle.MESSAGES))

    def test_the_paper_answer_and_the_real_attack_agree(self):
        for _ in range(100):
            history = oracle.draw_history()
            self.assertEqual([one.answer for one in oracle.replay(history)], [one[0] for one in oracle.read_history(history)])

    def test_x25519_and_hkdf_give_the_published_values(self):
        # RFC 7748, sections 5.2 and 6.1.
        self.assertEqual(x25519(bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
                                bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")).hex(),
                         "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
        alice = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        bob = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        self.assertEqual((x25519(alice, public_key(bob)).hex(), x25519(bob, public_key(alice)).hex()), (shared, shared))
        # RFC 5869, test case 1.
        self.assertEqual(oracle.hkdf(b"\x0b" * 22, bytes(range(13)), bytes(range(0xF0, 0xFA)), 42).hex(),
                         "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")

    def test_a_message_opens_only_with_its_key_and_its_header(self):
        sealed = oracle.seal(bytes(32), "a text that is longer than one block of thirty-two bytes", b"k" * 32, 3, 1)
        self.assertEqual(oracle.unseal(bytes(32), sealed), "a text that is longer than one block of thirty-two bytes")
        self.assertIsNone(oracle.unseal(bytes(31) + b"\x01", sealed))
        self.assertIsNone(oracle.unseal(bytes(32), sealed._replace(number=4)))


if __name__ == "__main__":
    unittest.main()
