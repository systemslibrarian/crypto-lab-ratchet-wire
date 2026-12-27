# crypto-lab-ratchet-wire

## What It Is

Ratchet Wire is a browser-based demonstration of the classical Double Ratchet with selectable simplified X3DH or real ML-KEM-1024 hybrid session setup. It uses X25519 for key agreement, HKDF-SHA256 for key derivation, and AES-256-GCM for encryption. It shows how two parties keep deriving fresh keys while exchanging messages over an untrusted channel. The algorithm solves the problem of end-to-end message confidentiality with forward secrecy and break-in recovery after a state compromise. Its security model is hybrid: asymmetric key agreement establishes and refreshes shared secrets, while symmetric ratchets derive per-message encryption keys.

## When to Use It

- Use it for asynchronous end-to-end messaging systems where each message needs its own fresh encryption key, because the Double Ratchet Algorithm is designed to preserve confidentiality across long conversations.
- Use it when you need forward secrecy and break-in recovery in a chat protocol, to see why a later chain key cannot derive earlier consumed keys that are no longer retained, and how a fresh uncompromised DH step can end exposure to a passive observer. A receiver may still hold skipped keys for delayed messages. JavaScript cannot guarantee secure erasure.
- Use it for educational or prototype work that needs to illustrate X25519, HKDF-SHA256, AES-256-GCM, and Simplified X3DH together, because this demo exposes those pieces directly in the UI and source.
- Do NOT use this demo as a production messenger, because the Simplified X3DH implementation models the identity as separate Ed25519 and X25519 keys instead of Signal's XEdDSA, omits the pre-key server and pre-key rotation, and has no persistent state management.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-ratchet-wire](https://systemslibrarian.github.io/crypto-lab-ratchet-wire/)**

The demo lets you switch between Conversation, Session Handshake, Out of Order, Ratchet State, Forward Secrecy, Break-In Recovery, How It Works, Test Yourself, and Challenge tabs while sending messages as Alice or Bob and watching the live root-key and chain-key state update. The Key State panel includes a convergence check proving both parties independently derived identical chain keys, and the live message-key timeline marks every DH ratchet with the root key it replaced. A guided tour and a reactive coach narrate each cryptographic event, and the Test Yourself tab closes the loop with an instant-feedback quiz. The setup controls switch between classical and hybrid sessions and select a one-time or last-resort KEM prekey. Starting a selected setup resets the conversation and exercises. The Session Handshake tab exposes the real DH/KEM derivation and an altered-ciphertext rejection experiment.

## Challenge: Predict What a Copied Phone Can Still Read

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-ratchet-wire/#challenge) lets students write and run Python in the page. It has one exercise, at intermediate level.

| The program receives | It must return |
| --- | --- |
| the names of eight messages and a history of `send`, `receive` and `copy_state` steps for two phones | a list of eight answers, in the order of the names: `True` if the attacker can read the message |

A game is won only when all answers agree with the lab. The lab computes no outcome before it has the answers. It then plays the conversation with the same Double Ratchet code as the exhibits, copies all the keys of one phone at the named moment, and lets the attacker try every recorded message.

| Program | Predicted wins | Why |
| --- | --- | --- |
| The worked solution | every game | It numbers the chains. The copied private key opens one chain of the other phone more than the phone knew. After that, new keys shut the attacker out. |
| The starter, which answers `False` for every message | none | In every game at least two messages can be read. |
| A program that forgets the next chain | none | Every conversation has a message that only the copied private key opens. |
| The best guess without the history | 1 in 238 | The answers are drawn first. The 238 lists with at least two `True` and two `False` are equally likely. |

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. An exception, a wrong return type or a timeout stops the run as an error and is never counted as a win. The result is about an attacker that copies one phone once and then only listens.

The rules of the game are in `ratchet-wire/src/challenge/copied-phone.ts`. Python runs in the browser with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `ratchet-wire-python-kit.zip`, which plays the same game on your own computer. It needs Python 3.10 or newer and nothing else, so it seals the messages with HMAC-SHA-256 instead of AES-GCM. Its source is in [`ratchet-wire/python/`](ratchet-wire/python/), with its own [README](ratchet-wire/python/README.md).

## What Can Go Wrong

- **Unauthenticated identity keys.** The handshake here does verify Bob's signed pre-key against his Ed25519 identity key and aborts if that signature fails, but the identity key itself arrives in-band; without pinning or comparing it out-of-band, an active attacker who substitutes the whole bundle can still mount a man-in-the-middle on the initial session setup.
- **Skipped-message key growth.** Out-of-order or dropped messages force the receiver to store skipped message keys; without a cap, an attacker can flood gaps and exhaust memory (a denial-of-service vector).
- **AES-256-GCM nonce reuse.** If a per-message key and nonce pair ever repeats, GCM's confidentiality and tag-forgery resistance collapse, so each message key must be used exactly once.
- **No post-compromise recovery without a DH step.** Forward secrecy is limited to earlier keys no longer retained. Recovery after compromise requires fresh uncompromised DH material; until then a stolen chain key keeps decrypting new messages.
- **Weak randomness defeats the ratchet.** The whole construction depends on unpredictable X25519 key pairs; a broken RNG makes ratcheting cosmetic and exposes keys regardless of the math.

## Real-World Usage

- **Signal** — X3DH and the classical Double Ratchet are historical foundations of the Signal Protocol and the constructions this lab teaches. Signal added PQXDH for session establishment, then announced [SPQR and the Triple Ratchet](https://signal.org/blog/spqr/) on 2 October 2025, combining a continuing post-quantum ratchet with the Double Ratchet. See the [current ratchet specification](https://signal.org/docs/specifications/doubleratchet/) and [PQXDH Wire](https://systemslibrarian.github.io/crypto-lab-pqxdh-wire/) for that distinction. This lab now implements a **PQXDH-style hybrid handshake** composed with its classical Double Ratchet: real ML-KEM-1024 encapsulation/decapsulation, signed curve and KEM prekeys, an initial authenticated ciphertext, and identity-associated data on subsequent messages. Separate Ed25519/X25519 identities, lab-specific encodings and labels, and the standardized ML-KEM wire format make it **non-interoperable with Signal clients**. It does not implement SPQR, ML-KEM Braid or the Triple Ratchet, so its recovery exercise demonstrates classical DH recovery rather than quantum post-compromise healing.
- **WhatsApp** — uses the Signal Protocol for end-to-end encrypted messages and calls across billions of users.
- **Google Messages (RCS)** and **Facebook Messenger / Messenger secret conversations** — adopt the Signal Protocol's Double Ratchet for their end-to-end encryption.
- **Matrix (Olm/Megolm)** — uses a Double Ratchet-derived construction for encrypted Matrix conversations.

## Hybrid setup and its limits

At the top of the demo, select **Hybrid PQXDH-style (ML-KEM-1024)** and press **Start selected setup**. The live conversation, out-of-order exercise, forward-secrecy exercise and recovery exercise use that setup. Classical mode remains available for comparison.

- Alice verifies both signed prekeys before encapsulating. A supplied, valid identity key is not an authenticated person: pin or compare its fingerprint through a trusted channel. The banner makes this distinction explicit.
- The new hybrid KDF uses `F || DH1 || DH2 || DH3 || DH4 || SS`, where `F` is 32 bytes of `0xFF`, zero SHA-256 salt and `RatchetWire-v1_CURVE25519_SHA-256_ML-KEM-1024` as the parameter-specific info string. The legacy classical KDF and its pinned vectors are preserved.
- Bob independently decapsulates, derives SK and authenticates the initial AES-GCM confirmation before accepting. ML-KEM implicit rejection is confirmed by AEAD; a changed KEM ciphertext cannot silently establish a usable session.
- Identity-associated data binds the two DH identities, Bob’s separate signing identity and the KEM key. It is preserved through DH steps and bound with each message header, including skipped-message delivery.
- Accepted one-time curve/KEM private prekeys are marked consumed and best-effort overwritten. Failed setups retain them for an authentic retry. JavaScript and Web Crypto may retain copies; this is not a secure-erasure guarantee.
- Last-resort KEM prekeys are reusable and require rotation. Each UI reset generates fresh keys; there is no persistent prekey server or pool. The crypto API also tests the optional-curve-OPK branch. A last-resort setup without any one-time prekey needs replay handling, which this lab does not provide as a server protocol.

The KEM is [ML-KEM-1024 from FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), not an older Kyber-compatible wire implementation. Authentication remains classical. PQ setup does not heal a later stolen session state against a quantum adversary. Continuing post-quantum recovery requires a construction such as SPQR/Triple Ratchet; the visible **How It Works → How this compares with current Signal** section links the primary specifications and explains that missing layer.

The tests additionally check ML-KEM-1024 encapsulation and implicit-rejection decapsulation against independently published [NIST ACVP cases 51 and 96](https://github.com/usnistgov/ACVP-Server/blob/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json), with the source commit, Git blob and corpus SHA-256 pinned in the fixture. These checks are not NIST validation or a Signal interoperability certification.

Sources: [PQXDH revision 3, updated 23 January 2024](https://signal.org/docs/specifications/pqxdh/), §§2–4; [Double Ratchet revision 4, 4 November 2025](https://signal.org/docs/specifications/doubleratchet/), §§5–7; [Signal’s SPQR announcement, 2 October 2025](https://signal.org/blog/spqr/). Reviewed 12 October 2026.

## Research update — 15 November 2026

[Cheval, Jacomme and Richards, ePrint 2026/727](https://eprint.iacr.org/2026/727) (full version of an IEEE S&P 2026 paper, posted 14 April 2026) give the first automated ProVerif analysis of the complete Double Ratchet, including out-of-order delivery, prove forward secrecy and post-compromise security under compromise of any stored value, and report three forward-secrecy weaknesses that they say Signal fixed: a specification flaw where a header carrying `dh = None` let `RatchetDecrypt` skip the DH step and derive a message key from `KDF_CK(None)`, a public value, closed in [Double Ratchet revision 4 (4 November 2025)](https://signal.org/docs/specifications/doubleratchet/) by requiring `KDF_CK` to fail on `None`; and two libsignal issues where PQXDH, the Double Ratchet and Sesame meet — an unconfirmed initial state holding the responder's signed-prekey private key could be committed to memory when a confirmation ciphertext was tried against other sessions, and a PQXDH initial message for a session with no one-time prekey could be replayed by mangling the initiator's X25519 ephemeral key with a small-order component so that two sessions shared one SK — closed by no longer trying other sessions and by a torsion-free key check. Both libsignal issues are forward-secrecy weaknesses that need a later compromise of stored state, and the weak-state issue additionally requires the ML-KEM/Kyber component to be broken — the paper frames it, under the assumption that Kyber is insecure and X25519 is secure, as a loss of PQXDH's hybrid forward secrecy; the authors stress that the weak-state issue does not affect secrecy or authentication without a key compromise. None of the three changes what this lab shows: its decrypt path refuses a message when no receiving chain exists rather than deriving a key from an absent one, it runs one session with no Sesame layer, and its hybrid setup authenticates the initial AEAD before consuming or storing anything; but its rejection of low-order X25519 points is not a torsion-free check, so the replay defence is not demonstrated here, and replay handling for last-resort setups stays out of scope as stated above.

## What the Signal/Owl proof covers

**Research update (8 December 2026) · Preprint · model-conditional.** The ProVerif analysis above uses a symbolic model of the Double Ratchet. In [Singh, Ginesin, Gancher and Parno, ePrint 2026/3014](https://eprint.iacr.org/2026/3014) (submitted 24 November 2026), the Owl framework gives computational proofs of forward secrecy and post-compromise security for a model of Signal’s two-party protocols: X3DH, PQXDH, the Double Ratchet and SPQR. In that model the attacker commits in advance to which keys it compromises and when; the authors say the proofs do not cover fully dynamic compromise and restrict the adversary to “non-adaptive compromise” (§1, Limitations).

The authors also used Verus to check 18 existing functions in Signal’s Rust code (libsignal and SPQR) against specifications generated from their Owl models (§7.2). They state that the code for session storage and for out-of-order messages is not verified, and that the guarantee relies on the surrounding code passing state between the verified routines unchanged (§6). Neither analysis verifies this browser demo.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-ratchet-wire
cd crypto-lab-ratchet-wire/ratchet-wire
npm install
npm run dev
```

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Double Ratchet specification.** Trevor Perrin (ed.), Moxie Marlinspike, Rolfe Schmidt (revision 3+). The Double Ratchet Algorithm. Revision 4, 2025-11-04. [Official specification](https://signal.org/docs/specifications/doubleratchet/). Sections 2–3 describe the classical Double Ratchet used by this model. The specification also contains separately scoped later constructions.
- **First security analysis of Signal.** Katriel Cohn-Gordon, Cas Cremers, Benjamin Dowling, Luke Garratt, Douglas Stebila. A Formal Security Analysis of the Signal Messaging Protocol. IEEE European Symposium on Security and Privacy (EuroS&P), 2017. [doi:10.1109/eurosp.2017.27](https://doi.org/10.1109/eurosp.2017.27). Models Signal’s key agreement and Double Ratchet as a multi-stage key exchange whose ratcheting gives post-compromise security, the property the Break-In Recovery exhibit shows, and proves the protocol’s core secure in that model.
- **Attacks on the Double Ratchet’s forward secrecy.** Vincent Cheval, Charlie Jacomme, Jessica Richards. Automated Formal Analysis of Signal’s Double Ratchet: Attacks, Fixes and Security Proofs. IEEE Symposium on Security and Privacy (S&P), 2026. [doi:10.1109/sp63933.2026.00120](https://doi.org/10.1109/sp63933.2026.00120). Analyses the whole Double Ratchet, out-of-order delivery included, proves post-compromise security, and reports three attacks, one in the specification and two in Signal’s main implementation, that weakened or broke forward secrecy and were then fixed; the research note under How It Works says where this lab stands on each.
- **Clone attack on post-compromise security in deployed apps.** Cas Cremers, Jaiden Fairoze, Benjamin Kiesl, Aurora Naska. Clone Detection in Secure Messaging: Improving Post-Compromise Security in Practice. ACM Conference on Computer and Communications Security (CCS), 2020. [doi:10.1145/3372297.3423354](https://doi.org/10.1145/3372297.3423354). Steals a user’s full state, identity keys included, and finds that most deployed Double Ratchet apps still let the clone impersonate the user, the gap between the protocol-level recovery of the Break-In Recovery exhibit and real apps; it then gives a modified ratchet that detects cloning.
- **Off-the-Record Messaging, the forerunner.** Nikita Borisov, Ian Goldberg, Eric Brewer. Off-the-Record Communication, or, Why Not To Use PGP. ACM Workshop on Privacy in the Electronic Society (WPES), 2004. [doi:10.1145/1029179.1029200](https://doi.org/10.1145/1029179.1029200). Argues that private conversations need perfect forward secrecy and repudiability rather than long-lived keys, and presents the off-the-record messaging protocol that this lab’s credits name as the Double Ratchet’s forerunner.
- **X25519 primitive.** A. Langley, M. Hamburg, S. Turner. Elliptic Curves for Security. RFC 7748, RFC Editor, 2016. [doi:10.17487/RFC7748](https://doi.org/10.17487/RFC7748). The curve function used by the classical ratchet.
- **HKDF primitive.** Hugo Krawczyk, Pasi Eronen. HMAC-based Extract-and-Expand Key Derivation Function (HKDF). RFC 5869, 2010. [doi:10.17487/RFC5869](https://doi.org/10.17487/RFC5869). The key-derivation function for the root and message-key chains.
- **Hybrid setup component.** National Institute of Standards and Technology (US). Module-lattice-based key-encapsulation mechanism standard. FIPS 203, National Institute of Standards and Technology (U.S.), 2024. [doi:10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203). The ML-KEM standard for the optional session setup; the ongoing message ratchet is separately scoped.
- **GCM authenticated encryption.** Morris J. Dworkin. Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC. NIST SP 800-38D, 2007. [doi:10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D). The authenticated-encryption specification for the message layer’s AES-GCM ciphertext, associated data and tag. It complements the Double Ratchet state and key-derivation specifications, and does not by itself establish messenger interoperability.

<!-- END GENERATED FURTHER READING -->

The page and this list share `ratchet-wire/src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](ratchet-wire/docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [PQXDH Wire](https://systemslibrarian.github.io/crypto-lab-pqxdh-wire/)
- [X3DH Wire](https://systemslibrarian.github.io/crypto-lab-x3dh-wire/)
- [MLS Group](https://systemslibrarian.github.io/crypto-lab-mls-group/)
- [Noise Pipe](https://systemslibrarian.github.io/crypto-lab-noise-pipe/)
- [Key Exchange](https://systemslibrarian.github.io/crypto-lab-key-exchange/)
- [SSH Handshake](https://systemslibrarian.github.io/crypto-lab-ssh-handshake/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
