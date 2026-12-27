"""X25519 in plain Python, for this classroom game only.

This code is slow, and the time it needs depends on the private key. Never use it for real data.
It follows RFC 7748, sections 5 and 6.1. The kit's tests compare it with the values published there.
"""

import secrets

P = 2**255 - 19  # coordinates are numbers below this prime


def x25519(private_key, public_key):
    """The 32-byte DH value of one private and one public key. All zeros is refused."""
    k = int.from_bytes(private_key, "little") & (2**254 - 8) | 2**254
    u = int.from_bytes(public_key, "little") % 2**255
    x2, z2, x3, z3, swapped = 1, 0, u, 1, 0
    for position in reversed(range(255)):
        bit = k >> position & 1
        if bit != swapped:
            x2, z2, x3, z3 = x3, z3, x2, z2
        swapped = bit
        a, b, c, d = x2 + z2, x2 - z2, x3 + z3, x3 - z3
        aa, bb, da, cb = a * a % P, b * b % P, d * a, c * b
        e = aa - bb
        x3, z3 = (da + cb) ** 2 % P, u * (da - cb) ** 2 % P
        x2, z2 = aa * bb % P, e * (aa + 121665 * e) % P
    if swapped:
        x2, z2 = x3, z3
    value = x2 * pow(z2, P - 2, P) % P
    if value == 0:
        raise ValueError("the DH value is all zeros")
    return value.to_bytes(32, "little")


def public_key(private_key):
    return x25519(private_key, (9).to_bytes(32, "little"))


def new_key_pair():
    """A fresh pair (private key, public key)."""
    private_key = secrets.token_bytes(32)
    return private_key, public_key(private_key)
