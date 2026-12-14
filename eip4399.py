"""EIP-4399 PREVRANDAO simulator in pure Python.

EIP-4399 (Paris / The Merge) repurposed the old DIFFICULTY opcode (0x44):
instead of proof-of-work difficulty it now returns the beacon chain's
RANDAO mix of the previous block -- a 256-bit value that contracts can use
as a cheap, weak source of randomness.

How the mix evolves (simplified here): every block proposer contributes a
RANDAO reveal (a BLS signature over the epoch, deterministic for that
validator, so it cannot be re-rolled). The mix is updated by XOR-ing the
previous mix with the hash of the reveal:

    mix' = mix XOR sha256(reveal)

This module models that update, the opcode's fork-dependent meaning, the
usual ways contracts consume the value (modulo picks, hashing several
blocks together), and the known bias: a proposer who dislikes the outcome
can withhold their block, so k colluding consecutive proposers get up to
2**k candidate outcomes to choose from.

Run the doctests with:  python3 -m doctest eip4399.py -v
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

OPCODE = 0x44
OPCODE_GAS = 2  # same base cost DIFFICULTY had

ZERO_MIX = b"\x00" * 32


def _check_mix(mix: bytes) -> bytes:
    if len(mix) != 32:
        raise ValueError(f"prevrandao must be 32 bytes, got {len(mix)}")
    return mix


def randao_mix(previous_mix: bytes, reveal: bytes) -> bytes:
    """One RANDAO update: XOR the mix with sha256(reveal).

    >>> randao_mix(ZERO_MIX, b"validator-7-epoch-100").hex()[:16]
    'd87c4b8ab1e696f0'
    >>> randao_mix(ZERO_MIX, b"a") == hashlib.sha256(b"a").digest()
    True
    >>> randao_mix(b"short", b"a")
    Traceback (most recent call last):
    ...
    ValueError: prevrandao must be 32 bytes, got 5
    """
    _check_mix(previous_mix)
    hashed = hashlib.sha256(reveal).digest()
    return bytes(a ^ b for a, b in zip(previous_mix, hashed))


def opcode_value(*, post_merge: bool, difficulty: int, mix: bytes) -> int:
    """What opcode 0x44 pushes, before vs after the Merge.

    Pre-merge it is the PoW difficulty; post-merge (EIP-4399) it is the
    RANDAO mix as a uint256, and difficulty is ignored entirely.

    >>> opcode_value(post_merge=False, difficulty=12345, mix=ZERO_MIX)
    12345
    >>> opcode_value(post_merge=True, difficulty=12345, mix=b"\\xff" * 32)
    115792089237316195423570985008687907853269984665640564039457584007913129639935
    >>> opcode_value(post_merge=True, difficulty=0, mix=ZERO_MIX)
    0
    """
    if not post_merge:
        return difficulty
    return int.from_bytes(_check_mix(mix), "big")


@dataclass(frozen=True)
class Block:
    number: int
    proposer: str
    prevrandao: bytes  # mix of the *previous* block, as contracts see it


def simulate_chain(reveals: list[tuple[str, bytes]], start_block: int = 1) -> list[Block]:
    """Build blocks from (proposer, reveal) pairs.

    The first block sees the zero mix; each block's reveal updates the mix
    that the *next* block exposes as PREVRANDAO.

    >>> blocks = simulate_chain([("alice", b"r1"), ("bob", b"r2")])
    >>> [b.number for b in blocks]
    [1, 2]
    >>> blocks[0].prevrandao == ZERO_MIX
    True
    >>> blocks[1].prevrandao == hashlib.sha256(b"r1").digest()
    True
    >>> simulate_chain([])
    []
    """
    blocks: list[Block] = []
    mix = ZERO_MIX
    for i, (proposer, reveal) in enumerate(reveals):
        blocks.append(Block(start_block + i, proposer, mix))
        mix = randao_mix(mix, reveal)
    return blocks


def pick_winner(mix: bytes, entrants: int) -> int:
    """The classic (and slightly biased) ``prevrandao % entrants`` pick.

    >>> pick_winner((10).to_bytes(32, "big"), 4)
    2
    >>> pick_winner(ZERO_MIX, 100)
    0
    >>> pick_winner(ZERO_MIX, 0)
    Traceback (most recent call last):
    ...
    ValueError: entrants must be positive
    """
    if entrants <= 0:
        raise ValueError("entrants must be positive")
    return int.from_bytes(_check_mix(mix), "big") % entrants


def modulo_bias(entrants: int, bits: int = 256) -> float:
    """Probability gap between the luckiest and unluckiest entrant.

    With 2**bits equally likely mixes, residues below ``2**bits % entrants``
    get one extra winning mix. The gap is tiny for 256 bits but real for
    small ``bits`` (e.g. using only the low byte).

    >>> modulo_bias(4)          # power of two: perfectly fair
    0.0
    >>> round(modulo_bias(3, bits=8), 6)
    0.003906
    >>> modulo_bias(1)
    0.0
    """
    if entrants <= 0:
        raise ValueError("entrants must be positive")
    total = 1 << bits
    base, extra = divmod(total, entrants)
    if extra == 0:
        return 0.0
    return (base + 1) / total - base / total


def combine(mixes: list[bytes]) -> bytes:
    """Hash several blocks' mixes together for a less biasable draw.

    Waiting for a mix from a block *after* entries close means no entrant
    (or single proposer) knows the outcome when they commit.

    >>> combine([ZERO_MIX]) == hashlib.sha256(b"prevrandao:" + ZERO_MIX).digest()
    True
    >>> combine([ZERO_MIX, ZERO_MIX]) != combine([ZERO_MIX])
    True
    >>> combine([])
    Traceback (most recent call last):
    ...
    ValueError: need at least one mix
    """
    if not mixes:
        raise ValueError("need at least one mix")
    h = hashlib.sha256(b"prevrandao:")
    for mix in mixes:
        h.update(_check_mix(mix))
    return h.digest()


def grinding_options(colluding_proposers: int) -> int:
    """Candidate outcomes k consecutive colluding proposers can choose from.

    Each proposer may publish or withhold their block, doubling the set of
    mixes the next block can expose: 2**k options.

    >>> [grinding_options(k) for k in range(5)]
    [1, 2, 4, 8, 16]
    >>> grinding_options(-1)
    Traceback (most recent call last):
    ...
    ValueError: colluding_proposers must be >= 0
    """
    if colluding_proposers < 0:
        raise ValueError("colluding_proposers must be >= 0")
    return 1 << colluding_proposers


def forced_win_probability(base_probability: float, colluding_proposers: int) -> float:
    """Chance at least one of the 2**k candidate outcomes is a "win".

    Models the candidates as independent draws -- the standard back-of-the
    -envelope estimate for RANDAO withholding bias.

    >>> forced_win_probability(0.5, 0)
    0.5
    >>> forced_win_probability(0.5, 1)   # publish or withhold
    0.75
    >>> round(forced_win_probability(0.01, 4), 4)
    0.1485
    >>> forced_win_probability(0.0, 10)
    0.0
    >>> forced_win_probability(1.5, 1)
    Traceback (most recent call last):
    ...
    ValueError: base_probability must be in [0, 1]
    """
    if not 0.0 <= base_probability <= 1.0:
        raise ValueError("base_probability must be in [0, 1]")
    options = grinding_options(colluding_proposers)
    return 1.0 - (1.0 - base_probability) ** options


def entropy_bits(colluding_proposers: int) -> int:
    """Worst-case unpredictable bits left after withholding bias.

    Each colluding proposer can shave roughly one bit of entropy off the
    256-bit mix by choosing between two outcomes.

    >>> entropy_bits(0)
    256
    >>> entropy_bits(10)
    246
    >>> entropy_bits(999)
    0
    """
    if colluding_proposers < 0:
        raise ValueError("colluding_proposers must be >= 0")
    return max(0, 256 - colluding_proposers)


if __name__ == "__main__":
    chain = simulate_chain(
        [("alice", b"alice-epoch-1"), ("bob", b"bob-epoch-1"), ("carol", b"carol-epoch-1")]
    )
    for block in chain:
        print(
            f"block {block.number} proposer={block.proposer} "
            f"prevrandao=0x{block.prevrandao.hex()[:16]}... "
            f"winner-of-100={pick_winner(block.prevrandao, 100)}"
        )
    print(f"one withholding proposer turns a 1% win into "
          f"{forced_win_probability(0.01, 1):.2%}")
