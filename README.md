# eip4399-prevrandao-sim

A tiny, dependency-free Python simulator of **EIP-4399**, which repurposed
the old `DIFFICULTY` opcode (`0x44`) at the Merge: it now returns
`PREVRANDAO`, the beacon chain's RANDAO mix of the previous block, as a
uint256 that contracts can use as a cheap, weak source of randomness.

## What's modeled

- **RANDAO mix updates** — each proposer's reveal (a deterministic BLS
  signature in the real protocol) is hashed and XOR-ed into the mix:
  `mix' = mix XOR sha256(reveal)`. A reveal cannot be re-rolled.
- **Fork-dependent opcode value** — pre-merge `0x44` pushes PoW difficulty;
  post-merge it pushes the mix and ignores difficulty entirely (gas: 2).
- **Chain simulation** — blocks expose the *previous* block's mix, so the
  first block sees the zero mix.
- **Consuming randomness** — the classic `prevrandao % entrants` pick, the
  (tiny, for 256 bits) modulo bias behind it, and hashing several blocks'
  mixes together for a draw nobody can know when entries close.
- **Withholding bias** — a proposer who dislikes the outcome can withhold
  their block, so `k` colluding consecutive proposers choose among up to
  `2**k` candidate outcomes. `forced_win_probability` estimates the effect
  (one withholder turns a 1% win into ~1.99%); `entropy_bits` tracks the
  worst-case entropy left.

## Usage

```bash
python3 eip4399.py            # demo chain + bias numbers
python3 -m doctest eip4399.py # 30 doctests
```

```python
from eip4399 import simulate_chain, pick_winner, forced_win_probability

blocks = simulate_chain([("alice", b"r1"), ("bob", b"r2")])
winner = pick_winner(blocks[1].prevrandao, entrants=100)
```

## Caveat

PREVRANDAO is fine for low-stakes randomness (NFT trait rolls, tie-breaks).
For anything valuable, the withholding bias above is exactly why protocols
reach for commit-reveal schemes or verifiable randomness oracles instead.
