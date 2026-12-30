"""Reference for mr-chain: emission by eras and weight W = S^0.4 × B^0.6 with Python integers.

Usage: python3 reference/chain_ref.py            checks and shows a summary
       python3 reference/chain_ref.py --write    also regenerates the vectors in mr-chain/tests/
"""
import os, random, sys
from fractions import Fraction

UNIT = 10**8                    # vals per MRMR
CAP = 21_400_000 * UNIT
REWARDS = CAP * 80 // 100
ERA = 1461                      # 24 h epochs in 4 years

def era_amount(k):              # the series telescopes: it adds up to exactly REWARDS
    return REWARDS // 2**k - REWARDS // 2**(k + 1)

def before(epoch):              # direct sum era by era (the Rust version uses the closed form)
    era, within = divmod(epoch, ERA)
    return sum(era_amount(k) for k in range(era)) + int(Fraction(era_amount(era) * within, ERA))

def scheduled(epoch): return before(epoch + 1) - before(epoch)

def root5(n):                   # integer Newton (the Rust version uses bitwise bisection)
    if n == 0: return 0
    x = 1 << -(-n.bit_length() // 5)
    while True:
        y = (4 * x + n // x**4) // 5
        if y >= x: return x
        x = y

def weight(s, b):
    w = root5(s**2 * b**3)
    assert w**5 <= s**2 * b**3 < (w + 1)**5
    return w

assert sum(era_amount(k) for k in range(64)) == REWARDS
assert [era_amount(k) // UNIT for k in range(3)] == [8_560_000, 4_280_000, 2_140_000]

if __name__ == "__main__":
    r = random.Random(1712)
    epochs = [0, 1, 2, 729, 1460, 1461, 1462, 2921, 2922, 14609, 14610, 50 * ERA + 7]
    pairs = [(25 * UNIT, 10**12), (CAP, 2**63), (1, 2**64 - 1), (2**64 - 1, 1)]
    pairs += [(r.getrandbits(r.randint(1, 64)), r.getrandbits(r.randint(1, 64))) for _ in range(60)]
    print("emission of epoch 0:", scheduled(0) / UNIT, "MRMR")
    if "--write" in sys.argv:
        out = os.path.join(os.path.dirname(__file__), "..", "mr-chain", "tests")
        with open(os.path.join(out, "vectors_emission.in"), "w") as f:
            f.write("[\n" + "".join(f"    ({e}u64, {scheduled(e)}u128),\n" for e in epochs) + "]\n")
        with open(os.path.join(out, "vectors_weight.in"), "w") as f:
            f.write("[\n" + "".join(f"    ({s}u64, {b}u64, {weight(s, b)}u64),\n" for s, b in pairs) + "]\n")
        print("vectors written")
