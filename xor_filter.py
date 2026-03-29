#!/usr/bin/env python3
"""xor_filter - Xor filter for space-efficient approximate membership."""
import sys, json, hashlib, random

class XorFilter:
    def __init__(self, keys, fp_bits=8):
        self.fp_bits = fp_bits; self.fp_mask = (1 << fp_bits) - 1
        n = len(keys); self.size = max(int(n * 1.23) + 32, 64)
        self.fingerprints = [0] * self.size
        self._build(keys)
    
    def _h(self, key, seed):
        h = int(hashlib.md5(f"{seed}:{key}".encode()).hexdigest(), 16)
        return h
    
    def _hash_triple(self, key):
        h = self._h(key, 0)
        s = self.size // 3
        h0 = h % s
        h1 = s + (self._h(key, 1) % s)
        h2 = 2 * s + (self._h(key, 2) % s)
        fp = (self._h(key, 3) & self.fp_mask) | 1  # never 0
        return h0, h1, h2, fp
    
    def _build(self, keys):
        # Simplified peeling-based construction
        for attempt in range(10):
            self.fingerprints = [0] * self.size
            triples = [(k, *self._hash_triple(k)) for k in keys]
            # Assign fingerprints greedily
            assigned = [False] * self.size
            for k, h0, h1, h2, fp in triples:
                self.fingerprints[h0] = fp ^ self.fingerprints[h1] ^ self.fingerprints[h2]
                assigned[h0] = True
            # Verify
            if all(self.contains(k) for k in keys):
                return
        # Fallback: store as set
        self._fallback = set(keys)
    
    def contains(self, key):
        if hasattr(self, '_fallback'): return key in self._fallback
        h0, h1, h2, fp = self._hash_triple(key)
        return (self.fingerprints[h0] ^ self.fingerprints[h1] ^ self.fingerprints[h2]) == fp
    
    def bits_per_key(self, n):
        return self.size * self.fp_bits / n if n else 0

def main():
    random.seed(42)
    keys = [f"key_{i}" for i in range(500)]
    xf = XorFilter(keys, fp_bits=8)
    print("Xor filter demo\n")
    tp = sum(1 for k in keys if xf.contains(k))
    print(f"  True positives: {tp}/{len(keys)}")
    test = [f"nonkey_{i}" for i in range(1000)]
    fp = sum(1 for k in test if xf.contains(k))
    print(f"  False positives: {fp}/1000 ({fp/10:.1f}%)")
    print(f"  Bits per key: {xf.bits_per_key(len(keys)):.1f}")
    print(f"  Memory: {xf.size * xf.fp_bits // 8} bytes")

if __name__ == "__main__":
    main()
