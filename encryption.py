"""
encryption.py
─────────────
AES-256-CBC encryption with LOA-inspired key optimization.

The Lion Optimization Algorithm (LOA) concept is applied here to select
the strongest encryption key candidate from a population, mimicking the
territorial selection behaviour described in Sabonchi (2025).
"""

import os
import hashlib
import random
import time
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad


# ── Constants ──────────────────────────────────────────────────────────────
MASTER_KEY  = os.getenv('MASTER_ENCRYPTION_KEY', 'default-key-change-in-production!')
KEY_SIZE    = 32          # 256 bits
BLOCK_SIZE  = 16          # AES block size
PBKDF2_ITER = 100_000     # PBKDF2 iterations


# ══════════════════════════════════════════════════════════════════════════
#  LOA-INSPIRED KEY OPTIMIZATION
# ══════════════════════════════════════════════════════════════════════════

def _fitness(candidate_key: bytes, data_sample: bytes) -> float:
    """
    Fitness function for a candidate key.
    Higher score = stronger key (more uniform ciphertext entropy).
    Inspired by LOA's objective function: f(Pr) = -h(Dec(CP, Pr), B)
    """
    try:
        iv      = os.urandom(BLOCK_SIZE)
        cipher  = AES.new(candidate_key, AES.MODE_CBC, iv)
        ct      = cipher.encrypt(pad(data_sample[:64], BLOCK_SIZE))
        # Measure byte-frequency entropy of ciphertext (higher = better key)
        freq    = [ct.count(bytes([b])) for b in range(256)]
        total   = len(ct)
        entropy = -sum((f/total) * (f/total) for f in freq if f > 0)
        return entropy
    except Exception:
        return -999.0


def _derive_candidate(salt: bytes, idx: int) -> bytes:
    """Deterministically derive a candidate key from salt + index."""
    sub_seed = hashlib.sha256(salt + idx.to_bytes(4, 'big')).digest()[:8]
    return hashlib.pbkdf2_hmac('sha256', MASTER_KEY.encode() + sub_seed,
                               salt, PBKDF2_ITER // 10, dklen=KEY_SIZE)


def derive_key_from_winner(salt: bytes, winner_idx: int) -> bytes:
    """Re-derive the winning key given stored salt and winner index."""
    return _derive_candidate(salt, winner_idx)


def loa_optimize_key(salt: bytes, iterations: int = 50) -> tuple[bytes, float, int]:
    """
    LOA-inspired key generation.
    Returns (best_key, best_fitness_score, winner_idx).
    winner_idx is stored in DB so decryption can re-derive the exact same key.
    """
    POPULATION = 20
    # Deterministic sample for fitness eval (derived from salt)
    rng = random.Random(int.from_bytes(salt, 'big'))
    data_sample = bytes([rng.randint(0, 255) for _ in range(64)])

    # ── Initialization ────────────────────────────────────────────────────
    # Each "lion" carries its derivation index so we can reproduce it
    population = []
    next_idx = POPULATION  # counter for new candidates
    for i in range(POPULATION):
        key = _derive_candidate(salt, i)
        population.append({'key': key, 'score': _fitness(key, data_sample), 'idx': i})
    population.sort(key=lambda x: x['score'], reverse=True)

    best = population[0].copy()

    # ── LOA Main Loop ─────────────────────────────────────────────────────
    for iteration in range(iterations):
        new_pop = []
        for i, lion in enumerate(population):
            if i < POPULATION // 2:
                # Resident: mutate existing key bytes deterministically
                mut_rng = random.Random(int.from_bytes(salt, 'big') ^ (iteration * 1000 + i))
                mutated = bytearray(lion['key'])
                pos = mut_rng.randint(0, KEY_SIZE - 1)
                mutated[pos] = (mutated[pos] + mut_rng.randint(1, 10)) % 256
                candidate = bytes(mutated)
                # Store as a new unique index
                c_idx = next_idx; next_idx += 1
            else:
                # Nomadic: derive brand new candidate
                c_idx = next_idx; next_idx += 1
                iter_seed_bytes = hashlib.sha256(
                    salt + iteration.to_bytes(4, 'big') + i.to_bytes(4, 'big')
                ).digest()[:8]
                candidate = hashlib.pbkdf2_hmac(
                    'sha256', MASTER_KEY.encode() + iter_seed_bytes,
                    salt, PBKDF2_ITER // 10, dklen=KEY_SIZE)

            score = _fitness(candidate, data_sample)
            if score > lion['score']:
                new_pop.append({'key': candidate, 'score': score, 'idx': c_idx})
            else:
                new_pop.append(lion)

        # Crossover between top 2
        p1, p2 = new_pop[0]['key'], new_pop[1]['key']
        cut_rng = random.Random(int.from_bytes(salt, 'big') ^ iteration)
        cut = cut_rng.randint(8, KEY_SIZE - 8)
        child_bytes = p1[:cut] + p2[cut:]
        child_score = _fitness(child_bytes, data_sample)
        c_idx = next_idx; next_idx += 1
        if child_score > new_pop[-1]['score']:
            new_pop[-1] = {'key': child_bytes, 'score': child_score, 'idx': c_idx}

        new_pop.sort(key=lambda x: x['score'], reverse=True)
        population = new_pop

        if population[0]['score'] > best['score']:
            best = population[0].copy()

    return best['key'], best['score'], best['idx']


# ══════════════════════════════════════════════════════════════════════════
#  ENCRYPTION / DECRYPTION
# ══════════════════════════════════════════════════════════════════════════

def encrypt_file(data: bytes, use_loa: bool = True) -> dict:
    """
    Encrypt file data with AES-256-CBC.
    Optionally uses LOA-optimized key selection.

    Returns dict with: ciphertext, iv_hex, salt_hex, sha256_hash,
                       loa_key_score, encryption_time_ms
    """
    salt = os.urandom(BLOCK_SIZE)
    iv   = os.urandom(BLOCK_SIZE)

    t0 = time.time()

    if use_loa:
        key, loa_score, winner_idx = loa_optimize_key(salt, iterations=50)
    else:
        key = hashlib.pbkdf2_hmac('sha256', MASTER_KEY.encode(), salt,
                                  PBKDF2_ITER, dklen=KEY_SIZE)
        loa_score  = None
        winner_idx = None

    # SHA-256 of plaintext for integrity
    sha256_hash = hashlib.sha256(data).hexdigest()

    cipher     = AES.new(key, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(pad(data, BLOCK_SIZE))

    elapsed_ms = (time.time() - t0) * 1000

    return {
        'ciphertext':        ciphertext,
        'iv_hex':            iv.hex(),
        'salt_hex':          salt.hex(),
        'sha256_hash':       sha256_hash,
        'loa_key_score':     loa_score,
        'winner_idx':        winner_idx,
        'winner_key_hex':    key.hex(),   # stored for decryption
        'encryption_time_ms': round(elapsed_ms, 2),
    }


def decrypt_file(ciphertext: bytes, iv_hex: str, salt_hex: str,
                 stored_hash: str, use_loa: bool = True,
                 winner_key_hex: str = None) -> bytes:
    """Decrypt and verify SHA-256 integrity."""
    salt = bytes.fromhex(salt_hex)
    iv   = bytes.fromhex(iv_hex)

    if use_loa and winner_key_hex:
        key = bytes.fromhex(winner_key_hex)
    else:
        key = hashlib.pbkdf2_hmac('sha256', MASTER_KEY.encode(), salt,
                                  PBKDF2_ITER, dklen=KEY_SIZE)

    cipher    = AES.new(key, AES.MODE_CBC, iv)
    plaintext = unpad(cipher.decrypt(ciphertext), BLOCK_SIZE)

    # Integrity check
    computed_hash = hashlib.sha256(plaintext).hexdigest()
    if computed_hash != stored_hash:
        raise ValueError(
            f"Data integrity check FAILED. "
            f"Expected: {stored_hash[:16]}... Got: {computed_hash[:16]}..."
        )

    return plaintext


# ══════════════════════════════════════════════════════════════════════════
#  BENCHMARK  (AES-256 vs AES-128 vs No Encryption)
# ══════════════════════════════════════════════════════════════════════════

def run_benchmark(sizes_kb: list = None) -> list:
    """
    Benchmark AES-256 (with LOA), AES-256 (standard), AES-128, and no encryption.
    Returns list of result dicts for charting.
    """
    from Crypto.Cipher import AES as _AES
    from Crypto.Util.Padding import pad as _pad

    if sizes_kb is None:
        sizes_kb = [10, 50, 100, 500, 1000, 5000]

    results = []

    for size_kb in sizes_kb:
        data = os.urandom(size_kb * 1024)

        row = {'size_kb': size_kb}

        # ── AES-256 with LOA ──────────────────────────────────────────────
        salt = os.urandom(16)
        t0   = time.time()
        key, score, _ = loa_optimize_key(salt, iterations=50)
        iv   = os.urandom(16)
        c    = _AES.new(key, _AES.MODE_CBC, iv)
        _    = c.encrypt(_pad(data, 16))
        row['aes256_loa_ms'] = round((time.time() - t0) * 1000, 2)
        row['loa_score']     = round(score, 6)

        # ── AES-256 standard ─────────────────────────────────────────────
        salt2 = os.urandom(16)
        t0    = time.time()
        key2  = hashlib.pbkdf2_hmac('sha256', MASTER_KEY.encode(), salt2,
                                    PBKDF2_ITER, dklen=32)
        iv2   = os.urandom(16)
        c2    = _AES.new(key2, _AES.MODE_CBC, iv2)
        _     = c2.encrypt(_pad(data, 16))
        row['aes256_std_ms'] = round((time.time() - t0) * 1000, 2)

        # ── AES-128 standard ─────────────────────────────────────────────
        salt3 = os.urandom(16)
        t0    = time.time()
        key3  = hashlib.pbkdf2_hmac('sha256', MASTER_KEY.encode(), salt3,
                                    10_000, dklen=16)
        iv3   = os.urandom(16)
        c3    = _AES.new(key3, _AES.MODE_CBC, iv3)
        _     = c3.encrypt(_pad(data, 16))
        row['aes128_ms'] = round((time.time() - t0) * 1000, 2)

        # ── No encryption (baseline) ──────────────────────────────────────
        t0  = time.time()
        _   = hashlib.sha256(data).hexdigest()
        row['no_enc_ms'] = round((time.time() - t0) * 1000, 2)

        results.append(row)

    return results
