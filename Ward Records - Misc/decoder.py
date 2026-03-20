#!/usr/bin/env python3
"""
WARD RECORDS MANAGEMENT SYSTEM v0.3.1 - DECODER
Proprietary patient data deserialiser — Ashwood Asylum, Internal Use Only

Usage:
    python decoder.py <input_file> <output_file>

Decodes .ward archive format files back into plaintext patient records.

DO NOT DISTRIBUTE THIS SOFTWARE OUTSIDE THE FACILITY.
"""

import sys
import os
import math

# ── Scramble Layer ──────────────────────────────────────────────────────────
# Reverse of the position-dependent byte scramble

SCATTER_MUL = 37
SCATTER_OFF = 13

def _descramble(data: bytes) -> bytes:
    """Reverse the position-dependent XOR scramble"""
    return bytes([b ^ ((i * SCATTER_MUL + SCATTER_OFF) % 256)
                  for i, b in enumerate(data)])


# ── Bit Permutation Layer ────────────────────────────────────────────────────
# Reverse of nibble swap + left bit-rotation

def _bit_unpermute(data: bytes) -> bytes:
    """Reverse the bit permutation (rotate right 3, then swap nibbles)"""
    out = []
    for b in data:
        # Reverse the left rotate by 3: rotate right 3
        r = ((b >> 3) | ((b & 0x07) << 5)) & 0xFF
        # Swap nibbles back
        s = ((r & 0x0F) << 4) | ((r & 0xF0) >> 4)
        out.append(s)
    return bytes(out)


# ── Archive Framing ──────────────────────────────────────────────────────────
# Extract payload from .ward container format and verify checksum

WARD_MAGIC    = bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0xFF])
WARD_CHECKSUM = bytes([0xCA, 0xFE, 0xBA, 0xBE])
NONCE_SEED    = 0xDEAD
NONCE_LEN     = 16
MAGIC_LEN     = len(WARD_MAGIC)
CHECKSUM_LEN  = len(WARD_CHECKSUM)

_LCG_A = 6364136223846793005
_LCG_C = 1442695040888963407
_LCG_M = 2 ** 64

def _lcg_nonce(seed: int = NONCE_SEED, n: int = NONCE_LEN) -> bytes:
    """Generate the same nonce as the encoder for verification"""
    state = seed
    out   = []
    for _ in range(n):
        state = (_LCG_A * state + _LCG_C) % _LCG_M
        out.append(state & 0xFF)
    return bytes(out)

def _unframe(framed_data: bytes) -> bytes:
    """Extract payload and verify magic and checksum"""
    if len(framed_data) < MAGIC_LEN + NONCE_LEN + CHECKSUM_LEN:
        raise ValueError("Data too short to be a valid .ward archive")
    
    # Check magic
    if framed_data[:MAGIC_LEN] != WARD_MAGIC:
        raise ValueError("Invalid magic bytes - not a .ward archive")
    
    # Check nonce (optional verification)
    expected_nonce = _lcg_nonce()
    actual_nonce = framed_data[MAGIC_LEN:MAGIC_LEN + NONCE_LEN]
    if actual_nonce != expected_nonce:
        print("[!] Warning: Nonce mismatch - file may be corrupted or tampered with")
    
    # Check checksum
    if framed_data[-CHECKSUM_LEN:] != WARD_CHECKSUM:
        raise ValueError("Invalid checksum - file may be corrupted")
    
    # Extract payload (skip magic and nonce, remove checksum)
    payload_start = MAGIC_LEN + NONCE_LEN
    payload_end = len(framed_data) - CHECKSUM_LEN
    return framed_data[payload_start:payload_end]


# ── Symbol Encoding Layer ────────────────────────────────────────────────────
# Decode base-75 encoded data

_ALPHA_SEED = 0x539   # DO NOT CHANGE — matches encoder

def _mulberry32(seed: int):
    """Same PRNG as encoder"""
    def _next():
        nonlocal seed
        seed  = (seed + 0x6D2B79F5) & 0xFFFFFFFF
        t     = seed ^ (seed >> 15)
        t     = (t * (t | 1)) & 0xFFFFFFFF
        t    ^= t + (((t ^ (t >> 7)) | 0x3C6EF35F) & 0xFFFFFFFF)
        return t & 0xFFFFFFFF
    return _next

def _build_alphabet(seed: int = _ALPHA_SEED) -> bytes:
    """Build the same shuffled alphabet as encoder"""
    chars = list(range(0x21, 0x7F))   # 94 printable ASCII characters
    rng   = _mulberry32(seed)
    for i in range(len(chars) - 1, 0, -1):
        j = rng() % (i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    return bytes(chars[:75])

def _decode(encoded_data: bytes, alphabet: bytes) -> bytes:
    """Decode base-75 encoded data back to bytes"""
    # Create reverse lookup table
    rev_alphabet = {alphabet[i]: i for i in range(len(alphabet))}
    
    # Count leading zeros (encoded as alphabet[0])
    leading_zeros = 0
    for b in encoded_data:
        if b == alphabet[0]:
            leading_zeros += 1
        else:
            break
    
    # Decode the rest
    value = 0
    for b in encoded_data[leading_zeros:]:
        if b not in rev_alphabet:
            raise ValueError(f"Invalid character in encoded data: {chr(b)}")
        value = value * 75 + rev_alphabet[b]
    
    # Convert to bytes
    if value == 0 and leading_zeros == 0:
        return b''
    
    # Determine number of bytes needed
    byte_length = math.ceil(value.bit_length() / 8) + leading_zeros
    result = value.to_bytes(byte_length - leading_zeros, 'big')
    
    # Add back leading zeros
    return b'\x00' * leading_zeros + result


# ── Pipeline ─────────────────────────────────────────────────────────────────

def decode(encoded_data: bytes) -> bytes:
    """Main decoding pipeline - reverses the encoder steps"""
    try:
        # Step 1: Decode from base-75
        alphabet = _build_alphabet()
        step1 = _decode(encoded_data, alphabet)
        
        # Step 2: Remove framing (verify magic and checksum)
        step2 = _unframe(step1)
        
        # Step 3: Reverse bit permutation
        step3 = _bit_unpermute(step2)
        
        # Step 4: Reverse scramble
        step4 = _descramble(step3)
        
        return step4
        
    except Exception as e:
        raise ValueError(f"Decoding failed: {e}")


# ── Entry Point ───────────────────────────────────────────────────────────────

if __name__ == '__main__':
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(1)

    src, dst = sys.argv[1], sys.argv[2]

    if not os.path.exists(src):
        print(f"[!] Input file not found: {src}")
        sys.exit(1)

    with open(src, 'rb') as f:
        data = f.read()

    try:
        decoded = decode(data)
    except ValueError as e:
        print(f"[!] Decoding failed: {e}")
        sys.exit(1)

    with open(dst, 'wb') as f:
        f.write(decoded)

    print(f"[+] Decoded {len(data)} chars → {len(decoded)} bytes ({dst})")
