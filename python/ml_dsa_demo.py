#!/usr/bin/env python3
"""
ML-DSA (Module-Lattice-Based Digital Signature Standard, FIPS 204) Demo.
This script demonstrates key generation, key serialization/deserialization,
signing, and verification using the standard python-cryptography library.
"""

import sys
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives import serialization

def run_demo():
    print("=== ML-DSA (FIPS 204) Cryptography Demo in Python ===")
    
    # 1. Load the shared ML-DSA-65 key pair from the repository root (relative to script location)
    import os
    script_dir = os.path.dirname(os.path.abspath(__file__))
    priv_path = os.path.join(script_dir, "..", "private_key.seed")
    pub_path = os.path.join(script_dir, "..", "public_key.pub")

    print("\nLoading master ML-DSA-65 key pair from repository root...")
    try:
        with open(priv_path, "rb") as f:
            priv_seed_bytes = f.read()
        with open(pub_path, "rb") as f:
            pub_key_bytes = f.read()
        print("Keys loaded from root directory successfully!")
    except FileNotFoundError:
        print(f"Error: Master key files not found. Expected at: {os.path.abspath(priv_path)}")
        sys.exit(1)
    
    print(f"Private Key Seed length: {len(priv_seed_bytes)} bytes")
    print(f"Private Key Seed (hex):  {priv_seed_bytes.hex()[:64]}...")
    print(f"Public Key length:       {len(pub_key_bytes)} bytes")
    print(f"Public Key (hex):        {pub_key_bytes.hex()[:64]}...")

    # 3. Key Deserialization (loading keys from bytes)
    print("\nDeserializing keys from raw bytes...")
    reloaded_private_key = mldsa.MLDSA65PrivateKey.from_seed_bytes(priv_seed_bytes)
    reloaded_public_key = mldsa.MLDSA65PublicKey.from_public_bytes(pub_key_bytes)
    print("Keys reloaded successfully!")

    # 4. Sign a string
    message_str = "ML-DSA is a post-quantum digital signature algorithm standardized in FIPS 204."
    message_bytes = message_str.encode("utf-8")
    
    # Standard ML-DSA signing.
    # Note: ML-DSA also supports an optional context string (up to 255 bytes) for domain separation.
    context = b"MySecureProtocol-V1"
    
    print(f"\nSigning message: '{message_str}'")
    print(f"Using context:    '{context.decode()}'")
    
    signature = reloaded_private_key.sign(message_bytes, context)
    
    # ML-DSA-65 signature is 3300 bytes.
    print(f"Signature length: {len(signature)} bytes")
    print(f"Signature (hex):  {signature.hex()[:64]}...")

    # 5. Verify the signature
    print("\nVerifying signature...")
    try:
        reloaded_public_key.verify(signature, message_bytes, context)
        print("Success! Signature is VALID.")
    except Exception as e:
        print(f"Failure! Signature is INVALID: {e}")

    # 6. Negative test (modifying the message to show verification failure)
    print("\nPerforming negative verification test (tampering with message)...")
    tampered_message_bytes = message_bytes + b"?"
    try:
        reloaded_public_key.verify(signature, tampered_message_bytes, context)
        print("Error: Verification succeeded on a tampered message!")
    except Exception:
        print("Success: Verification correctly failed on a tampered message.")

if __name__ == "__main__":
    run_demo()
