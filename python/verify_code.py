#!/usr/bin/env python3
import os
import base64
import json
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import mldsa

def main():
    print("=== Python ML-DSA Signature Validator (Verifying Java's Signature) ===")
    
    script_dir = os.path.dirname(os.path.abspath(__file__))
    sign_path = os.path.join(script_dir, "..", "java_source.sign")
    target_path = os.path.join(script_dir, "ml_dsa_demo.py")
    
    # 1. Read target Python code file
    try:
        with open(target_path, "rb") as f:
            target_bytes = f.read()
        print(f"Loaded target code to verify: {target_path}")
    except Exception as e:
        print(f"Error loading target code: {e}")
        return

    # 2. Read and parse JSON envelope
    try:
        with open(sign_path, "r") as f:
            envelope = json.load(f)
        print(f"Loaded Java signature envelope: {sign_path}")
    except Exception as e:
        print(f"Error loading signature envelope: {e}")
        return

    print(f"Signer claimed in envelope: {envelope['signer']}")

    # 3. Load Certificate and Public Key
    try:
        cert = x509.load_pem_x509_certificate(envelope["certificate"].encode('utf-8'))
        public_key = cert.public_key()
        print("Extracted ML-DSA-65 Public Key from certificate.")
        print(f"Subject: {cert.subject.rfc4514_string()}")
    except Exception as e:
        print(f"Error extracting certificate public key: {e}")
        return

    # 4. Decode signature and verify
    try:
        signature_bytes = base64.b64decode(envelope["signature"])
        print("Verifying signature using Python cryptography...")
        public_key.verify(signature_bytes, target_bytes)
        print("\nSUCCESS! Java's signature on Python code is VALID.")
    except Exception as e:
        print(f"\nFAILURE! Java's signature on Python code is INVALID: {e}")

if __name__ == "__main__":
    main()
