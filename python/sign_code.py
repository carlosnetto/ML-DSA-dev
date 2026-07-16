#!/usr/bin/env python3
import os
import base64
import json
from cryptography.hazmat.primitives.asymmetric import mldsa

def main():
    print("=== Python Code Signer (ML-DSA-65) ===")
    
    script_dir = os.path.dirname(os.path.abspath(__file__))
    priv_path = os.path.join(script_dir, "..", "private_key.seed")
    cert_path = os.path.join(script_dir, "..", "certificate.pem")
    target_path = os.path.join(script_dir, "ml_dsa_demo.py")
    output_path = os.path.join(script_dir, "..", "python_source.sign")
    
    # 1. Load private key seed
    try:
        with open(priv_path, "rb") as f:
            priv_seed = f.read()
        private_key = mldsa.MLDSA65PrivateKey.from_seed_bytes(priv_seed)
        print("Loaded private key.")
    except Exception as e:
        print(f"Error loading private key: {e}")
        return

    # 2. Load certificate
    try:
        with open(cert_path, "r") as f:
            cert_content = f.read()
        print("Loaded certificate.")
    except Exception as e:
        print(f"Error loading certificate: {e}")
        return

    # 3. Read target Python code file
    try:
        with open(target_path, "rb") as f:
            source_content = f.read()
        print(f"Loaded target code: {target_path}")
    except Exception as e:
        print(f"Error loading target code: {e}")
        return

    # 4. Sign target file
    print("Signing Python source code...")
    signature = private_key.sign(source_content)
    signature_b64 = base64.b64encode(signature).decode('utf-8')

    # 5. Create JSON envelope
    envelope = {
        "signer": "Python/cryptography",
        "certificate": cert_content.strip(),
        "signature": signature_b64
    }

    # 6. Save JSON envelope
    with open(output_path, "w") as f:
        json.dump(envelope, f, indent=2)
    
    print(f"Successfully created: {output_path}")

if __name__ == "__main__":
    main()
