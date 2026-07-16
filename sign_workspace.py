#!/usr/bin/env python3
import os
import base64
from cryptography.hazmat.primitives.asymmetric import mldsa

def main():
    print("=== Workspace ML-DSA-65 Signing Script ===")
    
    # 1. Generate key pair
    print("\nGenerating ML-DSA-65 key pair...")
    private_key = mldsa.MLDSA65PrivateKey.generate()
    public_key = private_key.public_key()
    
    # 2. Save keys in the root of the repository
    with open("private_key.seed", "wb") as f:
        f.write(private_key.private_bytes_raw())
    with open("public_key.pub", "wb") as f:
        f.write(public_key.public_bytes_raw())
    print("Saved keys to private_key.seed and public_key.pub in the repository root.")
    
    # 3. Define paths to sign
    files_to_sign = {
        "java": "java/src/main/java/com/example/MLDSADemo.java",
        "python": "python/ml_dsa_demo.py",
        "go": "go/ml_dsa_demo.go"
    }
    
    # Context string for domain separation
    context = b"WorkspaceSignature-V1"
    
    # 4. Sign and write source.sign files
    for directory, filepath in files_to_sign.items():
        if not os.path.exists(filepath):
            print(f"Warning: {filepath} not found. Skipping...")
            continue
            
        print(f"\nSigning {filepath}...")
        with open(filepath, "rb") as f:
            file_content = f.read()
            
        signature = private_key.sign(file_content, context)
        sig_b64 = base64.b64encode(signature).decode('utf-8')
        
        sign_file_path = os.path.join(directory, "source.sign")
        with open(sign_file_path, "w") as f:
            f.write(sig_b64)
        print(f"Created: {sign_file_path}")
        print(f"Base64 Signature (first 64 chars): {sig_b64[:64]}...")
        
        # Verify to ensure everything is correct
        public_key.verify(signature, file_content, context)
        print(f"Successfully verified signature for {filepath}.")

if __name__ == "__main__":
    main()
