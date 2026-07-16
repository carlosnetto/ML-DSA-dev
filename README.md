# Post-Quantum Cryptography: ML-DSA (FIPS 204) Workspace Demo

This repository demonstrates the use of the **ML-DSA** (Module-Lattice-Based Digital Signature Algorithm) standard defined in **NIST FIPS 204**. 

It provides functional implementations in **Java (Bouncy Castle)**, **Python (cryptography library)**, and **Go (Cloudflare CIRCL)**.

All examples use the recommended **ML-DSA-65** parameter set (equivalent to AES-192 security level).

---

## Directory Structure

```
ML-DSA-dev/
├── private_key.seed    # Master private key seed (32 bytes)
├── public_key.pub      # Master public key (1,952 bytes)
├── certificate.pem     # Self-signed X.509 Certificate wrapping the public key
│
├── python_source.sign  # JSON signature envelope created by Python
├── go_source.sign      # JSON signature envelope created by Go
├── java_source.sign    # JSON signature envelope created by Java
│
├── java/               # Java Maven project using Bouncy Castle
│   ├── pom.xml
│   └── src/main/java/com/example/
│       ├── MLDSADemo.java   # General signing and verification demo
│       ├── SignCode.java     # Script to sign Python code file
│       └── VerifyCode.java   # Script to verify Go's signature
│
├── python/             # Python scripts
│   ├── venv/           # Python virtual environment
│   ├── ml_dsa_demo.py  # General signing and verification demo
│   ├── sign_code.py    # Script to sign Python code file
│   └── verify_code.py  # Script to verify Java's signature
│
├── go/                 # Go module using CIRCL
│   ├── go.mod
│   ├── go.sum
│   ├── ml_dsa_demo.go  # General signing and verification demo
│   ├── sign_code.go    # Script to sign Python code file
│   └── verify_code.go  # Script to verify Python's signature
│
├── sign_workspace.py   # Script used to generate keys and base64 signatures
└── README.md           # This file
```

---

## Shared Key Pair and X.509 Certificate

To prove cross-platform interoperability, all programs load and share the same cryptographic keys at the root of the repository:
*   **`private_key.seed`**: The raw 32-byte seed from which the private key is expanded.
*   **`public_key.pub`**: The raw 1,952-byte public key.
*   **`certificate.pem`**: A self-signed X.509 certificate wrapping the public key, generated using the OID for ML-DSA-65.

---

## Verification Rotation

The code signing scripts demonstrate a full validation ring/rotation across the three development stacks:

```
[Go Code Signer]   --> creates go_source.sign   --> Verified by [Java Validator]
[Python Code Signer] --> creates python_source.sign --> Verified by [Go Validator]
[Java Code Signer]   --> creates java_source.sign   --> Verified by [Python Validator]
```

### JSON Envelope Format
All signers write their output using a shared JSON structure containing the signer's identity, the base64-encoded signature, and the PEM certificate:
```json
{
  "signer": "Python/cryptography",
  "certificate": "-----BEGIN CERTIFICATE-----\n...",
  "signature": "Base64Signature..."
}
```

---

## How to Run the Demos

### 1. General Demos
Each folder contains a standalone file (`ml_dsa_demo`) demonstrating key loading, signing, and verification of a test string.

*   **Java:**
    ```bash
    cd java
    mvn compile exec:java
    cd ..
    ```
*   **Python:**
    ```bash
    cd python
    ./venv/bin/python ml_dsa_demo.py
    cd ..
    ```
*   **Go:**
    ```bash
    cd go
    go run ml_dsa_demo.go
    cd ..
    ```

### 2. Code Signing
Run the signers to sign the target Python file `python/ml_dsa_demo.py` and output to the repository root:

*   **Java Signer:**
    ```bash
    cd java
    mvn compile exec:java -Dexec.mainClass="com.example.SignCode"
    cd ..
    ```
*   **Python Signer:**
    ```bash
    cd python
    ./venv/bin/python sign_code.py
    cd ..
    ```
*   **Go Signer:**
    ```bash
    cd go
    go run sign_code.go
    cd ..
    ```

### 3. Verification Rotation
Execute the validation rotation to verify the generated signatures:

*   **Java (Verifies Go's Signature):**
    ```bash
    cd java
    mvn compile exec:java -Dexec.mainClass="com.example.VerifyCode"
    cd ..
    ```
*   **Go (Verifies Python's Signature):**
    ```bash
    cd go
    go run verify_code.go
    cd ..
    ```
*   **Python (Verifies Java's Signature):**
    ```bash
    cd python
    ./venv/bin/python verify_code.py
    cd ..
    ```

---

## Security Notes: Context Strings (`ctx`)
ML-DSA supports an optional **context string** (up to 255 bytes) for domain separation to prevent signature reuse across different protocols. 

To ensure clean interoperability using standard Java Cryptography Architecture (JCA) APIs (which do not natively support context parameters), these scripts sign and verify using a **default/empty context string** (length `0`), which is fully compatible across all libraries.
