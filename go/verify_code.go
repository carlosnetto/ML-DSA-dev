package main

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

type Envelope struct {
	Signer      string `json:"signer"`
	Certificate string `json:"certificate"`
	Signature   string `json:"signature"`
}

func main() {
	fmt.Println("=== Go ML-DSA Signature Validator (Verifying Python's Signature) ===")

	_, filename, _, _ := runtime.Caller(0)
	scriptDir := filepath.Dir(filename)
	signPath := filepath.Join(scriptDir, "..", "python_source.sign")
	targetPath := filepath.Join(scriptDir, "..", "python", "ml_dsa_demo.py")

	// 1. Read target Python code file
	targetBytes, err := os.ReadFile(targetPath)
	if err != nil {
		log.Fatalf("Failed to read target code file: %v", err)
	}
	fmt.Printf("Loaded target code to verify: %s\n", targetPath)

	// 2. Read and parse JSON envelope
	signBytes, err := os.ReadFile(signPath)
	if err != nil {
		log.Fatalf("Failed to read signature envelope: %v", err)
	}
	fmt.Printf("Loaded Python signature envelope: %s\n", signPath)

	var envelope Envelope
	err = json.Unmarshal(signBytes, &envelope)
	if err != nil {
		log.Fatalf("Failed to unmarshal JSON envelope: %v", err)
	}

	fmt.Printf("Signer claimed in envelope: %s\n", envelope.Signer)

	// 3. Parse certificate and extract public key
	block, _ := pem.Decode([]byte(envelope.Certificate))
	if block == nil {
		log.Fatalf("Failed to decode PEM certificate")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		log.Fatalf("Failed to parse X.509 certificate: %v", err)
	}
	fmt.Printf("Parsed certificate subject: %s\n", cert.Subject.CommonName)

	// Extract the raw 1952-byte public key from the last 1952 bytes of RawSubjectPublicKeyInfo
	spki := cert.RawSubjectPublicKeyInfo
	if len(spki) < 1952 {
		log.Fatalf("SubjectPublicKeyInfo is too short: expected at least 1952 bytes, got %d", len(spki))
	}
	pubKeyBytes := spki[len(spki)-1952:]

	// 4. Reconstruct Go public key
	pubKey := new(mldsa65.PublicKey)
	err = pubKey.UnmarshalBinary(pubKeyBytes)
	if err != nil {
		log.Fatalf("Failed to deserialize public key: %v", err)
	}
	fmt.Println("Extracted and reconstructed Go ML-DSA-65 Public Key from certificate.")

	// 5. Decode signature and verify
	signatureBytes, err := base64.StdEncoding.DecodeString(envelope.Signature)
	if err != nil {
		log.Fatalf("Failed to decode base64 signature: %v", err)
	}

	fmt.Println("Verifying signature using Cloudflare CIRCL...")
	isValid := mldsa65.Verify(pubKey, targetBytes, nil, signatureBytes)

	if isValid {
		fmt.Println("\nSUCCESS! Python's signature on Python code is VALID.")
	} else {
		fmt.Println("\nFAILURE! Python's signature on Python code is INVALID.")
	}
}
