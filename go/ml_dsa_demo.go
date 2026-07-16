package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func main() {
	fmt.Println("=== ML-DSA (FIPS 204) Cryptography Demo in Go ===")

	// 1. Load the shared ML-DSA-65 key pair from the repository root (relative to this file)
	_, filename, _, _ := runtime.Caller(0)
	scriptDir := filepath.Dir(filename)
	privPath := filepath.Join(scriptDir, "..", "private_key.seed")
	pubPath := filepath.Join(scriptDir, "..", "public_key.pub")

	fmt.Println("\nLoading master ML-DSA-65 key pair from repository root...")
	privBytes, err := os.ReadFile(privPath)
	if err != nil {
		log.Fatalf("Failed to read private key: %v", err)
	}
	pubBytes, err := os.ReadFile(pubPath)
	if err != nil {
		log.Fatalf("Failed to read public key: %v", err)
	}

	fmt.Printf("Private Key length: %d bytes\n", len(privBytes))
	fmt.Printf("Private Key (hex):  %x...\n", privBytes[:32])
	fmt.Printf("Public Key length:  %d bytes\n", len(pubBytes))
	fmt.Printf("Public Key (hex):   %x...\n", pubBytes[:32])

	// 3. Key Deserialization (loading keys from bytes)
	fmt.Println("\nDeserializing keys from raw bytes...")
	if len(privBytes) != mldsa65.SeedSize {
		log.Fatalf("Invalid private key seed size: expected %d bytes, got %d", mldsa65.SeedSize, len(privBytes))
	}
	var seed [mldsa65.SeedSize]byte
	copy(seed[:], privBytes)
	
	// Derive both keys deterministically from the private seed
	reloadedPubKey, reloadedPrivKey := mldsa65.NewKeyFromSeed(&seed)
	
	// Double-check public key matches the serialized public key file
	derivedPubBytes, err := reloadedPubKey.MarshalBinary()
	if err != nil {
		log.Fatalf("Failed to serialize derived public key: %v", err)
	}
	
	// Compare with pubBytes loaded from public_key.pub
	matched := true
	if len(derivedPubBytes) != len(pubBytes) {
		matched = false
	} else {
		for i := 0; i < len(pubBytes); i++ {
			if pubBytes[i] != derivedPubBytes[i] {
				matched = false
				break
			}
		}
	}
	if !matched {
		log.Fatalf("Error: Reloaded public key does not match the public key in public_key.pub!")
	}
	
	fmt.Println("Keys reloaded and verified successfully!")

	// 4. Sign a string
	messageStr := "ML-DSA is a post-quantum digital signature algorithm standardized in FIPS 204."
	messageBytes := []byte(messageStr)
	context := []byte("MySecureProtocol-V1")

	fmt.Printf("\nSigning message: '%s'\n", messageStr)
	fmt.Printf("Using context:    '%s'\n", string(context))

	// CIRCL's SignTo signs the given message and writes the signature into signature.
	// Context must be at most 255 bytes.
	signature := make([]byte, mldsa65.SignatureSize)
	err = mldsa65.SignTo(reloadedPrivKey, messageBytes, context, true, signature)
	if err != nil {
		log.Fatalf("Failed to sign message: %v", err)
	}
	fmt.Printf("Signature length: %d bytes\n", len(signature))
	fmt.Printf("Signature (hex):  %x...\n", signature[:32])

	// 5. Verify the signature
	fmt.Println("\nVerifying signature...")
	isValid := mldsa65.Verify(reloadedPubKey, messageBytes, context, signature)
	if isValid {
		fmt.Println("Success! Signature is VALID.")
	} else {
		fmt.Println("Failure! Signature is INVALID.")
	}

	// 6. Negative test (modifying the message to show verification failure)
	fmt.Println("\nPerforming negative verification test (tampering with message)...")
	tamperedMessageBytes := append(messageBytes, '?')
	isTamperedValid := mldsa65.Verify(reloadedPubKey, tamperedMessageBytes, context, signature)
	if isTamperedValid {
		fmt.Println("Error: Verification succeeded on a tampered message!")
	} else {
		fmt.Println("Success: Verification correctly failed on a tampered message.")
	}
}
