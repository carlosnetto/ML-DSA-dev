package main

import (
	"encoding/base64"
	"encoding/json"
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
	fmt.Println("=== Go Code Signer (ML-DSA-65) ===")

	_, filename, _, _ := runtime.Caller(0)
	scriptDir := filepath.Dir(filename)
	privPath := filepath.Join(scriptDir, "..", "private_key.seed")
	certPath := filepath.Join(scriptDir, "..", "certificate.pem")
	targetPath := filepath.Join(scriptDir, "..", "python", "ml_dsa_demo.py")
	outputPath := filepath.Join(scriptDir, "..", "go_source.sign")

	// 1. Load private key
	privBytes, err := os.ReadFile(privPath)
	if err != nil {
		log.Fatalf("Failed to read private key: %v", err)
	}

	if len(privBytes) != mldsa65.SeedSize {
		log.Fatalf("Invalid private key seed size: expected %d bytes, got %d", mldsa65.SeedSize, len(privBytes))
	}
	var seed [mldsa65.SeedSize]byte
	copy(seed[:], privBytes)
	_, privKey := mldsa65.NewKeyFromSeed(&seed)
	fmt.Println("Loaded private key.")

	// 2. Load certificate
	certBytes, err := os.ReadFile(certPath)
	if err != nil {
		log.Fatalf("Failed to read certificate: %v", err)
	}
	fmt.Println("Loaded certificate.")

	// 3. Read target Python file
	targetBytes, err := os.ReadFile(targetPath)
	if err != nil {
		log.Fatalf("Failed to read target code file: %v", err)
	}
	fmt.Printf("Loaded target code: %s\n", targetPath)

	// 4. Sign target file
	fmt.Println("Signing Python source code...")
	signature := make([]byte, mldsa65.SignatureSize)
	err = mldsa65.SignTo(privKey, targetBytes, nil, true, signature)
	if err != nil {
		log.Fatalf("Failed to sign message: %v", err)
	}
	signatureB64 := base64.StdEncoding.EncodeToString(signature)

	// 5. Create JSON envelope
	envelope := Envelope{
		Signer:      "Go/Cloudflare CIRCL",
		Certificate: string(certBytes),
		Signature:   signatureB64,
	}

	// 6. Write JSON envelope
	outputBytes, err := json.MarshalIndent(envelope, "", "  ")
	if err != nil {
		log.Fatalf("Failed to serialize JSON envelope: %v", err)
	}

	err = os.WriteFile(outputPath, outputBytes, 0644)
	if err != nil {
		log.Fatalf("Failed to write sign file: %v", err)
	}

	fmt.Printf("Successfully created: %s\n", outputPath)
}
