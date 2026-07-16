package com.example;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters;
import org.bouncycastle.jcajce.provider.asymmetric.mldsa.BCMLDSAPrivateKey;
import org.bouncycastle.jcajce.provider.asymmetric.mldsa.BCMLDSAPublicKey;

import java.security.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HexFormat;

public class MLDSADemo {
    public static void main(String[] args) {
        try {
            System.out.println("=== ML-DSA (FIPS 204) Cryptography Demo in Java with Bouncy Castle ===");

            // 1. Register the Bouncy Castle Security Provider
            Security.addProvider(new BouncyCastleProvider());
            System.out.println("Bouncy Castle provider registered successfully.");

            // 2. Load the shared ML-DSA-65 key pair from the repository root
            System.out.println("\nLoading master ML-DSA-65 key pair from repository root...");
            Path privPath = Paths.get("../private_key.seed");
            if (!Files.exists(privPath)) {
                privPath = Paths.get("private_key.seed");
            }
            Path pubPath = Paths.get("../public_key.pub");
            if (!Files.exists(pubPath)) {
                pubPath = Paths.get("public_key.pub");
            }

            byte[] privateKeyBytes = Files.readAllBytes(privPath);
            byte[] publicKeyBytes = Files.readAllBytes(pubPath);

            HexFormat hex = HexFormat.of();
            System.out.println("Private Key length: " + privateKeyBytes.length + " bytes");
            System.out.println("Private Key (hex):  " + hex.formatHex(privateKeyBytes).substring(0, 64) + "...");
            
            System.out.println("Public Key length:  " + publicKeyBytes.length + " bytes");
            System.out.println("Public Key (hex):   " + hex.formatHex(publicKeyBytes).substring(0, 64) + "...");

            // 3. Key Deserialization (loading keys from bytes)
            System.out.println("\nDeserializing keys from raw bytes...");
            
            MLDSAPrivateKeyParameters privParams = new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, privateKeyBytes);
            PrivateKey reloadedPrivateKey = new BCMLDSAPrivateKey(privParams);

            MLDSAPublicKeyParameters pubParams = new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, publicKeyBytes);
            PublicKey reloadedPublicKey = new BCMLDSAPublicKey(pubParams);
            System.out.println("Keys reloaded successfully!");

            // 5. Sign a string
            String messageStr = "ML-DSA is a post-quantum digital signature algorithm standardized in FIPS 204.";
            byte[] messageBytes = messageStr.getBytes("UTF-8");

            System.out.println("\nSigning message: '" + messageStr + "'");
            
            Signature sig = Signature.getInstance("ML-DSA", "BC");
            sig.initSign(reloadedPrivateKey);
            sig.update(messageBytes);
            byte[] signature = sig.sign();
            
            System.out.println("Signature length: " + signature.length + " bytes");
            System.out.println("Signature (hex):  " + hex.formatHex(signature).substring(0, 64) + "...");

            // 6. Verify the signature
            System.out.println("\nVerifying signature...");
            Signature verifier = Signature.getInstance("ML-DSA", "BC");
            verifier.initVerify(reloadedPublicKey);
            verifier.update(messageBytes);
            boolean isValid = verifier.verify(signature);
            
            if (isValid) {
                System.out.println("Success! Signature is VALID.");
            } else {
                System.out.println("Failure! Signature is INVALID.");
            }

            // 7. Negative test (modifying the message to show verification failure)
            System.out.println("\nPerforming negative verification test (tampering with message)...");
            byte[] tamperedMessageBytes = (messageStr + "?").getBytes("UTF-8");
            verifier.initVerify(reloadedPublicKey);
            verifier.update(tamperedMessageBytes);
            boolean isTamperedValid = verifier.verify(signature);
            
            if (isTamperedValid) {
                System.out.println("Error: Verification succeeded on a tampered message!");
            } else {
                System.out.println("Success: Verification correctly failed on a tampered message.");
            }

        } catch (Exception e) {
            System.err.println("An error occurred during the demo: " + e.getMessage());
            e.printStackTrace();
        }
    }
}
