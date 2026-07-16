package com.example;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters;
import org.bouncycastle.jcajce.provider.asymmetric.mldsa.BCMLDSAPrivateKey;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.PrivateKey;
import java.security.Security;
import java.security.Signature;
import java.util.Base64;

public class SignCode {
    public static void main(String[] args) {
        try {
            System.out.println("=== Java Code Signer (ML-DSA-65) ===");

            // 1. Register the Bouncy Castle Security Provider
            Security.addProvider(new BouncyCastleProvider());
            System.out.println("Bouncy Castle provider registered successfully.");

            // Resolve paths relative to working directory or check parent folder
            Path privPath = Paths.get("../private_key.seed");
            if (!Files.exists(privPath)) {
                privPath = Paths.get("private_key.seed");
            }
            Path certPath = Paths.get("../certificate.pem");
            if (!Files.exists(certPath)) {
                certPath = Paths.get("certificate.pem");
            }
            Path targetPath = Paths.get("../python/ml_dsa_demo.py");
            if (!Files.exists(targetPath)) {
                targetPath = Paths.get("python/ml_dsa_demo.py");
            }
            Path outputPath = Paths.get("../java_source.sign");
            if (Files.exists(Paths.get("pom.xml"))) {
                // If running from inside 'java' directory, output path should be parent
                outputPath = Paths.get("../java_source.sign");
            } else {
                outputPath = Paths.get("java_source.sign");
            }

            // 2. Load private key
            byte[] privateKeyBytes = Files.readAllBytes(privPath);
            MLDSAPrivateKeyParameters privParams = new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, privateKeyBytes);
            PrivateKey reloadedPrivateKey = new BCMLDSAPrivateKey(privParams);
            System.out.println("Loaded private key.");

            // 3. Load certificate
            String certContent = Files.readString(certPath);
            System.out.println("Loaded certificate.");

            // 4. Load target code file
            byte[] targetBytes = Files.readAllBytes(targetPath);
            System.out.println("Loaded target code: " + targetPath.toAbsolutePath());

            // 5. Sign the code
            System.out.println("Signing Python source code...");
            Signature sig = Signature.getInstance("ML-DSA", "BC");
            sig.initSign(reloadedPrivateKey);
            sig.update(targetBytes);
            byte[] signature = sig.sign();
            
            String signatureB64 = Base64.getEncoder().encodeToString(signature);

            // 6. Construct JSON envelope without external libraries
            String escapedCert = certContent.replace("\r", "").replace("\n", "\\n");
            String json = "{\n" +
                    "  \"signer\": \"Java/Bouncy Castle\",\n" +
                    "  \"certificate\": \"" + escapedCert + "\",\n" +
                    "  \"signature\": \"" + signatureB64 + "\"\n" +
                    "}";

            // 7. Write to file
            Files.writeString(outputPath, json);
            System.out.println("Successfully created: " + outputPath.toAbsolutePath());

        } catch (Exception e) {
            System.err.println("An error occurred during code signing: " + e.getMessage());
            e.printStackTrace();
        }
    }
}
