package com.example;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jcajce.provider.asymmetric.mldsa.BCMLDSAPublicKey;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Base64;

public class VerifyCode {
    public static void main(String[] args) {
        try {
            System.out.println("=== Java ML-DSA Signature Validator (Verifying Go's Signature) ===");

            // 1. Register the Bouncy Castle Security Provider
            Security.addProvider(new BouncyCastleProvider());

            // Resolve paths
            Path signPath = Paths.get("../go_source.sign");
            if (!Files.exists(signPath)) {
                signPath = Paths.get("go_source.sign");
            }
            Path targetPath = Paths.get("../python/ml_dsa_demo.py");
            if (!Files.exists(targetPath)) {
                targetPath = Paths.get("python/ml_dsa_demo.py");
            }

            // 2. Read target python file
            byte[] targetBytes = Files.readAllBytes(targetPath);
            System.out.println("Loaded target code to verify: " + targetPath.toAbsolutePath());

            // 3. Read and parse JSON envelope manually
            String jsonContent = Files.readString(signPath);
            System.out.println("Loaded Go signature envelope: " + signPath.toAbsolutePath());

            String certificatePem = extractJsonField(jsonContent, "certificate").replace("\\n", "\n");
            String signatureB64 = extractJsonField(jsonContent, "signature");
            String signer = extractJsonField(jsonContent, "signer");

            System.out.println("Signer claimed in envelope: " + signer);

            // 4. Load Public Key from the PEM Certificate
            CertificateFactory cf = CertificateFactory.getInstance("X.509", "BC");
            ByteArrayInputStream bais = new ByteArrayInputStream(certificatePem.getBytes(StandardCharsets.UTF_8));
            X509Certificate cert = (X509Certificate) cf.generateCertificate(bais);
            PublicKey publicKey = cert.getPublicKey();
            System.out.println("Extracted ML-DSA-65 Public Key from certificate.");
            System.out.println("Subject: " + cert.getSubjectX500Principal().getName());

            // 5. Verify the signature
            System.out.println("Verifying signature using Bouncy Castle...");
            Signature verifier = Signature.getInstance("ML-DSA", "BC");
            verifier.initVerify(publicKey);
            verifier.update(targetBytes);
            
            byte[] signatureBytes = Base64.getDecoder().decode(signatureB64);
            boolean isValid = verifier.verify(signatureBytes);

            if (isValid) {
                System.out.println("\nSUCCESS! Go's signature on Python code is VALID.");
            } else {
                System.out.println("\nFAILURE! Go's signature on Python code is INVALID.");
            }

        } catch (Exception e) {
            System.err.println("An error occurred during verification: " + e.getMessage());
            e.printStackTrace();
        }
    }

    private static String extractJsonField(String json, String fieldName) {
        String key = "\"" + fieldName + "\":";
        int start = json.indexOf(key);
        if (start == -1) return "";
        start = json.indexOf("\"", start + key.length());
        if (start == -1) return "";
        int end = json.indexOf("\"", start + 1);
        while (end != -1 && json.charAt(end - 1) == '\\') {
            end = json.indexOf("\"", end + 1);
        }
        if (end == -1) return "";
        return json.substring(start + 1, end);
    }
}
