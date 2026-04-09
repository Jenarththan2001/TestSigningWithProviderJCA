import java.io.FileInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;

/**
 * The Ultimate Nimbus JOSE+JWT Simulation for WSO2 HSM Integration
 * * Tests RS256, RS384, RS512 and PS256, PS384, PS512 against JKS and HSM.
 */
public class TestNimbus_Full_Simulation {

    // --- WSO2 JKS Config ---
    static final String JKS_PATH     = "/home/jenarththan/Desktop/OB_HSM_Setup/wso2am-4.5.0/repository/resources/security/wso2carbon.jks";
    static final String JKS_PASSWORD = "wso2carbon";
    static final String ALIAS        = "wso2carbon";

    // --- WSO2 HSM Config ---
    static final String PKCS11_CFG   = "pkcs11.cfg";
    static final char[] HSM_PIN      = "1234".toCharArray();

    public static void main(String[] args) throws Exception {
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║  FULL NIMBUS SIMULATION: JKS vs HSM (RS* and PS* Families)   ║");
        System.out.println("╚══════════════════════════════════════════════════════════════╝\n");

        // 1. Register BouncyCastle FIRST (Like WSO2 OSGi startup)
        Class<?> bcProvClass = Class.forName("org.bouncycastle.jce.provider.BouncyCastleProvider");
        Provider bcProvider = (Provider) bcProvClass.getDeclaredConstructor().newInstance();
        Security.addProvider(bcProvider);
        System.out.println("[SETUP] 1. BouncyCastle Registered: " + bcProvider.getName());

        // 2. Configure SunPKCS11 & Load HSM KeyStore SECOND (Like KeyStoreManager)
        Provider basePkcs11 = Security.getProvider("SunPKCS11");
        Provider pkcs11Provider = basePkcs11.configure(PKCS11_CFG);
        Security.addProvider(pkcs11Provider);
        System.out.println("[SETUP] 2. SunPKCS11 Registered: " + pkcs11Provider.getName());

        KeyStore hsmKs = KeyStore.getInstance("PKCS11", pkcs11Provider);
        hsmKs.load((InputStream) null, HSM_PIN);
        PrivateKey hsmKey = (PrivateKey) hsmKs.getKey(ALIAS, HSM_PIN);
        System.out.println("[SETUP] 3. HSM Key Loaded: " + hsmKey.getClass().getName());

        // 3. Load JKS KeyStore
        KeyStore jksKs = KeyStore.getInstance("JKS");
        try (FileInputStream fis = new FileInputStream(JKS_PATH)) {
            jksKs.load(fis, JKS_PASSWORD.toCharArray());
        }
        PrivateKey jksKey = (PrivateKey) jksKs.getKey(ALIAS, JKS_PASSWORD.toCharArray());
        System.out.println("[SETUP] 4. JKS Key Loaded: " + jksKey.getClass().getName());

        // =====================================================================
        // PRINT THE ACTUAL PROVIDER PRIORITY LIST
        // =====================================================================
        System.out.println("\n[PROVIDERS] Active JCA Provider Order:");
        Provider[] providers = Security.getProviders();
        for (int i = 0; i < providers.length; i++) {
            System.out.printf("   #%2d : %s%n", (i + 1), providers[i].getName());
        }

        // 4. Dummy Data to Sign
        byte[] data = "{\"typ\":\"JWT\"}.{\"sub\":\"test\"}".getBytes(StandardCharsets.UTF_8);

        // =====================================================================
        // MATRIX PART 1: The RS* Family (No Parameter Specs)
        // =====================================================================
        System.out.println("\n\n██████ PART 1: RS256, RS384, RS512 (Nimbus Standard) ██████");

        String[] rsAlgs = {"SHA256withRSA", "SHA384withRSA", "SHA512withRSA"};
        for (String jcaAlg : rsAlgs) {
            System.out.println("\n--- Testing: " + jcaAlg + " ---");
            runTest("JKS", "Natural", jcaAlg, null, jksKey, null, data);
            runTest("HSM", "Natural", jcaAlg, null, hsmKey, null, data);
            runTest("HSM", "Explicit BC", jcaAlg, bcProvider, hsmKey, null, data);
        }

        // =====================================================================
        // MATRIX PART 2: The PS* Family (Nimbus Specific with MGF1 and Specs)
        // =====================================================================
        System.out.println("\n\n██████ PART 2: PS256, PS384, PS512 (Nimbus Specific) ██████");

        String[] psAlgs = {"SHA256withRSAandMGF1", "SHA384withRSAandMGF1", "SHA512withRSAandMGF1"};
        PSSParameterSpec[] psSpecs = {
                new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1),
                new PSSParameterSpec("SHA-384", "MGF1", MGF1ParameterSpec.SHA384, 48, 1),
                new PSSParameterSpec("SHA-512", "MGF1", MGF1ParameterSpec.SHA512, 64, 1)
        };
        String[] sunPkcs11Algs = {"SHA256withRSASSA-PSS", "SHA384withRSASSA-PSS", "SHA512withRSASSA-PSS"};

        for (int i = 0; i < psAlgs.length; i++) {
            System.out.println("\n--- Testing: " + psAlgs[i] + " ---");

            runTest("JKS", "Natural", psAlgs[i], null, jksKey, psSpecs[i], data);
            runTest("HSM", "Natural", psAlgs[i], null, hsmKey, psSpecs[i], data);
            runTest("JKS", "Explicit BC", psAlgs[i], bcProvider, jksKey, psSpecs[i], data);
            runTest("HSM", "Explicit BC", psAlgs[i], bcProvider, hsmKey, psSpecs[i], data);

            System.out.println("\n--- Testing FIX for: " + psAlgs[i] + " ---");
            runTest("HSM", "Explicit SunPKCS11", sunPkcs11Algs[i], pkcs11Provider, hsmKey, null, data);
        }

        // =====================================================================
        // JCA ROUTING GAUNTLET TEST
        // =====================================================================

        System.out.println("\n\n██████ PART 3: UNMASKING JCA ROUTING ██████");

        // 1. JKS + RS256: Watch SunRsaSign succeed immediately
        revealJcaRouting("SHA256withRSA", jksKey, "JKS");

        // 2. HSM + RS256: Watch SunRsaSign fail, but JCA falls back to SunPKCS11
        revealJcaRouting("SHA512withRSA", hsmKey, "HSM");

        // 3. JKS + PS256: Watch BouncyCastle succeed immediately
        revealJcaRouting("SHA256withRSAandMGF1", jksKey, "JKS");

        // 4. HSM + PS256: Watch BouncyCastle crash, trap the flow, and cause a fatal error
        revealJcaRouting("SHA256withRSAandMGF1", hsmKey, "HSM");

        // 5. HSM + PS256 (THE FIX): Watch SunPKCS11 recognize its own algorithm name and succeed!
        revealJcaRouting("SHA256withRSASSA-PSS", hsmKey, "HSM");

        System.out.println("\n===== SIMULATION COMPLETE =====");
    }

    private static void runTest(String keyType, String routingType, String algName,
                                Provider explicitProvider, PrivateKey key,
                                PSSParameterSpec spec, byte[] data) {

        System.out.printf("[%-3s | %-18s | %-20s] -> ", keyType, routingType, algName);

        try {
            Signature sig = (explicitProvider == null)
                    ? Signature.getInstance(algName)
                    : Signature.getInstance(algName, explicitProvider);

            if (spec != null) sig.setParameter(spec);

            sig.initSign(key);
            sig.update(data);
            sig.sign();

            System.out.println("✅ PASS (Engine: " + sig.getProvider().getName() + ")");
        } catch (Exception e) {
            String shortError = e.getClass().getSimpleName();
            if (e.getCause() != null) shortError += " -> " + e.getCause().getClass().getSimpleName();
            System.out.println("❌ FAIL (" + shortError + ": " + e.getMessage() + ")");
        }
    }


    /**
     * Unmasks Java's secret "Delayed Provider Selection" loop.
     * This simulates EXACTLY what JCA does internally when you call
     * Signature.getInstance(algorithm) without specifying a provider.
     */
    private static void revealJcaRouting(String algorithm, PrivateKey key, String keyLabel) {
        System.out.println("\n" + "═".repeat(75));
        System.out.println("🔍 UNMASKING JCA ROUTING FOR: " + algorithm);
        System.out.println("   Algorithm : " + algorithm);
        System.out.println("   Key Type  : " + keyLabel + " (" + key.getClass().getName() + ")");
        System.out.println("═".repeat(75));

        Provider[] providers = Security.getProviders();

        // =================================================================
        // NEW: Print ALL providers that registered support for this algorithm
        // =================================================================
        System.out.println("📜 Providers claiming support for '" + algorithm + "':");
        int supportCount = 0;
        for (Provider p : providers) {
            if (p.getService("Signature", algorithm) != null) {
                System.out.println("   - " + p.getName());
                supportCount++;
            }
        }
        if (supportCount == 0) {
            System.out.println("   (None)");
        }
        System.out.println("-".repeat(75));

        // =================================================================
        // The Gauntlet: Try each supporting provider until one works
        // =================================================================
        boolean foundWorkingProvider = false;

        for (Provider p : providers) {
            // Only try providers that actually support the algorithm
            Provider.Service service = p.getService("Signature", algorithm);

            if (service != null) {
                System.out.println("➡️ JCA tries provider: " + p.getName());

                try {
                    // Try to initialize it with our key
                    Signature sig = Signature.getInstance(algorithm, p);
                    sig.initSign(key);

                    // If we get here, it didn't crash!
                    System.out.println("   ✅ SUCCESS! JCA stops searching and locks onto: " + p.getName());
                    foundWorkingProvider = true;
                    break; // JCA stops looking once one succeeds

                } catch (Exception e) {
                    // It crashed! JCA catches this internally and moves to the next one.
                    String err = e.getClass().getSimpleName();
                    System.out.println("   ❌ FAILED (" + err + ": " + e.getMessage() + ")");
                    System.out.println("   🔄 JCA swallows the error and moves to the next provider...");
                }
            }
        }

        if (!foundWorkingProvider) {
            System.out.println("\n💥 FATAL CRASH: JCA ran out of providers! The application throws an exception.");
        }
    }
}