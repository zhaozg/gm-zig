/*
 * Bouncy Castle counterpart of scripts/bench_gmssl_all.c: the GM algorithms
 * through the BC lightweight API (`org.bouncycastle.crypto`), so the numbers
 * are directly comparable with docs/performance.md.
 *
 * Build and run (bcprov-jdk15on or newer):
 *
 *   javac -cp ~/Desktop/bcprov-jdk15on-1.67.jar scripts/bench_bouncycastle/BenchGM.java
 *   java -cp scripts/bench_bouncycastle:~/Desktop/bcprov-jdk15on-1.67.jar BenchGM
 *
 * Only SM3, SM4-ECB and SM2 are timed: BC has no ZUC or SM9, and its SM4
 * modes go through the same engine as ECB.
 */
import java.security.SecureRandom;
import java.util.Arrays;

import org.bouncycastle.asn1.gm.GMNamedCurves;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.digests.SM3Digest;
import org.bouncycastle.crypto.engines.SM2Engine;
import org.bouncycastle.crypto.engines.SM4Engine;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.signers.SM2Signer;
import org.bouncycastle.crypto.util.PrivateKeyFactory;
import org.bouncycastle.crypto.util.PublicKeyFactory;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.ECKeyPairGenerator;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECKeyGenerationParameters;

public class BenchGM {
    static volatile int sink;

    static long now() {
        return System.nanoTime();
    }

    static void benchSm3(int len, int iters, String name) {
        byte[] data = new byte[len];
        for (int i = 0; i < len; i++) data[i] = (byte) i;
        byte[] out = new byte[32];
        // warmup
        for (int i = 0; i < Math.min(iters, 1000); i++) {
            SM3Digest d = new SM3Digest();
            d.update(data, 0, data.length);
            d.doFinal(out, 0);
        }
        long t0 = now();
        for (int i = 0; i < iters; i++) {
            SM3Digest d = new SM3Digest();
            d.update(data, 0, data.length);
            d.doFinal(out, 0);
            sink ^= out[0];
        }
        long t1 = now();
        System.out.printf("%s_ns=%d%n", name, (t1 - t0) / iters);
    }

    static void benchSm4Ecb(int len, int iters, String name) {
        byte[] key = new byte[16];
        byte[] in = new byte[len];
        byte[] out = new byte[len];
        for (int i = 0; i < len; i++) in[i] = (byte) i;
        SM4Engine eng = new SM4Engine();
        for (int i = 0; i < Math.min(iters, 1000); i++) {
            eng.init(true, new org.bouncycastle.crypto.params.KeyParameter(key));
            eng.processBlock(in, 0, out, 0);
        }
        long t0 = now();
        for (int i = 0; i < iters; i++) {
            eng.init(true, new org.bouncycastle.crypto.params.KeyParameter(key));
            for (int off = 0; off + 16 <= len; off += 16) eng.processBlock(in, off, out, off);
            sink ^= out[0];
        }
        long t1 = now();
        System.out.printf("%s_ns=%d%n", name, (t1 - t0) / iters);
    }

    static AsymmetricCipherKeyPair keygen(ECDomainParameters dome) {
        ECKeyPairGenerator gen = new ECKeyPairGenerator();
        gen.init(new ECKeyGenerationParameters(dome, new SecureRandom()));
        return gen.generateKeyPair();
    }

    public static void main(String[] args) throws Exception {
        X9ECParameters x9 = GMNamedCurves.getByName("sm2p256v1");
        ECDomainParameters dome = new ECDomainParameters(x9.getCurve(), x9.getG(), x9.getN(), x9.getH());
        int n = 500;
        byte[] msg = new byte[32];
        for (int i = 0; i < 32; i++) msg[i] = (byte) i;

        benchSm3(64, 20000, "sm3_64B");
        benchSm3(1024, 20000, "sm3_1K");
        benchSm3(65536, 2000, "sm3_64K");
        benchSm4Ecb(1024, 20000, "sm4_ecb_e_1K");
        benchSm4Ecb(65536, 2000, "sm4_ecb_e_64K");

        // keygen (warm the JIT up first)
        for (int i = 0; i < 200; i++) keygen(dome);
        long t0 = now();
        for (int i = 0; i < n; i++) keygen(dome);
        long t1 = now();
        System.out.printf("sm2_keygen_ns=%d%n", (t1 - t0) / n);

        AsymmetricCipherKeyPair pair = keygen(dome);
        ECPrivateKeyParameters priv = (ECPrivateKeyParameters) pair.getPrivate();
        ECPublicKeyParameters pub = (ECPublicKeyParameters) pair.getPublic();

        // sign
        for (int i = 0; i < 100; i++) {
            SM2Signer w = new SM2Signer();
            w.init(true, new ParametersWithRandom(priv, new SecureRandom()));
            w.update(msg, 0, msg.length);
            w.generateSignature();
        }
        SM2Signer signer = new SM2Signer();
        signer.init(true, new ParametersWithRandom(priv, new SecureRandom()));
        signer.update(msg, 0, msg.length);
        byte[] sig = signer.generateSignature();
        t0 = now();
        for (int i = 0; i < n; i++) {
            signer.init(true, new ParametersWithRandom(priv, new SecureRandom()));
            signer.update(msg, 0, msg.length);
            sig = signer.generateSignature();
        }
        t1 = now();
        System.out.printf("sm2_sign_ns=%d%n", (t1 - t0) / n);

        // verify
        t0 = now();
        for (int i = 0; i < n; i++) {
            signer.init(false, pub);
            signer.update(msg, 0, msg.length);
            if (!signer.verifySignature(sig)) throw new RuntimeException("verify failed");
        }
        t1 = now();
        System.out.printf("sm2_verify_ns=%d%n", (t1 - t0) / n);

        // encrypt / decrypt (32 bytes, C1C3C2)
        SM2Engine engine = new SM2Engine(SM2Engine.Mode.C1C3C2);
        engine.init(true, new ParametersWithRandom(pub, new SecureRandom()));
        byte[] ct = engine.processBlock(msg, 0, msg.length);
        t0 = now();
        for (int i = 0; i < n; i++) {
            engine.init(true, new ParametersWithRandom(pub, new SecureRandom()));
            ct = engine.processBlock(msg, 0, msg.length);
        }
        t1 = now();
        System.out.printf("sm2_encrypt_32B_ns=%d%n", (t1 - t0) / n);

        t0 = now();
        for (int i = 0; i < n; i++) {
            engine.init(false, priv);
            byte[] pt = engine.processBlock(ct, 0, ct.length);
            if (pt.length != msg.length) throw new RuntimeException("decrypt failed");
        }
        t1 = now();
        System.out.printf("sm2_decrypt_32B_ns=%d%n", (t1 - t0) / n);
    }
}
