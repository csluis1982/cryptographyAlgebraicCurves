package conformal;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Arrays;

/** Dependency-free tests: run with `java -cp build conformal.SelfTest`. */
public final class SelfTest {

    private static int passed = 0;

    public static void main(String[] args) throws Exception {
        SecureRandom rng = new SecureRandom();
        BigInteger p = MobiusGroup.P;

        // Parameters
        check(p.isProbablePrime(64) && MobiusGroup.Q.isProbablePrime(64), "p and q = (p-1)/2 are prime");
        check(MobiusGroup.t(MobiusGroup.G.toAffine()).equals(BigInteger.valueOf(4)), "T(G) = 4");
        check(MobiusGroup.inPrimeSubgroup(MobiusGroup.G), "G has prime order q");

        // T is a bijection with inverse T^-1
        for (int i = 0; i < 20; i++) {
            BigInteger z = new BigInteger(p.bitLength() - 1, rng);
            check(MobiusGroup.tInverse(MobiusGroup.t(z)).equals(z), "T^-1(T(z)) = z");
        }

        // T turns (+) into multiplication
        for (int i = 0; i < 20; i++) {
            BigInteger x = new BigInteger(p.bitLength() - 1, rng), y = new BigInteger(p.bitLength() - 1, rng);
            BigInteger sum = MobiusGroup.add(MobiusGroup.Point.affine(x), MobiusGroup.Point.affine(y)).toAffine();
            check(MobiusGroup.t(sum).equals(MobiusGroup.t(x).multiply(MobiusGroup.t(y)).mod(p)),
                    "T(x (+) y) = T(x) T(y)");
        }

        // Worked example from the notes: 0.5 (+) 0.25 = 2/3 (as fractions mod p)
        BigInteger half = BigInteger.TWO.modInverse(p), quarter = BigInteger.valueOf(4).modInverse(p);
        BigInteger twoThirds = BigInteger.TWO.multiply(BigInteger.valueOf(3).modInverse(p)).mod(p);
        check(MobiusGroup.add(MobiusGroup.Point.affine(half), MobiusGroup.Point.affine(quarter)).toAffine()
                .equals(twoThirds), "1/2 (+) 1/4 = 2/3");

        // Group laws
        MobiusGroup.Point a = MobiusGroup.multiply(MobiusGroup.randomScalar(rng), MobiusGroup.G);
        MobiusGroup.Point b = MobiusGroup.multiply(MobiusGroup.randomScalar(rng), MobiusGroup.G);
        MobiusGroup.Point c = MobiusGroup.multiply(MobiusGroup.randomScalar(rng), MobiusGroup.G);
        check(MobiusGroup.add(a, b).equals(MobiusGroup.add(b, a)), "commutative");
        check(MobiusGroup.add(MobiusGroup.add(a, b), c).equals(MobiusGroup.add(a, MobiusGroup.add(b, c))), "associative");
        check(MobiusGroup.add(a, MobiusGroup.IDENTITY).equals(a), "identity");
        check(MobiusGroup.add(a, MobiusGroup.negate(a)).equals(MobiusGroup.IDENTITY), "inverse");
        check(MobiusGroup.add(MobiusGroup.Point.infinity(), MobiusGroup.Point.infinity()).equals(MobiusGroup.IDENTITY),
                "infinity has order 2");

        // Scalar multiplication matches repeated (+) and exponentiation under T
        BigInteger n = BigInteger.valueOf(37);
        MobiusGroup.Point slow = MobiusGroup.IDENTITY;
        for (int i = 0; i < 37; i++) slow = MobiusGroup.add(slow, a);
        check(MobiusGroup.multiply(n, a).equals(slow), "37 (.) a = a (+) ... (+) a");
        BigInteger k = MobiusGroup.randomScalar(rng);
        check(MobiusGroup.t(MobiusGroup.multiply(k, a).toAffine())
                .equals(MobiusGroup.t(a.toAffine()).modPow(k, p)), "T(k (.) a) = T(a)^k");

        // Encoding
        check(MobiusGroup.decode(MobiusGroup.encode(a)).equals(a), "encode/decode round trip");
        // T = -4 is a non-square mod p (p = 3 mod 4), so this point has order 2q, not q
        MobiusGroup.Point outside = MobiusGroup.Point.affine(MobiusGroup.tInverse(p.subtract(BigInteger.valueOf(4))));
        expectFail(() -> MobiusGroup.decode(MobiusGroup.encode(outside)), "rejects a point outside the subgroup");
        expectFail(() -> MobiusGroup.decode(MobiusGroup.encode(MobiusGroup.Point.affine(BigInteger.ONE))),
                "rejects the degenerate point 1 (T = infinity)");
        expectFail(() -> MobiusGroup.decode(MobiusGroup.encode(MobiusGroup.Point.affine(p.subtract(BigInteger.ONE)))),
                "rejects the degenerate point -1 (T = 0)");

        // Diffie-Hellman agreement
        Keys alice = Keys.generate(rng), bob = Keys.generate(rng);
        check(MobiusGroup.multiply(alice.secret, bob.publicPoint)
                .equals(MobiusGroup.multiply(bob.secret, alice.publicPoint)), "shared secret agrees");

        // File round trips, including empty and odd sizes
        for (int size : new int[] {0, 1, 15, 16, 17, 1000, 65536, 65537, 300_000}) {
            byte[] data = new byte[size];
            rng.nextBytes(data);
            byte[] enc = encrypt(bob, data, rng);
            check(enc.length == FileCipher.HEADER_BYTES + size + 16, "ciphertext size for " + size + " bytes");
            check(Arrays.equals(decrypt(bob, enc), data), "round trip " + size + " bytes");
        }

        // Same file twice gives different ciphertexts
        byte[] msg = "conformal".getBytes();
        check(!Arrays.equals(encrypt(bob, msg, rng), encrypt(bob, msg, rng)), "encryption is randomized");

        // Tampering and wrong key are detected
        byte[] enc = encrypt(bob, new byte[1000], rng);
        for (int pos : new int[] {FileCipher.HEADER_BYTES - 1, FileCipher.HEADER_BYTES + 10, enc.length - 1}) {
            byte[] bad = enc.clone();
            bad[pos] ^= 1;
            expectFail(() -> decrypt(bob, bad), "detects a flipped bit at byte " + pos);
        }
        expectFail(() -> decrypt(alice, enc), "rejects the wrong key");
        expectFail(() -> decrypt(bob, Arrays.copyOf(enc, enc.length - 1)), "rejects a truncated file");

        System.out.println("All " + passed + " checks passed.");
    }

    private static byte[] encrypt(Keys k, byte[] data, SecureRandom rng) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        FileCipher.encrypt(k, new ByteArrayInputStream(data), out, rng);
        return out.toByteArray();
    }

    private static byte[] decrypt(Keys k, byte[] data) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        FileCipher.decrypt(k, new ByteArrayInputStream(data), out);
        return out.toByteArray();
    }

    private interface Action { void run() throws Exception; }

    private static void expectFail(Action action, String what) {
        try {
            action.run();
        } catch (Exception expected) {
            passed++;
            return;
        }
        throw new AssertionError("FAILED: " + what + " (no error raised)");
    }

    private static void check(boolean ok, String what) {
        if (!ok) throw new AssertionError("FAILED: " + what);
        passed++;
    }
}
