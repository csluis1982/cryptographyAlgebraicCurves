package conformal;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * The group G_p built from the conformal Cayley-type map T(z) = (1 + z) / (1 - z).
 *
 * <p>G_p is the projective line F_p + {inf} without the two points 1 and -1 (where
 * T is infinite or zero). It is cyclic of order p - 1; we use its subgroup of prime
 * order q = (p - 1) / 2.
 *
 * <p>Over the complex numbers, T is an algebraic conformal bijection of the Riemann
 * sphere. It turns the addition law
 *
 * <pre>    x (+) y = (x + y) / (1 + x y)</pre>
 *
 * into ordinary multiplication: T(x (+) y) = T(x) T(y). The same formulas make sense
 * modulo a prime p, where repeated (+) becomes a discrete logarithm problem.
 *
 * <p>Points are kept in projective form (X : Z), meaning x = X / Z, so that the group
 * law needs no modular inverse:
 *
 * <pre>    (X1 : Z1) (+) (X2 : Z2) = (X1 Z2 + X2 Z1 : Z1 Z2 + X1 X2)</pre>
 *
 * which is the Mobius matrix [[Z2, X2], [X2, Z2]] acting on (X1, Z1).
 *
 * <p>Research model only: not reviewed for production use and not hardened against
 * side channels.
 */
public final class MobiusGroup {

    /** RFC 3526, 2048-bit MODP group 14: a safe prime p = 2q + 1. */
    public static final BigInteger P = new BigInteger(
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
          + "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
          + "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
          + "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
          + "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
          + "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
          + "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
          + "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
          + "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
          + "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
          + "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16);

    /** Prime order of the subgroup we work in. */
    public static final BigInteger Q = P.subtract(BigInteger.ONE).shiftRight(1);

    /** Size in bytes of one encoded point (affine x, big-endian). */
    public static final int POINT_BYTES = (P.bitLength() + 7) / 8;

    /** Identity element O = 0, i.e. (0 : 1). Under T it corresponds to 1. */
    public static final Point IDENTITY = new Point(BigInteger.ZERO, BigInteger.ONE);

    /** Base point G = T^-1(4) = 3/5 mod p. T(G) = 4 is a square, so G has order Q. */
    public static final Point G = Point.affine(tInverse(BigInteger.valueOf(4)));

    private MobiusGroup() {}

    /** A point (X : Z) of the projective line over F_p. */
    public static final class Point {
        final BigInteger x;
        final BigInteger z;

        Point(BigInteger x, BigInteger z) {
            this.x = x.mod(P);
            this.z = z.mod(P);
            if (this.x.signum() == 0 && this.z.signum() == 0) {
                throw new ArithmeticException("(0 : 0) is not a point");
            }
        }

        /** The point x = a, i.e. (a : 1). */
        public static Point affine(BigInteger a) {
            return new Point(a, BigInteger.ONE);
        }

        /** The point at infinity (1 : 0). Under T it corresponds to -1, an element of order 2. */
        public static Point infinity() {
            return new Point(BigInteger.ONE, BigInteger.ZERO);
        }

        public boolean isInfinity() {
            return z.signum() == 0;
        }

        /** Affine coordinate X / Z. */
        public BigInteger toAffine() {
            if (isInfinity()) {
                throw new ArithmeticException("point at infinity has no affine coordinate");
            }
            return x.multiply(z.modInverse(P)).mod(P);
        }

        @Override
        public boolean equals(Object o) {
            if (!(o instanceof Point other)) return false;
            // (X1 : Z1) == (X2 : Z2)  iff  X1 Z2 == X2 Z1
            return x.multiply(other.z).subtract(other.x.multiply(z)).mod(P).signum() == 0;
        }

        @Override
        public int hashCode() {
            return isInfinity() ? 0 : toAffine().hashCode();
        }

        @Override
        public String toString() {
            return isInfinity() ? "inf" : toAffine().toString(16);
        }
    }

    /** The conformal map T(z) = (1 + z) / (1 - z), on F_p. */
    public static BigInteger t(BigInteger z) {
        return BigInteger.ONE.add(z).multiply(BigInteger.ONE.subtract(z).mod(P).modInverse(P)).mod(P);
    }

    /** T^-1(w) = (w - 1) / (w + 1), on F_p. */
    public static BigInteger tInverse(BigInteger w) {
        return w.subtract(BigInteger.ONE).multiply(w.add(BigInteger.ONE).mod(P).modInverse(P)).mod(P);
    }

    /** The addition law x (+) y = (x + y) / (1 + x y), projectively. */
    public static Point add(Point a, Point b) {
        BigInteger nx = a.x.multiply(b.z).add(b.x.multiply(a.z));
        BigInteger nz = a.z.multiply(b.z).add(a.x.multiply(b.x));
        return new Point(nx, nz);
    }

    /** Inverse: -(X : Z) = (-X : Z). */
    public static Point negate(Point a) {
        return new Point(a.x.negate(), a.z);
    }

    /** n (.) a = a (+) a (+) ... (+) a, by a Montgomery ladder. */
    public static Point multiply(BigInteger n, Point a) {
        if (n.signum() < 0) {
            return multiply(n.negate(), negate(a));
        }
        Point r0 = IDENTITY;
        Point r1 = a;
        for (int i = n.bitLength() - 1; i >= 0; i--) {
            if (n.testBit(i)) {
                r0 = add(r0, r1);
                r1 = add(r1, r1);
            } else {
                r1 = add(r0, r1);
                r0 = add(r0, r0);
            }
        }
        return r0;
    }

    /** True if a lies in the subgroup of order Q generated by G (and is not the identity). */
    public static boolean inPrimeSubgroup(Point a) {
        return !a.equals(IDENTITY) && !a.isInfinity() && multiply(Q, a).equals(IDENTITY);
    }

    /** A uniform scalar in [1, Q - 1]. */
    public static BigInteger randomScalar(SecureRandom rng) {
        BigInteger k;
        do {
            k = new BigInteger(Q.bitLength(), rng);
        } while (k.signum() == 0 || k.compareTo(Q) >= 0);
        return k;
    }

    /** Fixed-length big-endian encoding of the affine coordinate. */
    public static byte[] encode(Point a) {
        byte[] raw = a.toAffine().toByteArray();
        byte[] out = new byte[POINT_BYTES];
        int copy = Math.min(raw.length, POINT_BYTES);
        System.arraycopy(raw, raw.length - copy, out, POINT_BYTES - copy, copy);
        return out;
    }

    /** Decodes a point and checks that it lies in the order-Q subgroup. */
    public static Point decode(byte[] bytes) {
        if (bytes.length != POINT_BYTES) {
            throw new IllegalArgumentException("point must be " + POINT_BYTES + " bytes");
        }
        BigInteger v = new BigInteger(1, bytes);
        if (v.compareTo(P) >= 0) {
            throw new IllegalArgumentException("coordinate out of range");
        }
        Point a = Point.affine(v);
        if (!inPrimeSubgroup(a)) {
            throw new IllegalArgumentException("point is not in the prime-order subgroup");
        }
        return a;
    }

    static byte[] copy(byte[] b) {
        return Arrays.copyOf(b, b.length);
    }
}
