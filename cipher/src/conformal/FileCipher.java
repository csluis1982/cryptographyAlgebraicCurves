package conformal;

import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Hybrid file encryption.
 *
 * <ol>
 *   <li>Pick a random r; send C1 = r (.) G; the shared point is S = r (.) H.</li>
 *   <li>Session key K = SHA-256("CCF1" || encode(S)).</li>
 *   <li>The file is encrypted with AES-256-GCM under K; the header is authenticated.</li>
 * </ol>
 *
 * <p>Layout: "CCF1" | C1 (256 bytes) | nonce (12 bytes) | ciphertext | tag (16 bytes).
 */
public final class FileCipher {

    static final byte[] MAGIC = "CCF1".getBytes(StandardCharsets.US_ASCII);
    static final int NONCE_BYTES = 12;
    static final int TAG_BITS = 128;
    static final int HEADER_BYTES = MAGIC.length + MobiusGroup.POINT_BYTES + NONCE_BYTES;

    private FileCipher() {}

    public static void encrypt(Keys recipient, InputStream in, OutputStream out, SecureRandom rng)
            throws IOException, GeneralSecurityException {
        BigInteger r = MobiusGroup.randomScalar(rng);
        MobiusGroup.Point c1 = MobiusGroup.multiply(r, MobiusGroup.G);
        MobiusGroup.Point shared = MobiusGroup.multiply(r, recipient.publicPoint);

        byte[] nonce = new byte[NONCE_BYTES];
        rng.nextBytes(nonce);
        byte[] header = header(MobiusGroup.encode(c1), nonce);

        Cipher aes = aes(Cipher.ENCRYPT_MODE, sessionKey(shared), nonce, header);
        out.write(header);
        pump(in, out, aes);
    }

    public static void decrypt(Keys own, InputStream in, OutputStream out)
            throws IOException, GeneralSecurityException {
        if (own.secret == null) throw new IllegalArgumentException("decryption needs the private key");
        DataInputStream din = new DataInputStream(in);
        byte[] header = new byte[HEADER_BYTES];
        try {
            din.readFully(header);
        } catch (EOFException e) {
            throw new IOException("not a conformal-cipher file (too short)");
        }
        if (!Arrays.equals(Arrays.copyOfRange(header, 0, MAGIC.length), MAGIC)) {
            throw new IOException("not a conformal-cipher file (bad magic)");
        }
        byte[] c1Bytes = Arrays.copyOfRange(header, MAGIC.length, MAGIC.length + MobiusGroup.POINT_BYTES);
        byte[] nonce = Arrays.copyOfRange(header, MAGIC.length + MobiusGroup.POINT_BYTES, HEADER_BYTES);

        MobiusGroup.Point c1 = MobiusGroup.decode(c1Bytes);
        MobiusGroup.Point shared = MobiusGroup.multiply(own.secret, c1);

        Cipher aes = aes(Cipher.DECRYPT_MODE, sessionKey(shared), nonce, header);
        pump(din, out, aes);
    }

    static byte[] sessionKey(MobiusGroup.Point shared) throws GeneralSecurityException {
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        sha.update(MAGIC);
        sha.update(MobiusGroup.encode(shared));
        return sha.digest();
    }

    private static byte[] header(byte[] c1, byte[] nonce) {
        byte[] h = new byte[HEADER_BYTES];
        System.arraycopy(MAGIC, 0, h, 0, MAGIC.length);
        System.arraycopy(c1, 0, h, MAGIC.length, c1.length);
        System.arraycopy(nonce, 0, h, MAGIC.length + c1.length, nonce.length);
        return h;
    }

    private static Cipher aes(int mode, byte[] key, byte[] nonce, byte[] aad) throws GeneralSecurityException {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, nonce));
        c.updateAAD(aad);
        return c;
    }

    /**
     * Streams through the cipher. In decrypt mode the JDK's GCM buffers the plaintext and
     * only releases it once the tag checks out, so a tampered file yields no output. The cost is
     * that decryption holds the whole plaintext in memory (fine for a research model).
     */
    private static void pump(InputStream in, OutputStream out, Cipher c)
            throws IOException, GeneralSecurityException {
        byte[] buf = new byte[64 * 1024];
        int n;
        while ((n = in.read(buf)) > 0) {
            byte[] part = c.update(buf, 0, n);
            if (part != null) out.write(part);
        }
        out.write(c.doFinal());
        out.flush();
    }
}
