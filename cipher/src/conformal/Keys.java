package conformal;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.HexFormat;

/** Key pairs for (+)-ElGamal: secret scalar s, public point H = s (.) G. */
public final class Keys {

    private static final String PUBLIC_HEADER = "conformal-cipher public key v1";
    private static final String PRIVATE_HEADER = "conformal-cipher private key v1";

    public final BigInteger secret;   // null for a public-only key
    public final MobiusGroup.Point publicPoint;

    private Keys(BigInteger secret, MobiusGroup.Point publicPoint) {
        this.secret = secret;
        this.publicPoint = publicPoint;
    }

    public static Keys generate(SecureRandom rng) {
        BigInteger s = MobiusGroup.randomScalar(rng);
        return new Keys(s, MobiusGroup.multiply(s, MobiusGroup.G));
    }

    public static Keys fromSecret(BigInteger s) {
        if (s.signum() <= 0 || s.compareTo(MobiusGroup.Q) >= 0) {
            throw new IllegalArgumentException("secret out of range");
        }
        return new Keys(s, MobiusGroup.multiply(s, MobiusGroup.G));
    }

    public void writePublic(Path file) throws IOException {
        String hex = HexFormat.of().formatHex(MobiusGroup.encode(publicPoint));
        Files.writeString(file, PUBLIC_HEADER + "\nH=" + hex + "\n", StandardCharsets.US_ASCII);
    }

    public void writePrivate(Path file) throws IOException {
        if (secret == null) throw new IllegalStateException("no secret key");
        Files.writeString(file, PRIVATE_HEADER + "\ns=" + secret.toString(16) + "\n", StandardCharsets.US_ASCII);
        try {
            // owner read/write only, where the file system supports it
            Files.setPosixFilePermissions(file, java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
        } catch (UnsupportedOperationException ignored) {
            // e.g. Windows: leave the default permissions
        }
    }

    public static Keys readPublic(Path file) throws IOException {
        String value = readField(file, PUBLIC_HEADER, "H=");
        return new Keys(null, MobiusGroup.decode(HexFormat.of().parseHex(value)));
    }

    public static Keys readPrivate(Path file) throws IOException {
        String value = readField(file, PRIVATE_HEADER, "s=");
        return fromSecret(new BigInteger(value, 16));
    }

    private static String readField(Path file, String header, String prefix) throws IOException {
        var lines = Files.readAllLines(file, StandardCharsets.US_ASCII);
        if (lines.isEmpty() || !lines.get(0).trim().equals(header)) {
            throw new IOException(file + ": expected '" + header + "'");
        }
        for (String line : lines) {
            if (line.startsWith(prefix)) return line.substring(prefix.length()).trim();
        }
        throw new IOException(file + ": missing " + prefix);
    }
}
