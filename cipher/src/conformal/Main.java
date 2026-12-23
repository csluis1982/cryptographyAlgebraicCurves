package conformal;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;

/** Command-line entry point. */
public final class Main {

    private static final String USAGE = String.join("\n",
            "Conformal-curve file cipher (research model, not for production use)",
            "",
            "usage:",
            "  keygen  <name>                         writes <name>.pub and <name>.key",
            "  encrypt <name>.pub <input> <output>    encrypts a file for the key owner",
            "  decrypt <name>.key <input> <output>    decrypts a file",
            "  selftest                               runs the built-in tests",
            "  gui                                    opens the desktop window (also the default with no arguments)");

    public static void main(String[] args) throws Exception {
        if (args.length == 0 || args[0].equals("gui")) {
            if (java.awt.GraphicsEnvironment.isHeadless()) {
                System.err.println("No display available; use the command-line mode.\n\n" + USAGE);
                System.exit(2);
            }
            Gui.launch();
            return;
        }
        try {
            switch (args[0]) {
                case "keygen" -> {
                    need(args, 2);
                    Keys k = Keys.generate(new SecureRandom());
                    k.writePublic(Path.of(args[1] + ".pub"));
                    k.writePrivate(Path.of(args[1] + ".key"));
                    System.out.println("wrote " + args[1] + ".pub and " + args[1] + ".key");
                }
                case "encrypt" -> {
                    need(args, 4);
                    Keys pub = Keys.readPublic(Path.of(args[1]));
                    requireDistinct(args[2], args[3]);
                    Path tmp = Files.createTempFile(Path.of(args[3]).toAbsolutePath().getParent(), ".ccf", ".part");
                    try {
                        try (InputStream in = new BufferedInputStream(Files.newInputStream(Path.of(args[2])));
                             OutputStream out = new BufferedOutputStream(Files.newOutputStream(tmp))) {
                            FileCipher.encrypt(pub, in, out, new SecureRandom());
                        }
                        Files.move(tmp, Path.of(args[3]), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                    } finally {
                        Files.deleteIfExists(tmp);
                    }
                }
                case "decrypt" -> {
                    need(args, 4);
                    Keys priv = Keys.readPrivate(Path.of(args[1]));
                    requireDistinct(args[2], args[3]);
                    Path tmp = Files.createTempFile(Path.of(args[3]).toAbsolutePath().getParent(), ".ccf", ".part");
                    try {
                        try (InputStream in = new BufferedInputStream(Files.newInputStream(Path.of(args[2])));
                             OutputStream out = new BufferedOutputStream(Files.newOutputStream(tmp))) {
                            FileCipher.decrypt(priv, in, out);
                        }
                        Files.move(tmp, Path.of(args[3]), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                    } finally {
                        Files.deleteIfExists(tmp);
                    }
                }
                case "selftest" -> SelfTest.main(new String[0]);
                default -> {
                    System.err.println(USAGE);
                    System.exit(2);
                }
            }
        } catch (javax.crypto.AEADBadTagException e) {
            System.err.println("error: wrong key, or the file was modified");
            System.exit(1);
        } catch (IllegalArgumentException | java.io.IOException e) {
            System.err.println("error: " + e.getMessage());
            System.exit(1);
        }
    }

    /** True if both paths name the same file (also through links or relative paths). */
    static boolean sameFile(Path a, Path b) {
        try {
            if (Files.exists(a) && Files.exists(b)) return Files.isSameFile(a, b);
        } catch (java.io.IOException ignored) {
            // fall through to the path comparison
        }
        return a.toAbsolutePath().normalize().equals(b.toAbsolutePath().normalize());
    }

    private static void requireDistinct(String in, String out) {
        if (sameFile(Path.of(in), Path.of(out))) {
            throw new IllegalArgumentException("input and output must be different files");
        }
    }

    private static void need(String[] args, int n) {
        if (args.length != n) {
            System.err.println(USAGE);
            System.exit(2);
        }
    }
}
