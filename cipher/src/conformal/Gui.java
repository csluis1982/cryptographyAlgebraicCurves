package conformal;

import java.awt.BorderLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.File;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.SecureRandom;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.UIManager;

/** Desktop window for the conformal-curve file cipher. Uses only Swing from the JDK. */
public final class Gui {

    private final JFrame frame = new JFrame("Conformal-curve file cipher (research model)");
    private final JTextArea log = new JTextArea(9, 60);
    private File lastDir = new File(System.getProperty("user.dir"));

    // Encrypt tab
    private final JTextField encKey = new JTextField(34);
    private final JTextField encIn = new JTextField(34);
    private final JTextField encOut = new JTextField(34);
    // Decrypt tab
    private final JTextField decKey = new JTextField(34);
    private final JTextField decIn = new JTextField(34);
    private final JTextField decOut = new JTextField(34);

    public static void launch() {
        SwingUtilities.invokeLater(() -> {
            try {
                UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
            } catch (Exception ignored) {
                // default look and feel is fine
            }
            new Gui().show();
        });
    }

    private void show() {
        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Keys", keysTab());
        tabs.addTab("Encrypt", encryptTab());
        tabs.addTab("Decrypt", decryptTab());

        log.setEditable(false);
        log.setLineWrap(true);
        log.setWrapStyleWord(true);
        log.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        JScrollPane logPane = new JScrollPane(log);
        logPane.setBorder(BorderFactory.createTitledBorder("Log"));

        JPanel root = new JPanel(new BorderLayout(8, 8));
        root.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        root.add(tabs, BorderLayout.CENTER);
        root.add(logPane, BorderLayout.SOUTH);

        frame.setContentPane(root);
        frame.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        frame.pack();
        frame.setLocationRelativeTo(null);
        frame.setVisible(true);
        say("Ready. Group: x (+) y = (x + y)/(1 + xy) mod a " + MobiusGroup.P.bitLength()
                + "-bit prime, via T(z) = (1 + z)/(1 - z).");
    }

    // ---------- tabs ----------

    private JPanel keysTab() {
        JPanel p = form();
        JTextArea help = new JTextArea(String.join("\n",
                "A key pair has two files:",
                "  name.pub  - public key. Share it; anyone can encrypt files for you.",
                "  name.key  - private key. Keep it secret; it decrypts those files.",
                "",
                "Generating over an existing pair asks first: files encrypted for the",
                "old key can't be opened with a new one."));
        help.setEditable(false);
        help.setOpaque(false);
        JButton gen = new JButton("Generate key pair...");
        gen.addActionListener(e -> generateKeys());
        GridBagConstraints c = gbc(0, 0);
        c.gridwidth = 3;
        p.add(help, c);
        p.add(gen, gbc(0, 1));
        return p;
    }

    private JPanel encryptTab() {
        JPanel p = form();
        row(p, 0, "Public key (.pub):", encKey, () -> pick(encKey, false, "pub", null));
        row(p, 1, "File to encrypt:", encIn, () -> pick(encIn, false, null, () -> {
            encOut.setText(encIn.getText() + ".ccf");
        }));
        row(p, 2, "Save encrypted as:", encOut, () -> pick(encOut, true, "ccf", null));
        JButton go = new JButton("Encrypt");
        go.addActionListener(e -> encrypt(go));
        p.add(go, gbc(1, 3));
        return p;
    }

    private JPanel decryptTab() {
        JPanel p = form();
        row(p, 0, "Private key (.key):", decKey, () -> pick(decKey, false, "key", null));
        row(p, 1, "Encrypted file (.ccf):", decIn, () -> pick(decIn, false, "ccf", () -> {
            decOut.setText(defaultDecryptedName(decIn.getText()));
        }));
        row(p, 2, "Save decrypted as:", decOut, () -> pick(decOut, true, null, null));
        JButton go = new JButton("Decrypt");
        go.addActionListener(e -> decrypt(go));
        p.add(go, gbc(1, 3));
        return p;
    }

    // ---------- actions ----------

    private void generateKeys() {
        JFileChooser fc = chooser();
        fc.setDialogTitle("Name for the new key pair (e.g. alice)");
        if (fc.showSaveDialog(frame) != JFileChooser.APPROVE_OPTION) return;
        String base = fc.getSelectedFile().getPath().replaceAll("\\.(pub|key)$", "");
        Path pub = Path.of(base + ".pub");
        Path key = Path.of(base + ".key");
        if ((Files.exists(pub) || Files.exists(key)) && !confirm(
                "A key pair named " + pub.getFileName().toString().replace(".pub", "")
                + " already exists.\nReplace it? Files encrypted for the old key will no longer open.")) {
            return;
        }
        try {
            Keys k = Keys.generate(new SecureRandom());
            k.writePublic(pub);
            k.writePrivate(key);
            encKey.setText(pub.toString());
            decKey.setText(key.toString());
            say("Generated " + pub + " and " + key);
        } catch (Exception ex) {
            fail("Key generation failed", ex);
        }
    }

    private void encrypt(JButton button) {
        Path keyFile = path(encKey, "a public key");
        Path in = path(encIn, "a file to encrypt");
        Path out = path(encOut, "where to save the encrypted file");
        if (keyFile == null || in == null || out == null || !distinct(in, out) || !okToWrite(out)) return;
        run(button, "Encrypting " + in.getFileName(), () -> {
            Keys pub = Keys.readPublic(keyFile);
            writeAtomically(out, o -> {
                try (InputStream i = new BufferedInputStream(Files.newInputStream(in))) {
                    FileCipher.encrypt(pub, i, o, new SecureRandom());
                }
            });
            return "Encrypted " + in.getFileName() + " (" + Files.size(in) + " bytes) -> "
                    + out + " (" + Files.size(out) + " bytes)";
        });
    }

    private void decrypt(JButton button) {
        Path keyFile = path(decKey, "a private key");
        Path in = path(decIn, "an encrypted file");
        Path out = path(decOut, "where to save the decrypted file");
        if (keyFile == null || in == null || out == null || !distinct(in, out) || !okToWrite(out)) return;
        run(button, "Decrypting " + in.getFileName(), () -> {
            Keys priv = Keys.readPrivate(keyFile);
            writeAtomically(out, o -> {
                try (InputStream i = new BufferedInputStream(Files.newInputStream(in))) {
                    FileCipher.decrypt(priv, i, o);
                }
            });
            return "Decrypted " + in.getFileName() + " -> " + out + " (" + Files.size(out) + " bytes)";
        });
    }

    // ---------- helpers ----------

    private interface Job { String run() throws Exception; }
    private interface Writer { void write(OutputStream out) throws Exception; }

    /** Runs a job off the UI thread, disabling the button meanwhile. */
    private void run(JButton button, String start, Job job) {
        button.setEnabled(false);
        say(start + "...");
        new SwingWorker<String, Void>() {
            @Override protected String doInBackground() throws Exception {
                return job.run();
            }
            @Override protected void done() {
                button.setEnabled(true);
                try {
                    say(get());
                } catch (Exception ex) {
                    Throwable cause = ex.getCause() != null ? ex.getCause() : ex;
                    if (cause instanceof javax.crypto.AEADBadTagException) {
                        fail("Wrong key, or the file was modified. Nothing was written.", null);
                    } else {
                        fail("Failed", cause);
                    }
                }
            }
        }.execute();
    }

    /** Writes to a temporary file first, so a failure never leaves a partial output. */
    private static void writeAtomically(Path out, Writer writer) throws Exception {
        Path dir = out.toAbsolutePath().getParent();
        Path tmp = Files.createTempFile(dir, ".ccf", ".part");
        try {
            try (OutputStream o = new BufferedOutputStream(Files.newOutputStream(tmp))) {
                writer.write(o);
            }
            Files.move(tmp, out, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    static String defaultDecryptedName(String encrypted) {
        String plain = encrypted.endsWith(".ccf") ? encrypted.substring(0, encrypted.length() - 4) : encrypted;
        int slash = Math.max(plain.lastIndexOf('/'), plain.lastIndexOf('\\'));
        int dot = plain.lastIndexOf('.');
        return dot > slash + 1
                ? plain.substring(0, dot) + "-decrypted" + plain.substring(dot)
                : plain + "-decrypted";
    }

    private boolean distinct(Path in, Path out) {
        if (Main.sameFile(in, out)) {
            JOptionPane.showMessageDialog(frame, "The output must be a different file from the input.");
            return false;
        }
        return true;
    }

    private boolean okToWrite(Path out) {
        return !Files.exists(out) || confirm(out.getFileName() + " already exists. Replace it?");
    }

    private Path path(JTextField field, String what) {
        String t = field.getText().trim();
        if (t.isEmpty()) {
            JOptionPane.showMessageDialog(frame, "Please choose " + what + ".");
            return null;
        }
        return Path.of(t);
    }

    private void pick(JTextField target, boolean save, String ext, Runnable after) {
        JFileChooser fc = chooser();
        if (!target.getText().isBlank()) fc.setSelectedFile(new File(target.getText()));
        if (ext != null && !save) {
            fc.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter("." + ext + " files", ext));
        }
        int r = save ? fc.showSaveDialog(frame) : fc.showOpenDialog(frame);
        if (r != JFileChooser.APPROVE_OPTION) return;
        lastDir = fc.getCurrentDirectory();
        target.setText(fc.getSelectedFile().getPath());
        if (after != null) after.run();
    }

    private JFileChooser chooser() {
        JFileChooser fc = new JFileChooser(lastDir);
        fc.setAcceptAllFileFilterUsed(true);
        return fc;
    }

    private boolean confirm(String message) {
        return JOptionPane.showConfirmDialog(frame, message, "Confirm", JOptionPane.YES_NO_OPTION,
                JOptionPane.WARNING_MESSAGE) == JOptionPane.YES_OPTION;
    }

    private void say(String message) {
        log.append(LocalTime.now().format(DateTimeFormatter.ofPattern("HH:mm:ss")) + "  " + message + "\n");
        log.setCaretPosition(log.getDocument().getLength());
    }

    private void fail(String message, Throwable ex) {
        String text = ex == null ? message : message + ": " + ex.getMessage();
        say("ERROR  " + text);
        JOptionPane.showMessageDialog(frame, text, "Error", JOptionPane.ERROR_MESSAGE);
    }

    private static JPanel form() {
        JPanel p = new JPanel(new GridBagLayout());
        p.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));
        return p;
    }

    private static void row(JPanel p, int y, String label, JTextField field, Runnable browse) {
        p.add(new JLabel(label), gbc(0, y));
        GridBagConstraints c = gbc(1, y);
        c.fill = GridBagConstraints.HORIZONTAL;
        c.weightx = 1;
        p.add(field, c);
        JButton b = new JButton("Browse...");
        b.addActionListener(e -> browse.run());
        p.add(b, gbc(2, y));
    }

    private static GridBagConstraints gbc(int x, int y) {
        GridBagConstraints c = new GridBagConstraints();
        c.gridx = x;
        c.gridy = y;
        c.insets = new Insets(4, 4, 4, 4);
        c.anchor = GridBagConstraints.WEST;
        return c;
    }
}
