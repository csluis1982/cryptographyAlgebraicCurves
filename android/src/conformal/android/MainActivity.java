package conformal.android;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.res.Configuration;
import android.database.Cursor;
import android.graphics.Insets;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Bundle;
import android.provider.DocumentsContract;
import android.provider.OpenableColumns;
import android.text.InputType;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import conformal.FileCipher;
import conformal.Keys;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.SecureRandom;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import javax.crypto.AEADBadTagException;

/**
 * One screen with three sections: Keys, Encrypt and Decrypt.
 *
 * <p>Keys live in app-private storage. A result is first written to the private cache and only
 * then copied to the place the user picks, so a failed decryption never produces a file.
 */
public final class MainActivity extends Activity {

    private static final int PICK_ENCRYPT = 1, PICK_DECRYPT = 2, SAVE_RESULT = 3, IMPORT_KEY = 4, EXPORT_KEY = 5;
    private static final String[] SECTIONS = {"Keys", "Encrypt", "Decrypt"};

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final Button[] tabs = new Button[3];
    private final LinearLayout[] pages = new LinearLayout[3];
    private final List<View> actions = new ArrayList<>();

    private LinearLayout keyList;
    private EditText newName;
    private Spinner encryptKey, decryptKey;
    private TextView encryptFile, decryptFile, log;
    private ProgressBar progress;
    private File keyDir, result;

    // Kept across a restart of the activity while a system picker is open.
    private int section;
    private Uri encryptUri, decryptUri;
    private String exportName;

    private interface Job { void run() throws Exception; }

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        keyDir = new File(getFilesDir(), "keys");
        keyDir.mkdirs();
        result = new File(getCacheDir(), "result");
        if (state == null) {
            result.delete();
        } else {
            section = state.getInt("section");
            encryptUri = state.getParcelable("encryptUri", Uri.class);
            decryptUri = state.getParcelable("decryptUri", Uri.class);
            exportName = state.getString("exportName");
        }
        setContentView(buildScreen());
        if (state != null) log.setText(state.getString("log"));
        if (encryptUri != null) encryptFile.setText(nameOf(encryptUri));
        if (decryptUri != null) decryptFile.setText(nameOf(decryptUri));
        refreshKeys();
        showSection(section);
        if (state == null) say("Ready.");
    }

    @Override
    protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        state.putInt("section", section);
        state.putParcelable("encryptUri", encryptUri);
        state.putParcelable("decryptUri", decryptUri);
        state.putString("exportName", exportName);
        state.putString("log", log.getText().toString());
    }

    @Override
    protected void onDestroy() {
        worker.shutdown();
        super.onDestroy();
    }

    // ---- keys ----

    private File file(String name) {
        return new File(keyDir, name);
    }

    private List<String> keyNames(String suffix) {
        List<String> names = new ArrayList<>();
        String[] files = keyDir.list();
        if (files != null) {
            Arrays.sort(files, String.CASE_INSENSITIVE_ORDER);
            for (String f : files) {
                if (f.endsWith(suffix)) names.add(f.substring(0, f.length() - suffix.length()));
            }
        }
        return names;
    }

    private void generate() {
        String name = newName.getText().toString().trim();
        if (!name.matches("[\\w][\\w .@-]*")) {
            fail("Enter a name for the key, using letters, digits, spaces, dots or dashes.");
            return;
        }
        ifFree(name, () -> work("Creating key pair " + name, () -> {
            store(name, Keys.generate(new SecureRandom()));
            ui(() -> {
                newName.setText("");
                refreshKeys();
                say("Created key pair " + name + ".");
            });
        }));
    }

    /** Runs the action at once if the name is unused, otherwise after the user agrees to replace. */
    private void ifFree(String name, Runnable action) {
        if (!file(name + ".key").exists() && !file(name + ".pub").exists()) {
            action.run();
            return;
        }
        new AlertDialog.Builder(this).setTitle("Replace " + name + "?")
                .setMessage("A key with this name already exists. If you replace it, files encrypted for "
                        + "the old key can no longer be opened on this phone.")
                .setPositiveButton("Replace", (d, w) -> action.run())
                .setNegativeButton("Cancel", null).show();
    }

    private void store(String name, Keys keys) throws IOException {
        if (keys.secret != null) {
            keys.writePrivate(file(name + ".key").toPath());
        } else {
            file(name + ".key").delete();
        }
        keys.writePublic(file(name + ".pub").toPath());
    }

    private void importKey(Uri uri) {
        String fileName = nameOf(uri);
        String name = fileName.replaceAll("\\.(pub|key)$", "").replaceAll("[^\\w .@-]", "_");
        work("Reading " + fileName, () -> {
            File tmp = File.createTempFile("import", null, getCacheDir());
            Keys keys;
            try {
                try (InputStream in = open(uri); OutputStream out = new FileOutputStream(tmp)) {
                    byte[] head = in.readNBytes(16 * 1024); // real key files are under 1 KB
                    out.write(head);
                }
                keys = readAnyKey(tmp);
            } finally {
                tmp.delete();
            }
            ui(() -> ifFree(name, () -> work("Importing " + name, () -> {
                store(name, keys);
                ui(() -> {
                    refreshKeys();
                    say("Imported " + name + (keys.secret != null ? " (public and private key)." : " (public key only)."));
                });
            })));
        });
    }

    private static Keys readAnyKey(File f) throws IOException {
        try {
            return Keys.readPrivate(f.toPath());
        } catch (IOException | IllegalArgumentException notPrivate) {
            try {
                return Keys.readPublic(f.toPath());
            } catch (IOException | IllegalArgumentException notPublic) {
                throw new IOException("this is not a conformal-cipher key file");
            }
        }
    }

    private void export(String fileName) {
        exportName = fileName;
        create(fileName, EXPORT_KEY);
    }

    private void refreshKeys() {
        List<String> all = keyNames(".pub"), own = keyNames(".key");
        fill(encryptKey, all);
        fill(decryptKey, own);
        keyList.removeAllViews();
        if (all.isEmpty()) keyList.addView(text("No keys yet. Create one above, or import a file.", 15));
        for (String name : all) {
            boolean mine = own.contains(name);
            TextView title = text(name + (mine ? "" : "  (public only)"), 17);
            title.setTypeface(Typeface.DEFAULT_BOLD);
            keyList.addView(title);
            LinearLayout row = new LinearLayout(this);
            row.addView(button("Save .pub", () -> export(name + ".pub")), weighted());
            if (mine) {
                row.addView(button("Save .key", () -> new AlertDialog.Builder(this)
                        .setTitle("Export the private key?")
                        .setMessage("Anyone who gets this file can decrypt your files. It is not password-protected.")
                        .setPositiveButton("Export", (d, w) -> export(name + ".key"))
                        .setNegativeButton("Cancel", null).show()), weighted());
            }
            row.addView(button("Delete", () -> new AlertDialog.Builder(this)
                    .setTitle("Delete " + name + "?")
                    .setMessage(mine ? "Files encrypted for this key can no longer be opened, unless you saved a copy of its .key file."
                            : "You will need the .pub file again to encrypt for this person.")
                    .setPositiveButton("Delete", (d, w) -> {
                        file(name + ".key").delete();
                        file(name + ".pub").delete();
                        refreshKeys();
                        say("Deleted key " + name + ".");
                    })
                    .setNegativeButton("Cancel", null).show()), weighted());
            keyList.addView(row);
        }
    }

    private void fill(Spinner spinner, List<String> names) {
        Object before = spinner.getSelectedItem();
        ArrayAdapter<String> a = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item, names);
        a.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        spinner.setAdapter(a);
        if (before != null && names.contains(before.toString())) spinner.setSelection(names.indexOf(before.toString()));
    }

    // ---- encrypt and decrypt ----

    private void encrypt() {
        Object key = encryptKey.getSelectedItem();
        if (key == null) { fail("Create or import a key first, in the Keys section."); return; }
        if (encryptUri == null) { fail("Choose a file to encrypt first."); return; }
        Uri source = encryptUri;
        String name = nameOf(source);
        work("Encrypting " + name + " for " + key, () -> {
            Keys pub = Keys.readPublic(file(key + ".pub").toPath());
            transform(source, (in, out) -> FileCipher.encrypt(pub, in, out, new SecureRandom()));
            ui(() -> {
                say("Encrypted. Choose where to save it.");
                create(name + ".ccf", SAVE_RESULT);
            });
        });
    }

    private void decrypt() {
        Object key = decryptKey.getSelectedItem();
        if (key == null) { fail("Create or import a private key first, in the Keys section."); return; }
        if (decryptUri == null) { fail("Choose a file to decrypt first."); return; }
        Uri source = decryptUri;
        String name = nameOf(source);
        work("Decrypting " + name + " with " + key, () -> {
            Keys priv = Keys.readPrivate(file(key + ".key").toPath());
            transform(source, (in, out) -> FileCipher.decrypt(priv, in, out));
            ui(() -> {
                say("Decrypted. Choose where to save it.");
                create(decryptedName(name), SAVE_RESULT);
            });
        });
    }

    private interface Transform { void apply(InputStream in, OutputStream out) throws Exception; }

    private void transform(Uri source, Transform t) throws Exception {
        boolean done = false;
        try (InputStream in = new BufferedInputStream(open(source));
             OutputStream out = new BufferedOutputStream(new FileOutputStream(result))) {
            t.apply(in, out);
            done = true;
        } finally {
            if (!done) result.delete();
        }
    }

    private void saveTo(Uri target, File source, boolean deleteSource) {
        work("Saving " + nameOf(target), () -> {
            boolean done = false;
            try (InputStream in = new FileInputStream(source);
                 OutputStream out = getContentResolver().openOutputStream(target, "wt")) {
                in.transferTo(out);
                done = true;
            } finally {
                if (deleteSource) source.delete();
                if (!done) discard(target);
            }
            ui(() -> say("Saved " + nameOf(target) + "."));
        });
    }

    private void discard(Uri target) {
        try {
            DocumentsContract.deleteDocument(getContentResolver(), target);
        } catch (Exception ignored) {
            // The original error is the one worth reporting.
        }
    }

    /** report.pdf.ccf becomes report-decrypted.pdf, as in the desktop version. */
    static String decryptedName(String name) {
        String plain = name.endsWith(".ccf") ? name.substring(0, name.length() - 4) : name;
        int dot = plain.lastIndexOf('.');
        return dot > 0 ? plain.substring(0, dot) + "-decrypted" + plain.substring(dot) : plain + "-decrypted";
    }

    // ---- system file picker ----

    private void pick(int request) {
        start(new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"), request);
    }

    private void create(String name, int request) {
        start(new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                .setType("application/octet-stream").putExtra(Intent.EXTRA_TITLE, name), request);
    }

    private void start(Intent intent, int request) {
        try {
            startActivityForResult(intent, request);
        } catch (ActivityNotFoundException e) {
            fail("This phone has no file picker.");
        }
    }

    @Override
    protected void onActivityResult(int request, int code, Intent data) {
        Uri uri = code == RESULT_OK && data != null ? data.getData() : null;
        if (uri == null) {
            if (request == SAVE_RESULT) {
                result.delete();
                say("Not saved.");
            }
            return;
        }
        switch (request) {
            case PICK_ENCRYPT -> {
                encryptUri = uri;
                encryptFile.setText(nameOf(uri));
            }
            case PICK_DECRYPT -> {
                decryptUri = uri;
                decryptFile.setText(nameOf(uri));
            }
            case SAVE_RESULT -> saveTo(uri, result, true);
            case IMPORT_KEY -> importKey(uri);
            case EXPORT_KEY -> saveTo(uri, file(exportName), false);
            default -> { }
        }
    }

    private InputStream open(Uri uri) throws IOException {
        InputStream in = getContentResolver().openInputStream(uri);
        if (in == null) throw new FileNotFoundException("can't open " + uri);
        return in;
    }

    private String nameOf(Uri uri) {
        try (Cursor c = getContentResolver().query(uri, new String[] {OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst() && c.getString(0) != null) return c.getString(0);
        } catch (RuntimeException ignored) {
            // Fall back to the address below.
        }
        String last = uri.getLastPathSegment();
        return last == null ? "file" : last;
    }

    // ---- background work and log ----

    private void work(String what, Job job) {
        busy(true);
        say(what + "...");
        worker.execute(() -> {
            try {
                job.run();
            } catch (AEADBadTagException e) {
                ui(() -> fail("Wrong key, or the file was modified. Nothing was saved."));
            } catch (OutOfMemoryError e) {
                ui(() -> fail("This file is too large for the phone's memory."));
            } catch (Exception e) {
                ui(() -> fail(e.getMessage() == null ? e.toString() : e.getMessage()));
            } finally {
                ui(() -> busy(false));
            }
        });
    }

    private void ui(Runnable r) {
        runOnUiThread(() -> {
            if (!isDestroyed()) r.run();
        });
    }

    private void busy(boolean on) {
        progress.setVisibility(on ? View.VISIBLE : View.INVISIBLE);
        for (View v : actions) v.setEnabled(!on);
    }

    private void say(String message) {
        String time = LocalTime.now().format(DateTimeFormatter.ofPattern("HH:mm:ss"));
        log.setText(time + "  " + message + "\n" + log.getText()); // newest first
    }

    private void fail(String message) {
        say("ERROR  " + message);
        new AlertDialog.Builder(this).setTitle("Error").setMessage(message).setPositiveButton("OK", null).show();
    }

    // ---- layout ----

    private View buildScreen() {
        LinearLayout root = column();
        int side = dp(16);
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            Insets i = insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout()
                    | WindowInsets.Type.ime());
            v.setPadding(side + i.left, dp(8) + i.top, side + i.right, dp(8) + i.bottom);
            return WindowInsets.CONSUMED;
        });
        boolean dark = (getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK)
                == Configuration.UI_MODE_NIGHT_YES;
        int light = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS;
        getWindow().getDecorView().getWindowInsetsController().setSystemBarsAppearance(dark ? 0 : light, light);

        TextView title = text("Conformal Cipher", 24);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        root.addView(title);
        root.addView(text("Research model, not for real secrets.", 14));

        LinearLayout bar = new LinearLayout(this);
        for (int i = 0; i < 3; i++) {
            int index = i;
            tabs[i] = new Button(this);
            tabs[i].setText(SECTIONS[i]);
            tabs[i].setAllCaps(false);
            tabs[i].setOnClickListener(v -> showSection(index));
            bar.addView(tabs[i], weighted());
        }
        root.addView(bar);

        LinearLayout body = column();
        pages[0] = keysPage();
        pages[1] = encryptPage();
        pages[2] = decryptPage();
        for (LinearLayout p : pages) body.addView(p);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(body);
        root.addView(scroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 3));

        progress = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progress.setIndeterminate(true);
        progress.setVisibility(View.INVISIBLE);
        root.addView(progress);
        log = text("", 13);
        log.setTypeface(Typeface.MONOSPACE);
        log.setTextIsSelectable(true);
        ScrollView logScroll = new ScrollView(this);
        logScroll.addView(log);
        root.addView(logScroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        return root;
    }

    private LinearLayout keysPage() {
        LinearLayout p = column();
        p.addView(text("Share your .pub file so others can encrypt for you. Keep the .key file private.", 15));
        newName = new EditText(this);
        newName.setHint("Name for a new key");
        newName.setSingleLine(true);
        newName.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        p.addView(newName);
        LinearLayout row = new LinearLayout(this);
        row.addView(button("Create key pair", this::generate), weighted());
        row.addView(button("Import key file", () -> pick(IMPORT_KEY)), weighted());
        p.addView(row);
        keyList = column();
        p.addView(keyList);
        return p;
    }

    private LinearLayout encryptPage() {
        LinearLayout p = column();
        p.addView(text("Encrypt for", 15));
        p.addView(encryptKey = new Spinner(this));
        p.addView(button("Choose file", () -> pick(PICK_ENCRYPT)));
        p.addView(encryptFile = text("No file chosen", 15));
        p.addView(button("Encrypt and save", this::encrypt));
        return p;
    }

    private LinearLayout decryptPage() {
        LinearLayout p = column();
        p.addView(text("Decrypt with", 15));
        p.addView(decryptKey = new Spinner(this));
        p.addView(button("Choose .ccf file", () -> pick(PICK_DECRYPT)));
        p.addView(decryptFile = text("No file chosen", 15));
        p.addView(button("Decrypt and save", this::decrypt));
        return p;
    }

    private void showSection(int index) {
        section = index;
        for (int i = 0; i < 3; i++) {
            pages[i].setVisibility(i == index ? View.VISIBLE : View.GONE);
            tabs[i].setSelected(i == index);
            tabs[i].setAlpha(i == index ? 1f : 0.55f);
            tabs[i].setTypeface(i == index ? Typeface.DEFAULT_BOLD : Typeface.DEFAULT);
        }
    }

    private LinearLayout column() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        return l;
    }

    private TextView text(String s, int sp) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(sp);
        t.setPadding(dp(4), dp(6), dp(4), dp(6));
        return t;
    }

    private Button button(String label, Runnable action) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setOnClickListener(v -> action.run());
        actions.add(b);
        return b;
    }

    private static LinearLayout.LayoutParams weighted() {
        return new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1);
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }
}
