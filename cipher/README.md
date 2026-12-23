# Conformal-curve file cipher

A research model of a file cipher built on the conformal map

    T(z) = (1 + z) / (1 - z)

**For research and teaching only. Not reviewed or hardened for production use.**

## The idea

T is a Möbius transformation: its graph `w(1 - z) = 1 + z` is an algebraic curve, and T
is conformal on the whole Riemann sphere. It turns the addition law

    x ⊕ y = (x + y) / (1 + xy)

into multiplication, `T(x ⊕ y) = T(x) · T(y)`. The same formulas work modulo a large
prime p, where undoing repeated ⊕ is a discrete logarithm problem. The cipher uses that
group for ElGamal-style key encapsulation:

1. Key pair: secret `s`, public `H = s·G`, with base point `G = T⁻¹(4) = 3/5 mod p`.
2. Encrypt: random `r`, send `C1 = r·G`, shared point `S = r·H`.
3. The session key `K = SHA-256("CCF1" ‖ S)` encrypts the file with AES-256-GCM.
4. Decrypt: `S = s·C1`, derive `K`, decrypt and verify.

`p` is the 2048-bit safe prime from RFC 3526 (group 14). Points are stored projectively
as `(X : Z)`, so each ⊕ is the Möbius matrix `[[Z2, X2], [X2, Z2]]` acting on `(X1, Z1)`.

Through T the scheme is exactly classical ElGamal in F_p*: it inherits that security,
with no new strength and no new weakness. Its research value is the conformal reading of
a known primitive. The full derivation, including why the earlier map `z / (1 - |z|)` is
not conformal, is in the project notes.

## Build and run

Needs Java 17 or newer, no other dependencies.

```sh
./build.sh
java -jar conformal-cipher.jar                       # opens the desktop window
java -jar conformal-cipher.jar selftest
java -jar conformal-cipher.jar keygen alice           # alice.pub, alice.key
java -jar conformal-cipher.jar encrypt alice.pub report.pdf report.pdf.ccf
java -jar conformal-cipher.jar decrypt alice.key report.pdf.ccf report-copy.pdf
```

The window has three tabs: **Keys** (generate a pair; asks before replacing one),
**Encrypt** and **Decrypt** (pick a key and files with Browse). Work runs in the
background and a failure never leaves a partial output file.

Encrypted file layout: `"CCF1"` | C1 (256 bytes) | nonce (12 bytes) | ciphertext | tag (16 bytes).

## Known limits

- Decryption holds the whole plaintext in memory until the GCM tag is verified.
- BigInteger arithmetic is not constant-time, so there is no side-channel protection.
- The private key file is stored unencrypted (on Linux and macOS it is made owner-only).
