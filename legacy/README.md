# Envelope Room

This is the preserved original AES/PBKDF2 project. Commands below run from this `legacy/` directory. The embedded screenshot and browser-check narrative describe that original implementation; they are not new HPKE-workbench evidence. The current presentation uses the rebuild's dark theme and bundled fonts, while the engine and its tests remain preserved.

A local file-encryption workbench using WebCrypto AES-256-GCM and PBKDF2-HMAC-SHA-256. Seal binary files, inspect the format boundary, reject altered envelopes, and recover bytes only after authentication succeeds.

![Verified recovery](docs/workbench.png)

## Run

```sh
python run.py --port 8000
```

Open http://127.0.0.1:8000 in a modern browser. Python 3.10+ serves only static assets. Cryptography runs in a module worker in the browser's secure localhost context. No packages, remote APIs, uploads, analytics, or automatic persistence are used. Node 22+ runs the tests.

The file form sits beside an envelope preview and explicit authentication status. A seal appears only after encryption succeeds; the flap opens only after authenticated recovery. Processing uses a restrained shadow pulse. Reduced-motion preferences disable transitions and animation. Header inspection remains visibly unverified.

## Use

Choose a file of up to 8 MiB, or load the fictional example. Enter a long unique passphrase twice, then seal it. Save `sealed.envr`; retain the passphrase separately. **Test recovery with this envelope** moves the generated envelope into recovery mode. Enter the same passphrase to authenticate and download `recovered.bin`, then rename it to the original extension.

Original filenames are not embedded in the format. Empty files and all binary byte values are supported. Encryption requires at least 12 Unicode code points, with at most 1,024 UTF-8 bytes. This minimum is an input bound, not an entropy estimate. Passphrases preserve spaces and Unicode spelling exactly: no trimming or normalization. Unpaired surrogates are rejected.

Passphrase fields are cleared after an operation starts. Changing the input, mode, or passphrase discards prior output. A wrong passphrase and an authentication failure share one error message, and neither enables a plaintext download. Header inspection alone is explicitly unauthenticated.

## Envelope format

| Offset | Bytes | Meaning                                            |
| ------ | ----- | -------------------------------------------------- |
| 0      | 8     | ASCII magic/version `ENVROOM1`                     |
| 8      | 4     | Big-endian PBKDF2 iteration count, exactly 600,000 |
| 12     | 16    | Fresh cryptographically random salt                |
| 28     | 12    | Fresh cryptographically random GCM nonce           |
| 40     | 4     | Big-endian plaintext byte length                   |
| 44     | N     | Ciphertext                                         |
| 44 + N | 16    | GCM authentication tag                             |

The complete 44-byte header is authenticated as GCM additional data. The format overhead is 60 bytes. AES keys are 256 bits and non-extractable; the GCM tag is 128 bits. `crypto.getRandomValues` generates salt and nonce independently for every seal. The key is derived from exact UTF-8 passphrase bytes with PBKDF2-HMAC-SHA-256.

The parser rejects unsupported magic/version, any other iteration count, truncated data, trailing bytes, inconsistent lengths, and payloads beyond 8 MiB before key derivation. Fixing the work factor prevents an untrusted file from requesting arbitrary KDF work. The version is intentionally not a general-purpose interoperable archive format.

The report includes the visible envelope parameters and SHA-256 of the complete envelope. It does not contain the passphrase, key, original filename, plaintext, or plaintext fingerprint. `authenticated: true` means the app created the envelope or successfully authenticated it; it is an application report, not a signed proof of identity or authenticity to another party.

## Security boundaries

The visible header reveals file length and cryptographic parameters. Offline guessing remains possible against a weak passphrase; PBKDF2 slows guesses but cannot create entropy. There is no account authentication, password reset, key escrow, key rotation, streaming encryption, or recipient identity verification. There is no claim of FIPS validation or independent security audit.

The browser and page code must be trusted. A compromised device, malicious extension, modified source, or keylogger can capture files and passphrases. Downloaded plaintext remains unencrypted on disk. Clearing the workspace overwrites held byte arrays where possible and drops references; JavaScript cannot guarantee memory erasure of strings, runtime copies, or browser/download buffers. Keys are non-extractable through the WebCrypto API but are not isolated from compromised page logic.

The Python server binds to loopback, checks Host headers, and exposes only an asset allowlist. Its CSP blocks network connections and external scripts. The app remains a portfolio implementation rather than an audited vault product.

## Verification

```sh
npm test
npm run check
python -m unittest discover -s tests -v
```

Eight JavaScript tests cover empty/all-byte/Unicode files, the full 8 MiB boundary, fresh randomness, exact UTF-8 passphrases, malformed formats, wrong passwords, and bit flips in salt, nonce, ciphertext, and tag. Independent Node `createCipheriv`/`createDecipheriv` plus `pbkdf2Sync` verify interoperability in both directions with the WebCrypto format. A Python test checks static asset isolation and Host handling. CI covers Node 22/24 on Linux and Node 24 on Windows.

Browser checks cover confirmation mismatch, successful sealing, wrong-password rejection, recovery, actual file re-import, a tampered downloaded envelope, stale-output invalidation, and clearing. The refreshed browser check verified the plain sample record byte-for-byte after recovery (57 bytes). Earlier verification also checked the 44-byte header, 16-byte tag, and report digest.

## References

- [W3C Web Cryptography API](https://www.w3.org/TR/webcrypto-1/) defines AES-GCM additional data, tags, and PBKDF2 operations.
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) lists 600,000 iterations for PBKDF2-HMAC-SHA-256. That guidance concerns password storage; it informs this fixed KDF cost, not a claim that this file format has been reviewed by OWASP.
