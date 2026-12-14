# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.0] - 2026-12-15

### Added

- **OpenPGP v6 key generation (RFC 9580, experimental, opt-in)** via `--v6` (or the advanced-mode GUI checkbox): 256-bit fingerprints, native Ed25519 (27) / X25519 (25) algorithm tags, a Direct Key signature carrying key flags/features/preferences, SEIPDv2 feature + preferred AEAD ciphersuites, RSA keys of at least 3072 bits, and AEAD-protected (OCB/AES-256/Argon2) secret keys. Default key generation remains v4 for gpg interoperability
- **Post-quantum key generation (RFC 9980, experimental, opt-in)**: `--pqc` (ML-DSA-65+Ed25519 master/signing subkey + ML-KEM-768+X25519 encryption subkey), `--pqc-high` (ML-DSA-87+Ed448 + ML-KEM-1024+X448) and `--pqc-enc-subkey` (ML-KEM-768+X25519 subkey on a v4 key, RFC 9980 Appendix A.2). ML-DSA, SLH-DSA and ML-KEM can also be requested explicitly via `--master`/`--subkey`; SLH-DSA signatures are large (7.9–29.8 kB) and never used by the presets
- CLI `#id` key selection now accepts full 40-hex (v4) and 64-hex (v6) fingerprints in addition to 8/16-hex key IDs and 32-hex fingerprint suffixes
- GUI: v6 checkbox (advanced mode, or when v6/PQC is requested on the command line), dynamic algorithm combos for PQC algorithms, and preset application for `--pqc`/`--pqc-high`/`--pqc-enc-subkey`; `ML-KEM-768+X25519` is also offered as a subkey on v4 keys
- Reading, decrypting and verifying foreign v6/PQC material is always enabled, regardless of the generation flags
- **Session-encrypted temp files** (`SecureTempFile`): decrypted literal data and tar staging areas are encrypted with ChaCha20-Poly1305 under a random per-JVM session key — plaintext is never written to disk in clear; orphans from `kill -9` hold ciphertext only
- **ZipCodec**: streaming TarArchive → ZIP export (DEFLATE) with POSIX permissions, mtime, owner/group and symlinks (Info-ZIP format)
- CLI `--zip FILE` flag to save message attachments as a single ZIP archive (alternative to `--output-dir`)
- GUI **"Export zip..."** button in ReceivePanel for tar archive ZIP export with progress
- Large entry support: decoded tar entries >50 MB are staged per-entry into session-encrypted temp files and streamed during export/extraction with bounded memory
- `TarCodec.toTarArchive(CompoundMessage)` converts legacy v1 compound attachments for the `--zip` path
- **PAX tar format** for compound messages replacing custom PGPC v1/v2 format: recursive directory support, POSIX file permissions, symlink support, and full metadata preservation
- `TarEntry`, `TarArchive`, `TarCodec` model classes for tar encode/decode
- Symlink support in tar archives (linkFlag 0x32, mode 0120777)
- POSIX file permissions preservation (644, 600, 755 etc.) during encrypt/decrypt
- Owner/group metadata preservation and restoration with POSIX `FileAttributeView`
- JTree-based attachment tree in SendPanel with recursive directory display
- Directory attachment support via file chooser and drag-and-drop in SendPanel
- Delete key binding to remove attachments in SendPanel
- Tree expansion state preservation after attachment removal
- `Ctrl+A` (select all) and `Ctrl+S` (save) key bindings in ReceivePanel
- Conflict resolver dialog (Overwrite/Skip/Rename) in ReceivePanel for duplicate files
- Status bar with click-to-dismiss feedback in ReceivePanel
- Multi-select file attachment support in SendPanel
- CLI `--attach` flag now supports directories and symlinks
- `CliException` constructors accepting a `Throwable` cause to preserve original stack traces
- `AppLog.error()` logging for all CLI failures with full stack trace in `pgp-tools.log`
- `TarArchive.extractTo()` returns `List<String>` of warnings for metadata restoration failures

### Changed

- Encrypted layers addressed to **v6 keys** are now written as a **v2 SEIPD payload with v6
  PKESK packets** (AEAD OCB, 64 KiB chunks) instead of v3 PKESK + v1 SEIPD: RFC 9580
  table 26 requires the versions to match, and Sequoia rejects ML-KEM-1024+X448 in a v1
  SEIPD message. Layers with any v4 recipient, a non-AES cipher (v2 SEIPD is emitted for
  AES-128/192/256 only), a password-only layer or a custom (private-use) cipher keep the
  v3 PKESK + v1 SEIPD path. A layer combining ML-KEM-1024+X448 with v4 recipients or a
  non-AES cipher fails with an explicit error instead of producing a message peers cannot read
- Bouncy Castle 1.86 → 1.87 (adds RFC 9980 post-quantum algorithms and the
  `JcaAEADSecretKeyEncryptorBuilder` needed for v6 secret keys). Verified with v4 and v6
  sign/encrypt/decrypt, ML-DSA/ML-KEM/SLH-DSA round-trips, password layers, custom AEAD
  tags 100-104, XZ compression, tar+symlink round-trip and the RFC 9980 A.1–A.5 test vectors
- Key IDs are now displayed as 16 hex digits (`0x%016X`) in `--list`, decrypt metadata and
  GUI messages; the short 8-hex form is still accepted for selection
- `PGPKeyInfo.toString()` omits the bit length for algorithms where it is meaningless
  (post-quantum keys)
- Bouncy Castle 1.84 → 1.86 (security: 32 CVEs fixed in 1.85 including OpenPGP
  CFB quick-check oracle, inline-signature policy, AEAD final tag, Argon2 S2K and
  user-attribute DoS paths; side-channel hardening in 1.86). Compat fix:
  `CustomPGPDataEncryptorBuilder` now implements the BC 1.85 `build(byte[], byte[])`
  v2-SEIPD method (throws `UnsupportedOperationException`, custom tags never use v6 AEAD).
  Verified with RSA/ECDSA/Ed25519/Ed448 sign+verify, password layers,
  custom AEAD tags 100-104, tar+symlink round-trip and bidirectional gpg interop.
  Fat jar shrinks ~1.6 MB (bcprov 8.9 → 7.2 MB)
- commons-compress 1.26.0 → 1.28.0 (Java 8+, no removed tar/zip APIs in use); the direct
  commons-codec dependency is dropped — codec 1.19.0 (plus commons-io/commons-lang3) now
  arrives transitively via compress, which needs it at runtime
- DecryptCommand streams raw bytes (`decodeText` always `false`); removed `--text`/`--binary` flags (CLI never decoded literal data as text)
- `TarCodec.encode` stages plaintext tar through `SecureTempFile` instead of a plain temp file
- `DecryptResult` exposes `getSecureTempFile()` instead of `getTempFilePath()` — temp staging is always session-encrypted
- EncryptCommand: `Files.getLastModifiedTime` now uses `LinkOption.NOFOLLOW_LINKS` to avoid following symlinks during tar entry creation
- Attachment tree is now the source of truth for tar structure (refactored SendPanel)
- Relative paths shown in SendPanel attachment tree instead of absolute paths
- `ReceivePanel.restoreOwnership()` collects and returns warnings instead of silently swallowing exceptions
- `TarArchive.extractTo()` logs metadata restoration failures via `AppLog.error()`
- DecryptCommand prints metadata warnings to stderr
- `PGPTool.runCli()` logs all CLI failures via `AppLog.error()` in addition to stderr output
- 19 exception wrapping sites across CLI packages now pass the original exception as cause
- Warning messages translated from Italian to English

### Fixed

- Newly generated certificates now embed a **primary key binding signature (backsig, type 0x19)**
  in every signing-capable subkey binding: Sequoia and GnuPG otherwise treat the subkey binding
  as invalid and refuse to verify signatures made by the subkey (`No binding signature at time …`,
  `Bad Signatures: 1`). Signatures made by v4, v6 and PQC signing subkeys now verify in `sq` and gpg
- v6 secret keys with a wrong or missing passphrase now report
  `password required for secret key 0x…` instead of leaking
  `Exception recovering AEAD protected private key material`; the AEAD failure is translated
  to `PassphraseRequiredException` like the v4 checksum-mismatch path
- Key generation now emits Issuer Fingerprint (subpkt 33) in self-certifications, subkey bindings and extra user-ID certifications, plus the Features/MDC flag (subpkt 30) in self-certifications — keys import cleanly and signatures verify in gpg, Kleopatra and Thunderbird
- Document signatures now carry Issuer Key ID + Issuer Fingerprint unhashed subpackets (both plain and tar paths)
- One-pass `nested` flag is now `true` for all but the last signer (multi-signer messages per RFC 4880 §5.4)
- `--output-dir` no longer dumps plaintext body to stdout when decrypting tar or compound messages
- GUI now shows `[Binary content — see attachment tree]` placeholder instead of garbled text when the decrypted plaintext is binary
- Signing and encryption key selection without `#id` now picks the last capable subkey per master key (gpg convention) instead of all capable keys
- GUI single-file decrypt now always shows the file in the attachment tree (also after a successful immediate save) and the Save button only enables for an actual file selection — selecting the empty Attachments root no longer enables a save that cannot succeed
- GUI popups in CLI batch mode: `AppLog.setGuiDisabled(true)` prevents `JOptionPane` dialogs in headless-like CLI dispatch
- 777 permissions bug: `TarArchive.extractTo()` was calling `setLastModifiedTime` on symlinks which followed to non-existent targets, causing exceptions that prevented permission restoration on subsequent files
- Exception cause destruction in `CliException`: all 19 wrapping sites now preserve the original exception cause instead of discarding it
- Silent exception swallowing in `ReceivePanel.restoreOwnership()`: exceptions are now logged via `AppLog.error()` and collected as warnings
- `ListCommand` used wrong exception variable (`e` instead of `e2`) when reporting keyring load failure

## [1.0.0] - 2026-08-20

Initial release.
