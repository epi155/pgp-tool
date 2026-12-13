# PGP Tool — Agent Guide

## Build & run

- **Compile**: `mvn compile`
- **Package fat JAR**: `mvn package` → `target/pgp-tool-1.0.1-SNAPSHOT.jar` (shaded)
- **Run**: `java -jar target/pgp-tool-1.0.1-SNAPSHOT.jar [flags]` or `mvn exec:java`
- **No tests** — no test framework, no test files.

## Release (GitHub Actions)

Distribution is **GitHub Releases only** (no Maven Central, no GPG signing — `maven-gpg-plugin` and
`central-publishing-maven-plugin` were removed from the pom). Flow:

1. `mvn release:prepare` (config in pom: `pushChanges=false`, `tagNameFormat=v@{version}`) — bumps
   `X.Y.Z-SNAPSHOT` → `X.Y.Z`, commits `release vX.Y.Z`, tags `vX.Y.Z`, commits next baseline.
2. Manual push: `git push origin master && git push origin vX.Y.Z`.
3. Tag `vX.Y.Z` triggers `.github/workflows/release.yml`: builds the fat jar, writes a `.sha256`, and
   creates the GitHub Release with both files via `softprops/action-gh-release`.

Full details in `RELEASE.md`. The pom must keep a **3-component** version (`1.0.0-SNAPSHOT`, never
`1.0-SNAPSHOT`) so `release:prepare` produces `v1.0.0` and the `tags: ['v*']` trigger fires.
`dependency-reduced-pom.xml` and `release.properties` are gitignored.

## CLI flags

### GUI flags

| Flag | Effect |
|------|--------|
| `-k` / `--key` | Show key generation tab |
| `-a` / `--advanced` | Enable multi-signer + multi-layer encryption UI |
| `-h` / `--help` | Print usage |

GUI flags are parsed in `PGPTool.main()`. `BouncyCastleProvider` is registered for **both** GUI and CLI paths.
`AppLog.setGuiDisabled(true)` is called before CLI dispatch to prevent uncaught-exception handler from
showing `JOptionPane` popups in batch mode.

### Batch commands (headless, in `cli/` package)

If `args[0]` is a command, `PGPTool.main()` dispatches to `Cli.run()` and exits with 0/1/2
(0 success, 1 runtime failure, 2 usage error) — see `CliException.isUsage()`.

| Command | Purpose |
|---------|---------|
| `-l` / `--list <keyring.asc>...` | List master keys + subkeys with `[C]`/`[S]`/`[E]`/`[A]` capability (certify/sign/encrypt/authenticate) |
| `-g` / `--generate ...` | Generate a key pair (armored `<name>-public.asc` / `<name>-secret.asc`) |
| `-e` / `--encrypt [file]` | Encrypt to KEY/PASS layers, sign, optional attachments (directories/symlinks via tar) |
| `-d` / `--decrypt [file]` | Decrypt nested messages, save attachments, verify signatures |

**Ed448/X448 key generation is gated behind a dedicated `--curve448` flag** (GUI `KeyTabPanel`
combos and CLI `-g --master/--subkey Ed448|X448` → `GenerateCommand.parseSpec`): gpg does not
support Curve448 yet. It lives on its **own** flag — not under `-p/--private`, which stays strictly
for private-use extension algorithms (Serpent/ChaCha/ASCON/XZ/SHA3). This is a **transitory gate**:
to lift it when gpg ships Curve448, drop the `if (!curve448Enabled)` checks in
`GenerateCommand.parseSpec`, the `filterCurve448()` filtering in `KeyTabPanel`, and the `--curve448`
parsing in `PGPTool`/`Cli`/`MainFrame`. Reading/decrypting/verifying foreign Ed448 material is
**always** active.

Each command supports `-h` / `--help`. Key selection is **explicit**: `--layer KEY:file[#id]:ALGO` /
`--sign-key file[#id][:pass][:HASH]` / `--secret-key file[#id][:pass]` resolve to exactly the
requested keys via `cli/KeySelector` (short 0x-8-hex, full 16-hex, 32-hex fingerprint suffix, or the
full 40-hex v4 / 64-hex v6 fingerprint; errors
if missing/ambiguous/not encrypt-or-sign capable/revoked/expired). With no `#id`, **every**
capable key in the keyring is used (never BC's "last subkey"). `--list` is the way to discover IDs.
For `--secret-key` the key is selected automatically from the message's recipient IDs; `#id` there
only associates a per-key passphrase when several keys in one file use different ones.
`--verify-key` takes a plain keyring path (the signer is resolved from the signature, never a `#id`).

**v6 / post-quantum generation is opt-in** via separate top-level flags (`--v6`, `--pqc`,
`--pqc-high`, `--pqc-enc-subkey`), parsed in `PGPTool` exactly like `--curve448` and carried in
`model/KeyGenOptions`. Default key generation stays v4 for gpg interoperability. `--pqc` implies
`--v6` and selects the RFC 9980 MUST set (ML-DSA-65+Ed25519 master + signing subkey,
ML-KEM-768+X25519 encryption subkey); `--pqc-high` selects ML-DSA-87+Ed448 / ML-KEM-1024+X448;
`--pqc-enc-subkey` keeps a v4 key and only adds an ML-KEM-768+X25519 subkey. Explicit
`--master`/`--subkey` tokens (`ML-DSA-65+Ed25519`, `ML-DSA-87+Ed448`, `SLH-DSA-SHAKE-128s/128f/256s`,
`ML-KEM-768+X25519`, `ML-KEM-1024+X448`) can also be used; `GenerateCommand.parseSpec` enforces the
capability matrix (PQC signing keys cannot encrypt, KEM keys cannot sign, ML-KEM-1024 and signing
PQC need v6, v6 RSA ≥ 3072 bits). SLH-DSA is exposed but never in a preset (7.9–29.8 kB signatures,
slow). Reading/decrypting/verifying foreign v6/PQC material is always enabled.

Layer order is inner→outer on `--encrypt`; `--password` values for decrypt are consumed
outermost-PASS-layer-first (engine does `pbePasswords.remove(0)` while unwrapping). Passwords are
never inline in `--layer`; they come from repeatable `--password`, `--password-file`, or `-` (stdin).
Default compression is ZLIB (same as the GUI and gpg).

## Key architecture facts

- **Java 11**, Swing GUI, **Bouncy Castle 1.87** (`bcprov-jdk18on`, `bcpg-jdk18on`), **commons-compress 1.28.0**
  (`commons-codec`/`commons-io`/`commons-lang3` arrive transitively — no direct declaration; `zstd-jni` is
  optional in compress so it never leaks into the fat jar)
- Packages: `model/` (data classes), `service/` (PGP logic), `ui/` (Swing), `cli/` (headless batch commands)
- Entry: `io.github.epi155.pgp.PGPTool`
- `PGPEngine` is the core — all encrypt/decrypt/sign/verify logic, ~770 lines, stateful (passphrase cache, providers)
- `KeyGeneratorService.generate()` is static, uses `PGPKeyRingGenerator`. **Multiple user IDs**: `KeyConfig.userIds` is a list; the first UID goes to `PGPKeyRingGenerator`, extra UIDs get positive self-certifications via
`PGPSignatureGenerator` + `PGPPublicKeyRing.insertPublicKey` (replaces the master by keyID — do NOT `removePublicKey` the master first, the intermediate ring is invalid), then `PGPSecretKeyRing.replacePublicKeys` syncs the secret ring. **v6 keys** additionally get a Direct Key signature (`PGPSignature.DIRECT_KEY`) carrying key-level flags/preferences, and are generated with `KeyGeneratorService.createKeyPair` → `JcaPGPKeyPair(VERSION_6, ...)` or `BcPGPKeyPairGeneratorProvider` for PQC. CLI: `--user-id` repeatable; GUI: only in advanced mode (`KeyTabPanel(advanced, curve448, keyGenOptions)` adds "Add User ID"/"X Remove" rows plus an up-arrow icon button on each row that swaps the row's text with the one above — the first row swaps with the primary, non-removable User ID field). Subkey rows (`SubKeyRow`) also get an up-arrow button that swaps the whole row with the one above it (`moveSubKeyUp`, no-op at index 0); the topmost subkey's button is disabled (`refreshSubkeyUpButtons`), the master key is never swappable. In advanced mode a `v6` checkbox rebuilds the algorithm combos (`masterAlgos()`/`subAlgos()`) to add the PQC entries; `ML-KEM-768+X25519` is always offered as a subkey because it is valid on v4 too.
- `KeyringLoader.loadPublicKeys()` / `loadSecretKeys()` return `KeyBundle`; handle armored + binary keyrings
- **Encrypted layer versions** (`PGPEngine.openEncrypt`): a layer whose recipients are *all* v6 keys and whose cipher is AES-128/192/256 is written as a **v2 SEIPD payload (AEAD OCB, 64 KiB chunks) with v6 PKESK packets** (RFC 9580 table 26: v2 SEIPD is only preceded by v6 PKESK; BC emits the v6 PKESK automatically when the data encryptor is a v2-SEIPD AEAD builder, i.e. `setWithAEAD(...).setUseV6AEAD()`). Everything else (any v4 recipient, Camellia/CAST5/3DES, password-only layers, custom tags 100-104) stays v3 PKESK + v1 SEIPD. Camellia+OCB v2 SEIPD is deliberately not emitted: Sequoia rejects it. `MLKEM1024_X448` is v6-only and rejected by Sequoia in v1 SEIPD, so `useV2Seipd` throws a `PGPException` when such a recipient is combined with v4 keys or a non-AES cipher.
- **Signing subkeys carry a backsig**: `KeyGeneratorService.generate()` builds a `PGPSignature.PRIMARYKEY_BINDING` (type 0x19) with the subkey over `generateCertification(masterPub, subPub)` and embeds it via `subHashed.addEmbeddedSignature(false, backsig)` *before* `PGPKeyRingGenerator.addSubKey(...)`, so the binding signature includes it. There is no circularity — the backsig hashes only the two key packets. Without it Sequoia and GnuPG consider the subkey binding invalid (`No binding signature at time …`, `Bad Signatures: 1`) and refuse to verify subkey signatures. Applies to v4 and v6 keys; existing keyrings are unaffected.
- `KeyringLoader` also resolves each key's EC curve name (`PGPKeyInfo.curve`, `KeyringLoader.curveName()`) from the key packet: `X25519/X448/Ed448/Ed25519` packet classes plus `ECPublicBCPGKey.getCurveOID()` mapped through `ECNamedCurveTable.getName()` with aliases (`curve25519`→`X25519`, `1.3.6.1.4.1.11591.15.1`→`Ed25519`, `prime256v1/384v1/521v1`→`secp256r1/384r1/521r1`); shown as `ECDH 256b (secp256r1)` in `--list` and the GUI tree, and in decrypt metadata (`DecryptResult.EncryptionLayer.curve`, `SignerInfo.curve` → `ECDH (X25519)/AES-256`, `ECDSA (brainpoolP384r1)`) for both CLI and GUI
- `cli/KeySelector` flattens `KeyBundle` (masters + nested subkeys), resolves `#id` filters, checks
  `canEncrypt`/`canSign` and revocation/expiration (`PGPPublicKey.isRevoked()`/`getValidSeconds()`)
- `cli/{Generate,Encrypt,Decrypt,List}Command` reuse `PGPEngine`/`KeyGeneratorService`/`CompoundCodec`
  exactly like the GUI panels do (first layer = `encrypt`/`encryptPassword` with sign+compress,
  outer layers = `encryptRaw`/`encryptRawPassword`, armor only on the outermost layer)

## BC 1.87 quirks

- **`PGPDataEncryptorBuilder.build(byte[], byte[])`** (new abstract method in BC 1.85, for v2 SEIPD/v6 AEAD
  key derivation per RFC 9580 §5.13.2): `CustomPGPDataEncryptorBuilder` implements it with
  `UnsupportedOperationException` — custom tags only emit LibrePGP tag-20-v1 packets, never v2 SEIPD.
  NOTE: always verify with `mvn clean` — incremental builds reuse stale classes and mask missing overrides.
- **`PGPObjectFactory.nextObject()` now wraps** `IllegalArgumentException` / `IllegalStateException` /
  `UnsupportedPacketVersionException` in `IOException` (1.87). Malformed packets surface as normal
  decrypt failures instead of unchecked exceptions.
- **`BCPGOutputStream`** enforces a first partial body length of ≥ 512 bytes; **`PGPLiteralData.getFileName()`**
  returns U+FFFD for invalid UTF-8.
- **v6 secret-key protection**: RFC 9580 requires AEAD (`USAGE_AEAD`), not S2K usage 255/254.
  `PGPSecretKeyRing.copyWithNewPassword` takes a single encryptor, but the AEAD AAD binds each
  public key packet, so `KeyGeneratorService.reEncrypt` builds one
  `JcaAEADSecretKeyEncryptorBuilder(OCB, AES-256, Argon2 memory-constrained)` per key and
  re-assembles the ring; v4 keeps the classic `JcePBESecretKeyEncryptorBuilder` path.
- **v6 signatures**: `PGPSignatureGenerator` forces v6 signatures for v6 keys and adds the hashed
  Issuer Fingerprint automatically; OPS v6 packets derive the key ID from the 32-byte fingerprint.
- **V6 wire differences**: v6 keys use native Ed25519 (27) / X25519 (25) algorithm tags instead of
  legacy EdDSA (22) / ECDH (18); a v6 certificate carries a Direct Key signature; v6 RSA must be
  ≥ 3072 bits; v6 keys advertise `Features.FEATURE_SEIPD_V2` and preferred AEAD ciphersuites.
- **RFC 9980 PQC**: ML-DSA/ML-KEM/SLH-DSA keys are generated with
  `BcPGPKeyPairGeneratorProvider.get(version, date)` (BC 1.87) — no JCA conversion. Composite
  signatures (ML-DSA+EdDSA) and KEM (ML-KEM+X25519/X448) encryption flow through the standard
  `JcaPGPContentSignerBuilder` / `JcePublicKeyKeyEncryptionMethodGenerator`; do not hand-roll wire
  formats. PQC signatures require ≥ 256-bit digests. ML-KEM-768+X25519 (alg 35) is also valid as a
  **v4** encryption subkey (RFC 9980 Appendix A.2); the rest require v6.
- **SHAKE256 (hash tag 27) not supported** anywhere in BC's OpenPGP layer (`HashAlgorithmTags`, `PGPUtil.getDigestName()`, `BcImplProvider.createDigest()`). Ed448 keys use custom `Ed448PGPContentSignerBuilder` / `Ed448PGPContentVerifierBuilderProvider` that wrap JCA `Signature.getInstance("Ed448")` + BC lightweight `SHAKEDigest(256)`.
- **Null password keys**: must use anonymous `PBESecretKeyEncryptor` subclass with `SymmetricKeyAlgorithmTags.NULL` and passthrough `encryptKeyData()`. `JcePBESecretKeyEncryptorBuilder.build(new char[0])` does NOT produce a NULL-protected key.
- **Key extraction fallback**: `extractPrivateKey()` tries JCE first, falls back to `BcPBESecretKeyDecryptorBuilder`.
- **XDH → ECDH**: `KeyGeneratorService.algoTag(spec, keyVersion)` maps XDH/EdDSA to legacy tags 18/22 for v4
  (gpg compatibility) and to native tags 25/27 for v6.

## Custom AEAD tags (100-102 Serpent-OCB, 103 ChaCha20-Poly1305, 104 ASCON)

All five custom symmetric tags are AEAD streams (no MDC; `getIntegrityCalculator()` returns `null`), emitted as
LibrePGP-style **AEAD Encrypted Data packets (tag 20, version 1)** that BC parses back. Shared framing lives in
`CustomAeadEncryptor`, which dispatches on the tag to an internal `AeadEngine` (interface:
`init(forEnc, nonce)`, `updateAad(bytes)`, `finish(in, off, len)`):

- **103** (`CustomAlgorithms.CHACHA20_POLY1305`): JCE `Cipher "ChaCha20-Poly1305"` (BC provider). Packet byte
  `aeadAlgorithm=GCM(3)` → BC derives a **12-byte** IV (`AEADUtils.getIVLength`). gpg shows `cipher=103 aead=3 cb=10`.
- **100-102 | Serpent-128/192/256** (`SerpentTags`): lightweight `OCBBlockCipher(new SerpentEngine(), new SerpentEngine())` +
  `AEADParameters(key, 128, nonce)` (OCB3, RFC 7253). Packet byte `aeadAlgorithm=OCB(2)` → BC derives a **15-byte** IV; gpg shows
  `cipher=100/101/102 aead=2 cb=10`. User-facing labels remain "Serpent-128/192/256".
- **104 | ASCON** (`AsconTags.ASCON_128`): lightweight `AsconEngine(AsconEngine.AsconParameters.ascon128)` (BC 1.86,
  NIST SP 800-232 family) + `AEADParameters(key, 128, nonce)`. ASCON uses a 128-bit nonce, so the packet byte is
  `aeadAlgorithm=EAX(1)` → BC derives a **16-byte** IV; gpg shows `cipher=104 aead=1 cb=10`. The EAX byte is a
  **masquerade** (the construction is ASCON, not EAX) — only this tool reads these messages. User-facing label "ASCON".

The `aeadAlgorithm` byte in the packet drives the IV/nonce length **derived by BC on read** (not an explicit field):
GCM(3)→12B, OCB(2)→15B, EAX(1)→16B. `CustomAeadEncryptor` computes `aeadAlgorithm()`/`ivLength()` from the tag
(103 → GCM/12B; Serpent → OCB/15B; ASCON → EAX/16B). Editing a tag's mode means keeping this in sync.

Wire format per chunk (64 KiB, encoded size 10) — `AeadEncryptingStream`/`AeadDecryptingStream` mirror
`BcAEADUtil.PGPAeadOutputStream/InputStream`:
- Chunk nonce = IV xor chunk index (last 8 bytes of the IV; works for 12/15/16-byte IVs).
- AAD = 5-byte `createAAData(VERSION_1, tag, aeadAlgorithm, 10)` + 8-byte BE chunk index; each chunk = `ct + 16B tag`.
- Final 16B tag (nonce with the *next* chunk index, AAD + 8-byte BE `totalBytes`) authenticates the length.
- **Writer**: per-chunk `doFinal` = ct+tag; final empty `doFinal` = final tag; `close()` on the
  `BCPGOutputStream(out, PacketTags.AEAD_ENC_DATA, buffer)` partial-length packet.
- **Reader**: **look-ahead scheme**: prime `2*tagLen` bytes in the constructor; each `readBlock` reads at
  `buf[2*tagLen..)` (up to chunkLength), feeds `buf[0..dataLen+tagLen)` (ct+tag) to the engine via `processBytes`
  then `doFinal` (this is exactly how `BcAEADUtil` handles chunk-aligned messages), copies `buf[dataLen+tagLen..)`
  back to `buf[0..tagLen)`, then either reads the next `tagLen` (full chunk) or verifies the final tag (short chunk).
  A `dataLen==0` block also verifies the final tag (chunk-aligned messages). Do NOT use a read-up-to-EOF helper: it
  would swallow the trailing tags.
- Decrypt wraps `InvalidCipherTextException` into `IOException`. **Note**: OCB3 needs both cipher
  directions (E and E⁻¹), so two `SerpentEngine` instances; nonce reuse is catastrophic, but the
  monotonic chunk index (final tag on the *next* index) keeps nonces distinct.
- The generator (`CustomEncryptedDataGenerator.open()`) branches: for a `PGPAEADDataEncryptor` it writes the
  `AEADEncDataPacket` then returns a `FilterOutputStream` whose `close()` runs the generator close.
- Decrypt factories `CustomAwarePublicKeyDataDecryptorFactory` / `CustomAwarePBEDataDecryptorFactory` override
  `createDataDecryptor(AEADEncDataPacket, PGPSessionKey)`; if `CustomAlgorithms.isAead(sessionKey.getAlgorithm())`
  (100-104) they build `CustomAeadEncryptor(sessionKey.getAlgorithm(), sessionKey.getKey(), iv, chunkSize)`, else
  delegate to the JCE factory.
- **ESK wrapping is unchanged and does NOT depend on the AEAD mode**: SKESK v4 / PKESK v3 wraps the session key in
  CFB for 100-102 (`Serpent/CFB/NoPadding`); tag 103 alone uses the CHACHA7539 convention (`isChaCha20` route in
  `CustomPBEKeyEncryptionMethodGenerator` / `CustomAwarePBEDataDecryptorFactory`). Tag 104 (ASCON) is AEAD-only
  with no stream/CFB mode, so its ESK is wrapped through a **proxy AES-CFB** cipher — both sides go through
  `CustomAlgorithms.eskWrapName()` (Serpent/CHACHA7539/AES), and `makeIv` returns a full 16-byte block. Only the
  **data** packet is AEAD.

## Custom compression tag (128 XZ)

- BC's `PGPCompressedDataGenerator` only accepts IDs 0-3 (`CompressionAlgorithmTags`) and
  `PGPCompressedData.getDataStream()` throws "can't recognise compression algorithm" for anything else.
  Custom private-use IDs are dispatched via `service/CustomCompression` (`isCustom`/`name`/`compress`/`decompress`):
  128 = XZ (streaming LZMA2, `org.tukaani:xz`, `XZOutputStream`/`XZInputStream`, default preset).
  129 was ZSTD (`com.github.luben:zstd-jni`) but was **removed** (JNI natives limited the fat jar to
  x86_64 Linux/Windows; XZ's ratio + acceptable speed made ZSTD redundant). Messages compressed with
  tag 129 by older builds are **no longer readable**.
- **Writer** (`PGPEngine.openCompressedData`, used by `encrypt`/`encryptPassword`/`encryptCompress`): IDs 0-3
  go through BC's generator; custom IDs go through `CustomCompressedDataGenerator`, which mirrors BC's pattern —
  writes `BCPGOutputStream(out, PacketTags.COMPRESSED_DATA)` + the algorithm byte, then streams the codec over a
  `NonClosingOutputStream` adapter so the codec's `close()` finalises its footer without closing the packet;
  `CustomCompressedDataGenerator.close()` then does `pkOut.finish()` + `flush()` (packet end, outer encrypted
  stream stays open). Only the innermost layer compresses (same as before); `encryptRaw*` never compresses.
- **Reader** (`PGPEngine` decompress path): if `compData.getAlgorithm()` is custom, wrap
  `compData.getInputStream()` (raw bytes) with `CustomCompression.decompress(...)` instead of `getDataStream()`.
- **Not interoperable**: gpg and other tools do not know the 128 byte and cannot decrypt such messages
  (same caveat as the custom AEAD ciphers). Compression level is fixed (XZ default preset 6);
  a `--compress-level` knob would be a future extension.

## Session-encrypted temp files (`service/SecureTempFile`)

Decrypted literal data and tar staging areas are **never written in clear to disk**.
`SecureTempFile` encrypts every temp with **ChaCha20-Poly1305** (JCE, JDK 11+) under a
random 256-bit **session key generated once per JVM launch** (heap-only, zeroed by a
shutdown hook). Each file gets its own random 96-bit base nonce (clear header);
per-chunk nonce = `base XOR chunkIndex`, 64 KiB plaintext chunks + 16 B Poly1305 tag
each (per-chunk integrity, random-access slice reads, plaintext-offset semantics so
recorded attachment offsets stay valid).

- Private dir `pgp-tool-secure-*` under `java.io.tmpdir`, `0700`; files `0600`
  (POSIX enforced, best-effort elsewhere). `wipeAndDelete()` zero-passes the
  ciphertext before unlinking; `deleteOnExit` + shutdown-hook cleanup as backstop.
- Orphans from `kill -9` hold **ciphertext only** (unreadable: the session key died
  with the JVM) and dirs older than 24h are swept on next temp creation.
- Users: `PGPEngine` decrypt staging (`pgp-nested-decrypt-*.bin`, owned by the
  `DecryptResult` until GUI `cleanupTempFiles()` / CLI `finally`), `TarCodec`
  encode/decode staging (`tar-*.tar`, wiped in `finally`).
- `InputStream.read()` may return short reads from the decrypting stream — always
  loop (`TarCodec.readFully`) instead of assuming full buffers.

## UI state persistence

- Window position/size and per-tab preferences via `java.util.prefs.Preferences` (derived from `MainFrame.class`'s package, `io.github.epi155.pgp`)
- `MainFrame` saves/restores window bounds on open/close
- `SendPanel` saves/restores encryption algo, compression, last paths, keyrings, signer settings

## Send UI file dialog

- `SendPanel.chooseOutputFile()` (file/attachment output mode) opens a save dialog whose active filter is
  `Encrypted files (*.gpg, *.pgp, *.asc)`; the built-in "All Files" accept-all stays as second choice.
- If the typed name has no extension and the encrypted filter is selected, the chosen extension is auto-appended:
  `asc` when `armorCheckBox` is checked (default), else `gpg`.

## Send UI attachment tree

- The JTree (`attachRoot`) is the **source of truth** for both display and tar structure.
- `addFileToTree(File, AttachmentNode)` adds a single file node under the target.
- `addDirectoryToTree(File, AttachmentNode)` recursively walks the directory and adds FILE nodes
  for each file found. Intermediate DIRECTORY nodes are created for visual hierarchy.
- `getTarPath(AttachmentNode)` computes the tar entry path by walking up the tree from the
  file node to `attachRoot`, joining display names with `/`.
- `addTarEntriesFromTree(AttachmentNode, TarArchive)` walks the tree and creates `TarEntry`
  objects with the computed tar paths — this is what `onEncrypt` calls.
- DnD drop target: dropping on a DIRECTORY places items as children; dropping on a FILE or
  empty space places items as siblings (in the parent directory).
- `removeAttachment` removes the selected node (and all children) from the tree and from
  `attachmentFiles`.

## Compound message format (legacy, read-only)

- Custom format with magic bytes `PGPC` (checked in `CompoundCodec.isCompound()`)
- Stream format: text part + N binary attachment parts, each length-prefixed
- Only used for backward-compatible reading of old v1 messages; new encrypt always produces tar v3

## Tar archive format (v3)

New encryption produces PAX tar archives (`LONGFILE_POSIX`) with full metadata preservation:

- **TarEntry**: wraps `TarArchiveEntry` with POSIX permissions, symlink support, and mode tracking.
  `TarEntry.fromPath()` reads `PosixFileAttributes` for permissions and uses `Files.isSymbolicLink()`
  for symlink detection. The `linkFlag` is set via reflection because `TarArchiveEntry.setMode(int)`
  does not update the internal `linkFlag` field.
- **TarArchive**: hierarchical model (root entry + children). `writeTo()` streams via
  `TarArchiveOutputStream` with `LONGFILE_POSIX` format. `extractTo(Path)` recreates the tree
  including symlinks (via `Files.createSymbolicLink`) and POSIX permissions (via
  `Files.setPosixFilePermissions`). `getFlatEntries()` returns all entries in tree order.
- **TarCodec**: encode/decode between `TarArchive` and byte stream. `encode(TarArchive, OutputStream)`
  stages through a session-encrypted `SecureTempFile` (plaintext tar never hits disk in clear). `decode()` handles v3 tar format and falls
  back to v1 `CompoundCodec` for backward compatibility. `toTarArchive(CompoundMessage)` converts legacy
  attachments for the `--zip` path.
- **ZipCodec** (`model/ZipCodec.convert`, DEFLATE default): streaming `TarArchive` → ZIP used by
  Receive `Export zip...` and CLI `--decrypt --zip`. Per entry: full path, POSIX mode, mtime,
  numeric uid/gid via `AsiExtraField` (best-effort; user/group *names* have no portable ZIP field),
  symlinks as Info-ZIP links (target bytes + `S_IFLNK`, STORED with precomputed CRC — STORED entries
  require upfront CRC when streaming). Dirs STORED size 0/crc 0. UTF-8 names + language flag.
  Large entries stream from session-encrypted staging (see below), never heap-materialized.
- **Large entries**: decoded tar entries >50 MB are staged per-entry into their own `SecureTempFile`
  (`TarCodec.decodeTar`) and referenced as `TarEntry(secureTemp, offset, length)` slices, so tar/zip
  export and `--output-dir` extraction stream them with bounded memory. The staging files are owned by
  the `TarArchive` (`addStagingTemp`/`dispose()`; GUI disposes on next decrypt/clear, CLI in `finally`).
  `extractTo()` warns instead of silently writing empty files when an entry has no readable content.
- **Large literals**: decrypted content >50 MB stays off-heap (`rawData == null`); compound detection
  then uses a 4-byte slice probe (`PGPEngine.compoundProbe`) so tar/zip export still works streaming.
- **PGPEngine**: `writeSignAndLiteralTar()` encodes the tar to bytes and writes a signed+literal
  data packet. Single attachment without directories produces a gpg-compatible literal data packet;
  multiple attachments or directories produce tar v3.

### Symlink handling

- Symlinks are detected via `Files.isSymbolicLink()` during `TarEntry.fromPath()`
- `linkFlag` set to `0x32` (`LF_SYMLINK`) via reflection (`TarEntry.setLinkFlag()`)
- Mode set to `0120777` (symlink); `isSymbolicLink()` checks `(mode & 0170000) == 0120000`
- `TarArchive.extractTo()` creates symlinks via `Files.createSymbolicLink(target, Path.of(linkName))`
- `setLastModifiedTime()` is skipped for symlinks (it follows symlinks and fails if the target
  doesn't exist yet during flat-order extraction)

### Known quirks

- **commons-compress 1.28**: `TarArchiveEntry.setMode(int)` does NOT update the internal `linkFlag`
  field — use reflection to set it for symlinks
- **commons-compress 1.28**: `TarArchiveEntry(File, String)` constructor does NOT read POSIX permissions
  from the filesystem — always returns default 0100644; must use `PosixFileAttributes` explicitly
- **Permission fix**: `setLastModifiedTime` follows symlinks; if the symlink target doesn't exist yet
  (flat extraction order), it throws `NoSuchFileException` — must skip mtime set for symlinks
- `TarCodec.encode(TarArchive)` (byte[] overload) still buffers in memory; both overloads
  stage the plaintext tar through a session-encrypted `SecureTempFile`

## Common pitfalls

- `Ed448PGPContentSignerBuilder` / `Ed448PGPContentVerifierBuilderProvider` must be used whenever hash tag 27 (SHAKE256) is the algorithm — standard BC builders throw `PGPException("unknown hash algorithm tag")`
- **Signature hashes**: the selectable set (CLI `--sign-key ...:HASH`, GUI `hashCombo`) is **SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-512** (RIPEMD160 removed). `Names.hash()` / `SendPanel.mapHashAlgo()` map names to tags; `DecryptResult.Metadata.hashName()` renders them. Only tags 12/14 (SHA3-256/SHA3-512) are standard in BC 1.86 — `HashAlgorithmTags.SHA3_224/384` are **312/314, non-standard**, so SHA3-384/224 cannot be signed interoperably (the packet would carry the wrong tag); they exist in `hashName()` only as display labels for foreign messages. Ed25519 forces SHA-512 and Ed448 forces SHAKE256 via `PGPEngine.defaultHashForAlgo()` (a requested hash is ignored for those keys). SHA3 JCA names are `SHA3-256with{RSA,ECDSA}`/`SHA3-512with{RSA,ECDSA}` (BC provider).
- **`checksum mismatch in checksum of 2 bytes`** = wrong/missing passphrase on a secret key. `PGPEngine.extractPrivateKey()` translates it to `PassphraseRequiredException` (key ID + first user-id); `EncryptCommand`/`DecryptCommand` catch it and prepend the keyring path
- **Decrypt integrity**: after fully reading each encrypted layer, `PGPEngine.verifyEncryptionIntegrity()` calls `PGPEncryptedData.verify()` (inner→outer) — the MDC is compared, and on the outermost armored layer the decrypting stream is drained to EOF so the **armor CRC24** fires on the `=XXXX` line. Corruption anywhere in an armored/binary message now **hard-fails** decryption (`Integrity check failed (MDC)` or `crc check failed in armored message`), matching gpg. Layers without integrity protection (old no-MDC messages, `isIntegrityProtected()` false) are skipped; AEAD layers (100-104) self-verify during reading. `decryptNestedToFile` also drains the input to EOF after parsing, so unencrypted armored messages (signed/compressed only) get their CRC checked too.
- `DecryptResult.Metadata.hashName()` has a hardcoded switch for display names — add new hash tags there
- No test suite; verify changes by building (`mvn compile`) and running the GUI manually
