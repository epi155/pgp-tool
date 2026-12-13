package io.github.epi155.pgp.service;

import io.github.epi155.pgp.model.GeneratedKey;
import io.github.epi155.pgp.model.KeyConfig;
import org.bouncycastle.bcpg.AEADAlgorithmTags;
import org.bouncycastle.bcpg.CompressionAlgorithmTags;
import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.bcpg.S2K;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.bcpg.sig.Features;
import org.bouncycastle.bcpg.sig.KeyFlags;
import org.bouncycastle.bcpg.sig.PreferredAEADCiphersuites;
import org.bouncycastle.openpgp.*;
import org.bouncycastle.openpgp.operator.PBESecretKeyDecryptor;
import org.bouncycastle.openpgp.operator.PBESecretKeyEncryptor;
import org.bouncycastle.openpgp.operator.PGPContentSignerBuilder;
import org.bouncycastle.openpgp.operator.PGPDigestCalculator;
import org.bouncycastle.openpgp.operator.PGPKeyPairGenerator;
import org.bouncycastle.openpgp.operator.bc.BcPBESecretKeyDecryptorBuilder;
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider;
import org.bouncycastle.openpgp.operator.bc.BcPGPKeyPairGeneratorProvider;
import org.bouncycastle.openpgp.operator.jcajce.JcaAEADSecretKeyEncryptorBuilder;
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentSignerBuilder;
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPDigestCalculatorProviderBuilder;
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPKeyPair;
import org.bouncycastle.openpgp.operator.jcajce.JcePBESecretKeyEncryptorBuilder;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Security;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;

public class KeyGeneratorService {
    private KeyGeneratorService() {}

    public static GeneratedKey generate(KeyConfig config) throws Exception {
        Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());

        int keyVersion = config.getKeyVersion();
        Date now = new Date();
        PGPKeyPairGenerator pqcGenerator = pqcGenerator(keyVersion, now);

        PGPKeyPair masterKeyPair = createKeyPair(config.getMasterKey(), keyVersion, now, pqcGenerator);
        int masterAlgoTag = masterKeyPair.getPublicKey().getAlgorithm();

        List<String> userIds = config.getUserIds();
        String userId = userIds.get(0);

        PGPSignatureSubpacketGenerator hashedGen = new PGPSignatureSubpacketGenerator();
        int masterFlags = 0;
        if (config.getMasterKey().isCanCertify()) masterFlags |= KeyFlags.CERTIFY_OTHER;
        if (config.getMasterKey().isCanSign()) masterFlags |= KeyFlags.SIGN_DATA;
        if (config.getMasterKey().isCanEncrypt()) masterFlags |= KeyFlags.ENCRYPT_COMMS | KeyFlags.ENCRYPT_STORAGE;
        if (masterFlags == 0) masterFlags = KeyFlags.CERTIFY_OTHER | KeyFlags.SIGN_DATA;
        hashedGen.setKeyFlags(false, masterFlags);
        long masterExp = config.getMasterKey().getExpirationSeconds();
        if (masterExp > 0) hashedGen.setKeyExpirationTime(false, masterExp);
        hashedGen.setPreferredSymmetricAlgorithms(false, new int[]{
                SymmetricKeyAlgorithmTags.AES_256, SymmetricKeyAlgorithmTags.AES_192,
                SymmetricKeyAlgorithmTags.AES_128});
        hashedGen.setPreferredHashAlgorithms(false, new int[]{
                HashAlgorithmTags.SHA512, HashAlgorithmTags.SHA384,
                HashAlgorithmTags.SHA256});
        hashedGen.setPreferredCompressionAlgorithms(false, new int[]{
                CompressionAlgorithmTags.ZLIB, CompressionAlgorithmTags.BZIP2,
                CompressionAlgorithmTags.ZIP});
        hashedGen.setIssuerFingerprint(false, masterKeyPair.getPublicKey());

        byte features = Features.FEATURE_MODIFICATION_DETECTION;
        if (keyVersion >= 6) {
            // RFC 9580 sec. 5.3.1: a v6 key advertises v1 and v2 SEIPD support.
            features |= Features.FEATURE_SEIPD_V2;
        }
        hashedGen.setFeature(false, features);

        if (keyVersion >= 6) {
            hashedGen.setPreferredAEADCiphersuites(false,
                    PreferredAEADCiphersuites.builder(false)
                            .addCombination(SymmetricKeyAlgorithmTags.AES_256, AEADAlgorithmTags.OCB)
                            .addCombination(SymmetricKeyAlgorithmTags.AES_256, AEADAlgorithmTags.GCM)
                            .build()
                            .getRawAlgorithms());
        }

        int hashAlgo = signatureHash(config.getMasterKey());
        PGPContentSignerBuilder signerBuilder;
        if (masterAlgoTag == PublicKeyAlgorithmTags.Ed448) {
            signerBuilder = new Ed448PGPContentSignerBuilder(hashAlgo);
        } else {
            signerBuilder = new JcaPGPContentSignerBuilder(masterAlgoTag, hashAlgo)
                    .setProvider("BC");
        }

        PBESecretKeyEncryptor emptyEncryptor = new PBESecretKeyEncryptor(
                SymmetricKeyAlgorithmTags.NULL, (PGPDigestCalculator) null,
                new SecureRandom(), new char[0]) {
            @Override
            public byte[] encryptKeyData(byte[] keyData, byte[] iv,
                                          int alg, int s2kUsage) {
                return keyData;
            }
            @Override
            public byte[] getCipherIV() {
                return null;
            }
        };

        PGPDigestCalculator sha1Calc = new JcaPGPDigestCalculatorProviderBuilder()
                .setProvider("BC").build().get(HashAlgorithmTags.SHA1);

        PGPKeyRingGenerator ringGen = new PGPKeyRingGenerator(
                PGPSignature.POSITIVE_CERTIFICATION,
                masterKeyPair,
                userId,
                sha1Calc,
                hashedGen.generate(),
                null,
                signerBuilder,
                emptyEncryptor);

        List<PGPKeyPair> subKeyPairs = new ArrayList<>();
        for (KeyConfig.KeySpec spec : config.getSubKeys()) {
            PGPKeyPair subKeyPair = createKeyPair(spec, keyVersion, now, pqcGenerator);

            PGPSignatureSubpacketGenerator subHashed = new PGPSignatureSubpacketGenerator();
            int subFlags = 0;
            if (spec.isCanSign()) subFlags |= KeyFlags.SIGN_DATA;
            if (spec.isCanEncrypt()) subFlags |= KeyFlags.ENCRYPT_COMMS | KeyFlags.ENCRYPT_STORAGE;
            if (spec.isCanAuthenticate()) subFlags |= KeyFlags.AUTHENTICATION;
            if (subFlags == 0) subFlags = KeyFlags.ENCRYPT_COMMS | KeyFlags.ENCRYPT_STORAGE;
            subHashed.setKeyFlags(false, subFlags);
            long subExp = spec.getExpirationSeconds();
            if (subExp > 0) subHashed.setKeyExpirationTime(false, subExp);
            subHashed.setIssuerFingerprint(false, masterKeyPair.getPublicKey());

            if (spec.isCanSign() || spec.isCanAuthenticate()) {
                // RFC 9580 sec. 5.2.3.34 and 5.2.4: a signing-capable subkey should carry an
                // embedded primary key binding signature (backsig, type 0x19), computed by the
                // subkey over the primary key and the subkey. Without it Sequoia and GnuPG
                // consider the subkey binding invalid and refuse to verify signatures made by
                // the subkey. The backsig only covers the two key packets, so it can be
                // embedded in the binding signature that PGPKeyRingGenerator creates below.
                int subKeyAlgo = subKeyPair.getPublicKey().getAlgorithm();
                int subKeyHash = signatureHash(spec);
                PGPContentSignerBuilder subKeySignerBuilder =
                        subKeyAlgo == PublicKeyAlgorithmTags.Ed448
                                ? new Ed448PGPContentSignerBuilder(subKeyHash)
                                : new JcaPGPContentSignerBuilder(subKeyAlgo, subKeyHash).setProvider("BC");
                PGPSignatureGenerator backSigGen =
                        new PGPSignatureGenerator(subKeySignerBuilder, subKeyPair.getPublicKey());
                backSigGen.init(PGPSignature.PRIMARYKEY_BINDING, subKeyPair.getPrivateKey());
                PGPSignature backSig = backSigGen.generateCertification(
                        masterKeyPair.getPublicKey(), subKeyPair.getPublicKey());
                subHashed.addEmbeddedSignature(false, backSig);
            }

            ringGen.addSubKey(subKeyPair, subHashed.generate(), null);
            subKeyPairs.add(subKeyPair);
        }

        PGPPublicKeyRing pubRing = ringGen.generatePublicKeyRing();
        PGPSecretKeyRing secRing = ringGen.generateSecretKeyRing();

        if (keyVersion >= 6) {
            // RFC 9580 sec. 5.2.1.10: a v6 certificate stores key-level data
            // (flags, expiration, features, preferences) in a Direct Key signature.
            PGPPublicKey masterPub = pubRing.getPublicKey();
            PGPSignatureGenerator directGen = new PGPSignatureGenerator(
                    signerBuilder, masterKeyPair.getPublicKey());
            directGen.init(PGPSignature.DIRECT_KEY, masterKeyPair.getPrivateKey());
            directGen.setHashedSubpackets(hashedGen.generate());
            PGPSignature directKeySig = directGen.generateCertification(masterPub);
            masterPub = PGPPublicKey.addCertification(masterPub, directKeySig);
            pubRing = PGPPublicKeyRing.insertPublicKey(pubRing, masterPub);
            secRing = PGPSecretKeyRing.replacePublicKeys(secRing, pubRing);
        }

        if (userIds.size() > 1) {
            PGPPublicKey masterPub = pubRing.getPublicKey();
            PGPSignatureGenerator sigGen = new PGPSignatureGenerator(signerBuilder, masterKeyPair.getPublicKey());
            sigGen.init(PGPSignature.POSITIVE_CERTIFICATION, masterKeyPair.getPrivateKey());
            PGPSignatureSubpacketGenerator uidHashed = new PGPSignatureSubpacketGenerator();
            uidHashed.setIssuerFingerprint(false, masterKeyPair.getPublicKey());
            sigGen.setHashedSubpackets(uidHashed.generate());
            for (int i = 1; i < userIds.size(); i++) {
                PGPSignature cert = sigGen.generateCertification(userIds.get(i), masterPub);
                masterPub = PGPPublicKey.addCertification(masterPub, userIds.get(i), cert);
            }
            pubRing = PGPPublicKeyRing.insertPublicKey(pubRing, masterPub);
            secRing = PGPSecretKeyRing.replacePublicKeys(secRing, pubRing);
        }

        return new GeneratedKey(pubRing, secRing, masterKeyPair, subKeyPairs);
    }

    private static PGPKeyPairGenerator pqcGenerator(int keyVersion, Date creationTime) {
        return new BcPGPKeyPairGeneratorProvider()
                .setSecureRandom(new SecureRandom())
                .get(keyVersion, creationTime);
    }

    private static PGPKeyPair createKeyPair(KeyConfig.KeySpec spec, int keyVersion, Date creationTime,
                                            PGPKeyPairGenerator pqcGenerator) throws Exception {
        switch (spec.getAlgorithm()) {
            case MLDSA65_ED25519: return pqcGenerator.generateMLDSA65Ed25519KeyPair();
            case MLDSA87_ED448: return pqcGenerator.generateMLDSA87Ed448KeyPair();
            case SLHDSA_SHAKE_128S: return pqcGenerator.generateSLHDSAShake128sKeyPair();
            case SLHDSA_SHAKE_128F: return pqcGenerator.generateSLHDSAShake128fKeyPair();
            case SLHDSA_SHAKE_256S: return pqcGenerator.generateSLHDSAShake256sKeyPair();
            case MLKEM768_X25519: return pqcGenerator.generateMLKEM768X25519KeyPair();
            case MLKEM1024_X448: return pqcGenerator.generateMLKEM1024X448KeyPair();
            default:
                return new JcaPGPKeyPair(keyVersion, algoTag(spec, keyVersion),
                        generateKeyPair(spec), creationTime);
        }
    }

    private static int signatureHash(KeyConfig.KeySpec spec) {
        switch (spec.getAlgorithm()) {
            case ED448:
                return Ed448PGPContentSignerBuilder.SHAKE256;
            case EDDSA:
                return HashAlgorithmTags.SHA512;
            case MLDSA87_ED448:
            case SLHDSA_SHAKE_256S:
                return HashAlgorithmTags.SHA512;
            default:
                // RFC 9980 requires at least a 256-bit digest; SHA-256 is the default.
                return HashAlgorithmTags.SHA256;
        }
    }

    private static int algoTag(KeyConfig.KeySpec spec, int keyVersion) {
        switch (spec.getAlgorithm()) {
            case RSA: return PublicKeyAlgorithmTags.RSA_GENERAL;
            case ECDSA: return PublicKeyAlgorithmTags.ECDSA;
            case EDDSA:
                // RFC 9580 sec. 9.1: v6 keys use the native Ed25519 tag, v4 keys
                // the legacy EdDSA tag.
                return keyVersion >= 6
                        ? PublicKeyAlgorithmTags.Ed25519
                        : PublicKeyAlgorithmTags.EDDSA_LEGACY;
            case ED448: return PublicKeyAlgorithmTags.Ed448;
            case ECDH: return PublicKeyAlgorithmTags.ECDH;
            case XDH:
                // RFC 9580 sec. 9.1: v6 keys use the native X25519 tag.
                return keyVersion >= 6
                        ? PublicKeyAlgorithmTags.X25519
                        : PublicKeyAlgorithmTags.ECDH;
            case X448: return PublicKeyAlgorithmTags.X448;
            case MLDSA65_ED25519: return PublicKeyAlgorithmTags.MLDSA65_Ed25519;
            case MLDSA87_ED448: return PublicKeyAlgorithmTags.MLDSA87_Ed448;
            case SLHDSA_SHAKE_128S: return PublicKeyAlgorithmTags.SLHDSA_SHAKE_128s;
            case SLHDSA_SHAKE_128F: return PublicKeyAlgorithmTags.SLHDSA_SHAKE_128f;
            case SLHDSA_SHAKE_256S: return PublicKeyAlgorithmTags.SLHDSA_SHAKE_256s;
            case MLKEM768_X25519: return PublicKeyAlgorithmTags.MLKEM768_X25519;
            case MLKEM1024_X448: return PublicKeyAlgorithmTags.MLKEM1024_X448;
        }
        throw new IllegalArgumentException("Unknown algorithm: " + spec.getAlgorithm());
    }

    private static KeyPair generateKeyPair(KeyConfig.KeySpec spec) throws Exception {
        switch (spec.getAlgorithm()) {
            case RSA: {
                KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA", "BC");
                kpg.initialize(spec.getRsaSize(), new SecureRandom());
                return kpg.generateKeyPair();
            }
            case ECDSA:
            case ECDH: {
                KeyPairGenerator kpg = KeyPairGenerator.getInstance(
                        spec.getAlgorithm() == KeyConfig.KeySpec.Algorithm.ECDSA ? "ECDSA" : "ECDH",
                        "BC");
                kpg.initialize(new ECGenParameterSpec(spec.getEcCurve()), new SecureRandom());
                return kpg.generateKeyPair();
            }
            case EDDSA: {
                KeyPairGenerator kpg = KeyPairGenerator.getInstance("Ed25519", "BC");
                return kpg.generateKeyPair();
            }
            case ED448: {
                KeyPairGenerator kpg = KeyPairGenerator.getInstance("Ed448", "BC");
                return kpg.generateKeyPair();
            }
            case XDH: {
                KeyPairGenerator kpg = KeyPairGenerator.getInstance("X25519", "BC");
                return kpg.generateKeyPair();
            }
            case X448: {
                KeyPairGenerator kpg = KeyPairGenerator.getInstance("X448", "BC");
                return kpg.generateKeyPair();
            }
        }
        throw new IllegalArgumentException("Unknown algorithm: " + spec.getAlgorithm());
    }

    public static PGPSecretKeyRing reEncrypt(PGPSecretKeyRing oldRing, char[] newPassphrase) throws Exception {
        PBESecretKeyDecryptor oldDecryptor = new BcPBESecretKeyDecryptorBuilder(
                new BcPGPDigestCalculatorProvider()).build(new char[0]);

        if (oldRing.getPublicKey().getVersion() >= 6) {
            // RFC 9580 sec. 5.5.3: v6 secret keys MUST use AEAD protection.
            // The AEAD AAD binds each public key packet, so every key needs its
            // own encryptor instance.
            List<PGPSecretKey> newKeys = new ArrayList<>();
            for (java.util.Iterator<PGPSecretKey> it = oldRing.getSecretKeys(); it.hasNext(); ) {
                PGPSecretKey key = it.next();
                if (key.isPrivateKeyEmpty()) {
                    newKeys.add(key);
                    continue;
                }
                PBESecretKeyEncryptor enc = new JcaAEADSecretKeyEncryptorBuilder(
                        AEADAlgorithmTags.OCB, SymmetricKeyAlgorithmTags.AES_256,
                        S2K.Argon2Params.memoryConstrainedParameters())
                        .setProvider("BC")
                        .build(newPassphrase, key.getPublicKey().getPublicKeyPacket());
                newKeys.add(PGPSecretKey.copyWithNewPassword(key, oldDecryptor, enc));
            }
            return new PGPSecretKeyRing(newKeys);
        }

        JcePBESecretKeyEncryptorBuilder encBuilder = new JcePBESecretKeyEncryptorBuilder(
                SymmetricKeyAlgorithmTags.AES_256).setProvider("BC");
        PBESecretKeyEncryptor newEncryptor = encBuilder.build(newPassphrase);

        return PGPSecretKeyRing.copyWithNewPassword(oldRing, oldDecryptor, newEncryptor);
    }
}
