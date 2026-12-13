package io.github.epi155.pgp.model;

import java.util.ArrayList;
import java.util.List;

public class KeyConfig {
    private List<String> userIds = new ArrayList<>();
    private KeySpec masterKey;
    private List<KeySpec> subKeys = new ArrayList<>();
    private int keyVersion = 4;

    public List<String> getUserIds() { return userIds; }
    public void setUserIds(List<String> userIds) { this.userIds = userIds; }

    public KeySpec getMasterKey() { return masterKey; }
    public void setMasterKey(KeySpec masterKey) { this.masterKey = masterKey; }

    public List<KeySpec> getSubKeys() { return subKeys; }
    public void setSubKeys(List<KeySpec> subKeys) { this.subKeys = subKeys; }

    /** OpenPGP key version to generate: 4 (default/legacy) or 6 (RFC 9580). */
    public int getKeyVersion() { return keyVersion; }
    public void setKeyVersion(int keyVersion) { this.keyVersion = keyVersion; }

    public static class KeySpec {
        public enum Algorithm {
            RSA, ECDSA, EDDSA, ED448, ECDH, XDH, X448,
            MLDSA65_ED25519, MLDSA87_ED448,
            SLHDSA_SHAKE_128S, SLHDSA_SHAKE_128F, SLHDSA_SHAKE_256S,
            MLKEM768_X25519, MLKEM1024_X448
        }

        private Algorithm algorithm;
        private int rsaSize;
        private String ecCurve;
        private boolean canCertify;
        private boolean canSign;
        private boolean canEncrypt;
        private boolean canAuthenticate;
        private long expirationSeconds;

        public KeySpec() {}

        public KeySpec(Algorithm algorithm, int rsaSize, String ecCurve) {
            this.algorithm = algorithm;
            this.rsaSize = rsaSize;
            this.ecCurve = ecCurve;
        }

        public Algorithm getAlgorithm() { return algorithm; }
        public void setAlgorithm(Algorithm algorithm) { this.algorithm = algorithm; }

        public int getRsaSize() { return rsaSize; }
        public void setRsaSize(int rsaSize) { this.rsaSize = rsaSize; }

        public String getEcCurve() { return ecCurve; }
        public void setEcCurve(String ecCurve) { this.ecCurve = ecCurve; }

        public boolean isCanCertify() { return canCertify; }
        public void setCanCertify(boolean canCertify) { this.canCertify = canCertify; }

        public boolean isCanSign() { return canSign; }
        public void setCanSign(boolean canSign) { this.canSign = canSign; }

        public boolean isCanEncrypt() { return canEncrypt; }
        public void setCanEncrypt(boolean canEncrypt) { this.canEncrypt = canEncrypt; }

        public boolean isCanAuthenticate() { return canAuthenticate; }
        public void setCanAuthenticate(boolean canAuthenticate) { this.canAuthenticate = canAuthenticate; }

        public long getExpirationSeconds() { return expirationSeconds; }
        public void setExpirationSeconds(long expirationSeconds) { this.expirationSeconds = expirationSeconds; }

        /** Post-quantum signing algorithms (RFC 9980 sec. 5 and 6). */
        public boolean isPqcSigning() {
            switch (algorithm) {
                case MLDSA65_ED25519:
                case MLDSA87_ED448:
                case SLHDSA_SHAKE_128S:
                case SLHDSA_SHAKE_128F:
                case SLHDSA_SHAKE_256S:
                    return true;
                default:
                    return false;
            }
        }

        /** Post-quantum KEM algorithms (RFC 9980 sec. 4). */
        public boolean isPqcKem() {
            return algorithm == Algorithm.MLKEM768_X25519 || algorithm == Algorithm.MLKEM1024_X448;
        }

        public boolean isPqc() { return isPqcSigning() || isPqcKem(); }
    }
}
