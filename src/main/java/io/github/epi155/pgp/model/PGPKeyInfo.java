package io.github.epi155.pgp.model;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;

public class PGPKeyInfo {
    private final long keyId;
    private final String fingerprint;
    private final String algorithm;
    private final String curve;
    private final int bitLength;
    private final Date creationTime;
    private final boolean isMasterKey;
    private final boolean canSign;
    private final boolean canEncrypt;
    private final boolean canCertify;
    private final boolean canAuthenticate;
    private final List<String> userIds;
    private final Object bcKey;
    private final List<PGPKeyInfo> subKeys;

    public PGPKeyInfo(long keyId, String fingerprint, String algorithm, int bitLength,
                      Date creationTime, boolean isMasterKey, boolean canSign,
                      boolean canEncrypt, List<String> userIds, Object bcKey) {
        this(keyId, fingerprint, algorithm, null, bitLength, creationTime, isMasterKey,
                canSign, canEncrypt, false, false, userIds, bcKey);
    }

    public PGPKeyInfo(long keyId, String fingerprint, String algorithm, String curve, int bitLength,
                      Date creationTime, boolean isMasterKey, boolean canSign,
                      boolean canEncrypt, boolean canCertify, boolean canAuthenticate,
                      List<String> userIds, Object bcKey) {
        this.keyId = keyId;
        this.fingerprint = fingerprint;
        this.algorithm = algorithm;
        this.curve = curve;
        this.bitLength = bitLength;
        this.creationTime = creationTime;
        this.isMasterKey = isMasterKey;
        this.canSign = canSign;
        this.canEncrypt = canEncrypt;
        this.canCertify = canCertify;
        this.canAuthenticate = canAuthenticate;
        this.userIds = userIds != null ? userIds : new ArrayList<>();
        this.bcKey = bcKey;
        this.subKeys = new ArrayList<>();
    }

    public long getKeyId() { return keyId; }
    public String getKeyIdHex() { return String.format("0x%016X", keyId); }
    public String getFingerprint() { return fingerprint; }
    public String getAlgorithm() { return algorithm; }
    public String getCurve() { return curve; }
    public int getBitLength() { return bitLength; }
    public Date getCreationTime() { return creationTime; }
    public boolean isMasterKey() { return isMasterKey; }
    public boolean canSign() { return canSign; }
    public boolean canEncrypt() { return canEncrypt; }
    public boolean canCertify() { return canCertify; }
    public boolean canAuthenticate() { return canAuthenticate; }
    public String getUserId() { return userIds.isEmpty() ? null : userIds.get(0); }
    public List<String> getUserIds() { return userIds; }
    public List<PGPKeyInfo> getSubKeys() { return subKeys; }

    @SuppressWarnings("unchecked")
    public <T> T getBcKey(Class<T> type) { return (T) bcKey; }

    @Override
    public String toString() {
        String ts = new SimpleDateFormat("yyyy-MM-dd").format(creationTime);
        StringBuilder sb = new StringBuilder();
        sb.append(algorithm);
        if (bitLength > 0) sb.append(" ").append(bitLength).append("b");
        if (curve != null) sb.append(" (").append(curve).append(")");
        sb.append(" ").append(getKeyIdHex());
        sb.append(" [");
        if (canCertify) sb.append("C");
        if (canSign) sb.append("S");
        if (canEncrypt) sb.append("E");
        if (canAuthenticate) sb.append("A");
        sb.append("]");
        if (isMasterKey) {
            for (String uid : userIds) {
                sb.append(" ").append(uid);
            }
        }
        return sb.toString();
    }
}
