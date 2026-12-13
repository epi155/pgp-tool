package io.github.epi155.pgp.model;

/**
 * Options controlling OpenPGP v6 (RFC 9580) and post-quantum (RFC 9980)
 * key generation. All flags are opt-in: the default remains a v4 key.
 */
public class KeyGenOptions {
    /** Generate a version 6 key (RFC 9580). */
    public boolean v6;
    /** Generate the RFC 9980 "MUST" suite: ML-DSA-65+Ed25519 / ML-KEM-768+X25519. */
    public boolean pqc;
    /** Generate the RFC 9980 larger suite: ML-DSA-87+Ed448 / ML-KEM-1024+X448. */
    public boolean pqcHigh;
    /** Add an ML-KEM-768+X25519 encryption subkey to a version 4 key. */
    public boolean pqcEncSubkey;

    /** True when a v6 key is requested, directly or through a PQC preset. */
    public boolean requiresV6() { return v6 || pqc || pqcHigh; }
}
