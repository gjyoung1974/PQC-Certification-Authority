package com.goyoung.pki.crypto;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.util.Optional;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;

/**
 * Signature key types this CA will generate or certify.
 *
 * <p>ML-DSA is used in its "pure" form with an empty context string, as required for X.509 by
 * RFC 9881. The parameter sets map to NIST security categories 2, 3 and 5.
 */
public enum KeyAlg {
    ML_DSA_44("ML-DSA-44", "ML-DSA-44", null, "ML-DSA-44", "2.16.840.1.101.3.4.3.17", null),
    ML_DSA_65("ML-DSA-65", "ML-DSA-65", null, "ML-DSA-65", "2.16.840.1.101.3.4.3.18", null),
    ML_DSA_87("ML-DSA-87", "ML-DSA-87", null, "ML-DSA-87", "2.16.840.1.101.3.4.3.19", null),
    EC_P256("EC-P256", "EC", "secp256r1", "SHA256withECDSA", "1.2.840.10045.2.1", "1.2.840.10045.3.1.7"),
    EC_P384("EC-P384", "EC", "secp384r1", "SHA384withECDSA", "1.2.840.10045.2.1", "1.3.132.0.34");

    private final String label;
    private final String keyGenAlg;
    private final String curve;
    private final String signatureAlg;
    private final String keyOid;
    private final String curveOid;

    KeyAlg(String label, String keyGenAlg, String curve, String signatureAlg, String keyOid, String curveOid) {
        this.label = label;
        this.keyGenAlg = keyGenAlg;
        this.curve = curve;
        this.signatureAlg = signatureAlg;
        this.keyOid = keyOid;
        this.curveOid = curveOid;
    }

    public String label() {
        return label;
    }

    /** JCA signature algorithm name used when this key signs. */
    public String signatureAlg() {
        return signatureAlg;
    }

    public boolean isPostQuantum() {
        return curve == null;
    }

    public KeyPair generate(Provider provider) throws GeneralSecurityException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(keyGenAlg, provider);
        if (curve != null) {
            kpg.initialize(new ECGenParameterSpec(curve), new SecureRandom());
        }
        return kpg.generateKeyPair();
    }

    public static KeyAlg parse(String label) {
        for (KeyAlg a : values()) {
            if (a.label.equalsIgnoreCase(label)) {
                return a;
            }
        }
        throw new IllegalArgumentException("Unsupported key algorithm: " + label);
    }

    /** Classifies a public key; empty if it is not one of the supported types. */
    public static Optional<KeyAlg> of(SubjectPublicKeyInfo spki) {
        AlgorithmIdentifier id = spki.getAlgorithm();
        String oid = id.getAlgorithm().getId();
        for (KeyAlg a : values()) {
            if (!a.keyOid.equals(oid)) {
                continue;
            }
            if (a.curveOid == null) {
                // RFC 9881: parameters MUST be absent for ML-DSA.
                return id.getParameters() == null ? Optional.of(a) : Optional.empty();
            }
            if (id.getParameters() instanceof ASN1ObjectIdentifier c && a.curveOid.equals(c.getId())) {
                return Optional.of(a);
            }
        }
        return Optional.empty();
    }
}
