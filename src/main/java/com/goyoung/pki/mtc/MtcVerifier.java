package com.goyoung.pki.mtc;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.Provider;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x509.TBSCertificate;
import org.bouncycastle.cert.X509CertificateHolder;

import com.goyoung.pki.mtc.Merkle.Subtree;
import com.goyoung.pki.mtc.MtcProof.Cosignature;

/**
 * Relying-party verification of Merkle Tree Certificates (draft section 7).
 *
 * <p>Replaces the signature check of X.509 path validation. A certificate is accepted if its
 * inclusion proof leads to a trusted (landmark) subtree, or to a subtree signed by every cosigner
 * this relying party requires.
 */
public final class MtcVerifier {
    public record TrustedSubtree(long logNumber, Subtree subtree, byte[] hash) {
    }

    /** How a certificate was authenticated. */
    public record Result(long logNumber, long index, Subtree subtree, boolean viaTrustedSubtree,
            Set<TrustAnchorId> cosigners) {
    }

    public static final class VerificationException extends Exception {
        private static final long serialVersionUID = 1L;

        public VerificationException(String message) {
            super(message);
        }
    }

    private static final BigInteger MAX_SERIAL = BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);

    private final TrustAnchorId caId;
    private final Map<TrustAnchorId, SubjectPublicKeyInfo> cosigners;
    private final Set<TrustAnchorId> required;
    private final BigInteger minSerial;
    private final BigInteger maxSerial;
    private final List<TrustedSubtree> trusted;
    private final Provider provider;

    /**
     * @param caCert the CA's certificate in the section 5.5 format; supplies CA ID, cosigner key and serial bounds
     * @param extraCosigners additional cosigners this relying party recognises (ID to public key)
     * @param required cosigners that must all have signed; the CA cosigner is always required
     * @param trusted predistributed landmark subtrees, already checked for consistency by the relying party's update channel
     */
    public MtcVerifier(X509CertificateHolder caCert, Map<TrustAnchorId, SubjectPublicKeyInfo> extraCosigners,
            Set<TrustAnchorId> required, List<TrustedSubtree> trusted, Provider provider) {
        this.caId = TrustAnchorId.fromName(caCert.getSubject());
        Extension ext = caCert.getExtension(MtcCa.ID_PE_MTC_CA_SHA256);
        BasicConstraints bc = BasicConstraints.fromExtensions(caCert.getExtensions());
        if (ext == null || !ext.isCritical() || bc == null || !bc.isCA()) {
            throw new IllegalArgumentException("Not a Merkle Tree CA certificate");
        }
        ASN1Sequence info = ASN1Sequence.getInstance(ext.getParsedValue());
        AlgorithmIdentifier sigAlg = AlgorithmIdentifier.getInstance(info.getObjectAt(0));
        if (!sigAlg.equals(caCert.getSubjectPublicKeyInfo().getAlgorithm())) {
            throw new IllegalArgumentException("CA cosigner key does not match its declared signature algorithm");
        }
        this.minSerial = ASN1Integer.getInstance(info.getObjectAt(1)).getValue();
        this.maxSerial = ASN1Integer.getInstance(info.getObjectAt(2)).getValue();
        this.cosigners = new HashMap<>(extraCosigners);
        this.cosigners.put(caId, caCert.getSubjectPublicKeyInfo());
        this.required = new LinkedHashSet<>(required);
        this.required.add(caId);
        if (!this.cosigners.keySet().containsAll(this.required)) {
            throw new IllegalArgumentException("Policy requires a cosigner with no configured public key");
        }
        this.trusted = List.copyOf(trusted);
        this.provider = provider;
    }

    /** Loads {@code trusted-subtrees.txt} as written by the CA, dropping expired landmarks. */
    public static List<TrustedSubtree> loadTrustedSubtrees(Path file, Instant now) throws IOException {
        List<TrustedSubtree> out = new ArrayList<>();
        if (Files.exists(file)) {
            for (String line : Files.readAllLines(file)) {
                if (line.isBlank() || line.startsWith("#")) {
                    continue;
                }
                String[] p = line.trim().split("\\s+");
                if (Long.parseLong(p[4]) > now.getEpochSecond()) {
                    out.add(new TrustedSubtree(Long.parseLong(p[0]),
                            new Subtree(Long.parseLong(p[1]), Long.parseLong(p[2])), HexFormat.of().parseHex(p[3])));
                }
            }
        }
        return out;
    }

    /** Section 7.2, plus the validity-period check. */
    public Result verify(X509CertificateHolder cert, Instant now) throws VerificationException {
        Certificate c = cert.toASN1Structure();
        TBSCertificate tbs = c.getTBSCertificate();
        // 1. id-alg-mtcProof, parameters omitted, in both places.
        for (AlgorithmIdentifier a : List.of(tbs.getSignature(), c.getSignatureAlgorithm())) {
            if (!MtcCa.ID_ALG_MTC_PROOF.equals(a.getAlgorithm()) || a.getParameters() != null) {
                throw new VerificationException("Signature algorithm is not id-alg-mtcProof");
            }
        }
        if (!caId.toName().equals(tbs.getIssuer())) {
            throw new VerificationException("Certificate was not issued by Merkle Tree CA " + caId);
        }
        // 2. Decode the proof.
        if (c.getSignature().getPadBits() != 0) {
            throw new VerificationException("signatureValue is not a whole number of octets");
        }
        MtcProof proof;
        try {
            proof = MtcProof.decode(c.getSignature().getOctets());
        } catch (IOException e) {
            throw new VerificationException("Malformed MTCProof: " + e.getMessage());
        }
        // 3-5. Serial number bounds, revoked ranges, log number and index.
        BigInteger serial = tbs.getSerialNumber().getValue();
        if (serial.signum() < 0 || serial.compareTo(MAX_SERIAL) > 0) {
            throw new VerificationException("Serial number out of range");
        }
        if (serial.compareTo(minSerial) < 0 || serial.compareTo(maxSerial) > 0) {
            throw new VerificationException("Serial number is in a revoked range");
        }
        long logNumber = serial.shiftRight(48).longValue();
        long index = MtcCa.indexOf(serial);
        if (logNumber == 0) {
            throw new VerificationException("Log number is zero");
        }
        TrustAnchorId logId = caId.child(0, logNumber);
        // 7-9. Rebuild the log entry and hash it.
        byte[] entryHash;
        try {
            entryHash = Merkle.leafHash(LogEntry.forCertificate(tbs, proof.extensions()));
        } catch (IOException e) {
            throw new VerificationException(e.getMessage());
        }
        // 10. Evaluate the inclusion proof.
        Subtree st = proof.subtree();
        List<byte[]> hashes = Merkle.split(proof.inclusionProof());
        byte[] expected = hashes == null ? null
                : Merkle.evaluateInclusionProof(st.start(), st.end(), index, entryHash, hashes);
        if (expected == null) {
            throw new VerificationException("Inclusion proof does not evaluate");
        }
        if (now.isBefore(cert.getNotBefore().toInstant()) || now.isAfter(cert.getNotAfter().toInstant())) {
            throw new VerificationException("Certificate is not within its validity period");
        }
        // 11. A matching trusted subtree decides the outcome on its own.
        for (TrustedSubtree t : trusted) {
            if (t.logNumber() == logNumber && t.subtree().equals(st)) {
                if (!MessageDigest.isEqual(t.hash(), expected)) {
                    throw new VerificationException("Proof does not match the trusted subtree hash");
                }
                return new Result(logNumber, index, st, true, Set.of());
            }
        }
        // 12. Otherwise require cosignatures. Unrecognised cosigners are ignored.
        Set<TrustAnchorId> valid = new LinkedHashSet<>();
        for (Cosignature sig : proof.signatures()) {
            SubjectPublicKeyInfo key = cosigners.get(sig.cosigner());
            if (key != null && Cosigner.verify(key, sig.cosigner(), logId, 0, st, expected, sig.signature(), provider)) {
                valid.add(sig.cosigner());
            }
        }
        if (!valid.containsAll(required)) {
            Set<TrustAnchorId> missing = new LinkedHashSet<>(required);
            missing.removeAll(valid);
            throw new VerificationException("Missing or invalid cosignatures from " + missing);
        }
        return new Result(logNumber, index, st, false, valid);
    }
}
