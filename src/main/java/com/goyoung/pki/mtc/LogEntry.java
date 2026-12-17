package com.goyoung.pki.mtc;

import java.io.ByteArrayOutputStream;
import java.io.IOException;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x509.TBSCertificate;

/** MTCLogEntry encoding (draft section 5.2.1). */
public final class LogEntry {
    public static final int NULL_ENTRY = 0;
    public static final int TBS_CERT_ENTRY = 1;

    private LogEntry() {
    }

    public static byte[] nullEntry() {
        return new Wire.Writer().vector(new byte[0], 2).uint(NULL_ENTRY, 2).bytes();
    }

    /**
     * Builds the {@code tbs_cert_entry} log entry that a certificate with this TBSCertificate asserts
     * (section 7.2 steps 7-8). The entry is the TBSCertificate minus its serial number and signature
     * algorithm, with the subject public key replaced by its algorithm and SHA-256 hash, so
     * post-quantum key sizes never reach the log.
     *
     * @param extensions the raw MTCLogEntry extensions vector contents
     */
    public static byte[] forCertificate(TBSCertificate tbs, byte[] extensions) throws IOException {
        ASN1Sequence seq = ASN1Sequence.getInstance(tbs.toASN1Primitive());
        // v3 layout: [0] version, serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo, ...
        if (seq.size() < 7 || !(seq.getObjectAt(0) instanceof ASN1TaggedObject v) || v.getTagNo() != 0) {
            throw new IOException("Merkle Tree Certificates must be X.509 v3");
        }
        SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(seq.getObjectAt(6));
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.writeBytes(der(seq.getObjectAt(0)));               // version
        body.writeBytes(der(seq.getObjectAt(3)));               // issuer
        body.writeBytes(der(seq.getObjectAt(4)));               // validity
        body.writeBytes(der(seq.getObjectAt(5)));               // subject
        body.writeBytes(der(spki.getAlgorithm()));              // subjectPublicKeyAlgorithm
        body.writeBytes(der(new DEROctetString(Merkle.sha256(der(spki))))); // subjectPublicKeyInfoHash
        for (int i = 7; i < seq.size(); i++) {                  // issuerUniqueID, subjectUniqueID, extensions
            body.writeBytes(der(seq.getObjectAt(i)));
        }
        byte[] entry = new Wire.Writer().vector(extensions, 2).uint(TBS_CERT_ENTRY, 2).raw(body.toByteArray()).bytes();
        if (entry.length > 0xffff) {
            throw new IOException("Log entry exceeds 65535 bytes");
        }
        return entry;
    }

    private static byte[] der(ASN1Encodable e) throws IOException {
        return e.toASN1Primitive().getEncoded(ASN1Encoding.DER);
    }
}
