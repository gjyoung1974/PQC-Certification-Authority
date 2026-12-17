package com.goyoung.pki.mtc;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1RelativeOID;
import org.bouncycastle.asn1.x500.AttributeTypeAndValue;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;

/**
 * A trust anchor ID (draft-ietf-tls-trust-anchor-ids-08 section 4): an OID relative to
 * 1.3.6.1.4.1, e.g. {@code 32473.1}. Identifies Merkle Tree CAs, logs, landmarks and cosigners.
 */
public record TrustAnchorId(String dotted) implements Comparable<TrustAnchorId> {
    public static final ASN1ObjectIdentifier ID_RDNA_TRUST_ANCHOR_ID = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.25.3");
    private static final String PEN_ARC = "1.3.6.1.4.1.";

    public TrustAnchorId {
        if (!dotted.matches("[1-9][0-9]*(\\.(0|[1-9][0-9]*))*")) {
            throw new IllegalArgumentException("Not a trust anchor ID: " + dotted);
        }
        if (contents(dotted).length > 32) {
            throw new IllegalArgumentException("Trust anchor ID longer than 32 bytes: " + dotted);
        }
    }

    private static byte[] contents(String dotted) {
        try {
            byte[] der = new ASN1RelativeOID(dotted).getEncoded();
            return Arrays.copyOfRange(der, 2, der.length); // short-form length: contents are at most 32 bytes
        } catch (IOException e) {
            throw new IllegalArgumentException(e);
        }
    }

    /** Binary representation: the contents octets of the RELATIVE-OID's DER encoding. */
    public byte[] binary() {
        return contents(dotted);
    }

    public static TrustAnchorId fromBinary(byte[] contents) {
        return new TrustAnchorId(ASN1RelativeOID.fromContents(contents).getId());
    }

    public TrustAnchorId child(long... components) {
        StringBuilder sb = new StringBuilder(dotted);
        for (long c : components) {
            sb.append('.').append(c);
        }
        return new TrustAnchorId(sb.toString());
    }

    /** The {@code cosigner_name} / {@code log_origin} form used in signed subtrees: {@code oid/1.3.6.1.4.1.<id>}. */
    public byte[] originName() {
        return ("oid/" + PEN_ARC + dotted).getBytes(StandardCharsets.US_ASCII);
    }

    /** PKIX distinguished name form: one RDN holding the ID as a RELATIVE-OID. */
    public X500Name toName() {
        return new X500Name(new RDN[] {
            new RDN(new AttributeTypeAndValue(ID_RDNA_TRUST_ANCHOR_ID, new ASN1RelativeOID(dotted)))});
    }

    public static TrustAnchorId fromName(X500Name name) {
        RDN[] rdns = name.getRDNs();
        if (rdns.length != 1 || rdns[0].isMultiValued()
                || !ID_RDNA_TRUST_ANCHOR_ID.equals(rdns[0].getFirst().getType())
                || !(rdns[0].getFirst().getValue().toASN1Primitive() instanceof ASN1RelativeOID rel)) {
            throw new IllegalArgumentException("Name is not a trust anchor ID: " + name);
        }
        return new TrustAnchorId(rel.getId());
    }

    /** MTCProof ordering: shorter binary IDs first, then lexicographic. */
    @Override
    public int compareTo(TrustAnchorId o) {
        byte[] a = binary();
        byte[] b = o.binary();
        return a.length != b.length ? Integer.compare(a.length, b.length) : Arrays.compareUnsigned(a, b);
    }

    @Override
    public String toString() {
        return dotted;
    }
}
