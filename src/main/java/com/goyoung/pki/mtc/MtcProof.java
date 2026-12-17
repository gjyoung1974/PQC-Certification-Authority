package com.goyoung.pki.mtc;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import com.goyoung.pki.mtc.Merkle.Subtree;

/**
 * The MTCProof carried in a Merkle Tree Certificate's signatureValue (draft section 6.2).
 *
 * @param extensions the log entry's raw {@code extensions} vector contents (normally empty)
 */
public record MtcProof(byte[] extensions, Subtree subtree, byte[] inclusionProof, List<Cosignature> signatures) {

    public record Cosignature(TrustAnchorId cosigner, byte[] signature) {
    }

    public MtcProof {
        signatures = signatures.stream().sorted((a, b) -> a.cosigner().compareTo(b.cosigner())).toList();
    }

    public byte[] encode() {
        Wire.Writer sigs = new Wire.Writer();
        for (Cosignature c : signatures) {
            sigs.vector(c.cosigner().binary(), 1).vector(c.signature(), 2);
        }
        return new Wire.Writer()
                .vector(extensions, 2)
                .uint(subtree.start(), 6)
                .uint(subtree.end(), 6)
                .vector(inclusionProof, 2)
                .vector(sigs.bytes(), 3)
                .bytes();
    }

    /** Strict decoder: rejects trailing data and unordered or duplicate cosigner IDs. */
    public static MtcProof decode(byte[] data) throws IOException {
        Wire.Reader r = new Wire.Reader(data);
        byte[] extensions = r.vector(2);
        checkExtensions(extensions);
        long start = r.uint(6);
        long end = r.uint(6);
        byte[] inclusion = r.vector(2);
        Wire.Reader s = new Wire.Reader(r.vector(3));
        r.expectEnd();
        List<Cosignature> sigs = new ArrayList<>();
        TrustAnchorId prev = null;
        while (s.remaining() > 0) {
            byte[] id = s.vector(1);
            if (id.length == 0 || id.length > 32) {
                throw new IOException("Bad cosigner ID length");
            }
            TrustAnchorId cosigner;
            try {
                cosigner = TrustAnchorId.fromBinary(id);
            } catch (RuntimeException e) {
                throw new IOException("Malformed cosigner ID");
            }
            if (prev != null && prev.compareTo(cosigner) >= 0) {
                throw new IOException("Cosignatures are not strictly ordered by cosigner ID");
            }
            prev = cosigner;
            sigs.add(new Cosignature(cosigner, s.vector(2)));
        }
        return new MtcProof(extensions, new Subtree(start, end), inclusion, sigs);
    }

    /** MTCLogEntryExtension list: strictly ascending extension_type, well-formed lengths. */
    static void checkExtensions(byte[] extensions) throws IOException {
        Wire.Reader r = new Wire.Reader(extensions);
        long prev = -1;
        while (r.remaining() > 0) {
            long type = r.uint(2);
            r.vector(2);
            if (type <= prev) {
                throw new IOException("Log entry extensions are not strictly ascending");
            }
            prev = type;
        }
    }
}
