package com.goyoung.pki.mtc;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.List;

import com.goyoung.pki.mtc.Merkle.Subtree;

/**
 * A stand-in for an independent mirror/witness cosigner (C2SP tlog-mirror / tlog-witness).
 *
 * <p>It behaves the way an external cosigner must (draft section 5.3.2): it remembers the largest
 * tree it has seen and will only sign a new checkpoint or subtree after verifying a consistency
 * proof against that view, so it would refuse to endorse a forked or rewritten log. In production
 * this role belongs to a separately operated service with its own key custody; running it next to
 * the CA, as here, provides no transparency assurance and exists to exercise the protocol.
 */
public final class LocalMirror {
    private final Cosigner cosigner;
    private final Path stateFile;
    private long size;
    private byte[] root;

    public LocalMirror(Cosigner cosigner, Path stateFile) throws IOException {
        this.cosigner = cosigner;
        this.stateFile = stateFile;
        if (Files.exists(stateFile)) {
            String[] p = Files.readString(stateFile).trim().split("\\s+");
            size = Long.parseLong(p[0]);
            root = HexFormat.of().parseHex(p[1]);
        } else {
            size = 0;
            root = Merkle.sha256();
        }
    }

    public Cosigner cosigner() {
        return cosigner;
    }

    public long size() {
        return size;
    }

    /** Moves to a larger tree, given a proof that the tree it already holds is a prefix of the new one. */
    public void advance(long newSize, byte[] newRoot, List<byte[]> consistencyProof) throws IOException {
        if (newSize < size || !Merkle.verifyConsistencyProof(newSize, 0, size, consistencyProof, root, newRoot)) {
            throw new IOException("Mirror refused checkpoint " + newSize + ": not consistent with its view at " + size);
        }
        size = newSize;
        root = newRoot;
        Files.writeString(stateFile, size + " " + HexFormat.of().formatHex(root) + "\n");
    }

    /** Signs a subtree after checking it is consistent with the mirror's current view of the log. */
    public byte[] cosign(TrustAnchorId logId, Subtree subtree, byte[] hash, List<byte[]> consistencyProof)
            throws IOException {
        if (!Merkle.verifyConsistencyProof(size, subtree.start(), subtree.end(), consistencyProof, hash, root)) {
            throw new IOException("Mirror refused subtree [" + subtree.start() + ", " + subtree.end() + ")");
        }
        return cosigner.sign(logId, 0, subtree, hash);
    }

    public byte[] cosignCheckpoint(TrustAnchorId logId, long timestamp) {
        return cosigner.sign(logId, timestamp, new Subtree(0, size), root);
    }
}
