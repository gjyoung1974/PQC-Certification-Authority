package com.goyoung.pki.mtc;

import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;

import com.goyoung.pki.mtc.Merkle.Subtree;

/**
 * An append-only issuance log (draft section 5.2), stored as {@code entries.bin}: each MTCLogEntry
 * prefixed by its 16-bit length. Leaf hashes are held in memory, which is fine for a lab CA; a
 * production log would persist tree tiles (see C2SP tlog-tiles) and serve them to monitors.
 */
public final class IssuanceLog {
    public static final long MAX_ENTRIES = (1L << 48) - 1;

    private final Path file;
    private final long number;
    private final List<byte[]> leaves = new ArrayList<>();

    public IssuanceLog(Path dir, long number) throws IOException {
        if (number < 1 || number > 0xffff) {
            throw new IllegalArgumentException("Log numbers run from 1 to 65535");
        }
        this.number = number;
        Files.createDirectories(dir);
        this.file = dir.resolve("entries.bin");
        if (Files.exists(file)) {
            try (InputStream raw = Files.newInputStream(file); DataInputStream in = new DataInputStream(new java.io.BufferedInputStream(raw))) {
                while (true) {
                    int len;
                    try {
                        len = in.readUnsignedShort();
                    } catch (EOFException e) {
                        break;
                    }
                    leaves.add(Merkle.leafHash(in.readNBytes(len)));
                }
            }
        }
    }

    public long number() {
        return number;
    }

    public long size() {
        return leaves.size();
    }

    /** Durably appends an entry and returns its index. */
    public synchronized long append(byte[] entry) throws IOException {
        if (entry.length > 0xffff || size() >= MAX_ENTRIES) {
            throw new IOException("Log entry or log too large");
        }
        ByteBuffer buf = ByteBuffer.allocate(2 + entry.length).putShort((short) entry.length).put(entry).flip();
        try (FileChannel ch = FileChannel.open(file, StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.APPEND)) {
            while (buf.hasRemaining()) {
                ch.write(buf);
            }
            ch.force(true);
        }
        leaves.add(Merkle.leafHash(entry));
        return leaves.size() - 1;
    }

    public byte[] hash(Subtree s) {
        return Merkle.hash(leaves, s.start(), s.end());
    }

    public byte[] rootHash(long treeSize) {
        return Merkle.hash(leaves, 0, treeSize);
    }

    public List<byte[]> inclusionProof(Subtree s, long index) {
        return Merkle.inclusionProof(leaves, s.start(), s.end(), index);
    }

    public List<byte[]> consistencyProof(long treeSize, Subtree s) {
        return Merkle.consistencyProof(leaves, treeSize, s.start(), s.end());
    }
}
