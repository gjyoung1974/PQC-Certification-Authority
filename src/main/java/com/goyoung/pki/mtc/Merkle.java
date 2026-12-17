package com.goyoung.pki.mtc;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Merkle Tree and subtree algorithms from RFC 9162 section 2.1 and
 * draft-ietf-plants-merkle-tree-certs-09 section 4, over SHA-256.
 *
 * <p>Trees are given as the list of leaf hashes, {@code MTH({d[i]}) = SHA-256(0x00 || d[i])}.
 * Verified against the accumulated test vectors in Appendix C of the draft.
 */
public final class Merkle {
    public static final int HASH_SIZE = 32;

    private Merkle() {
    }

    /** A subtree [start, end). */
    public record Subtree(long start, long end) {
        public long size() {
            return end - start;
        }

        public boolean contains(long index) {
            return start <= index && index < end;
        }
    }

    public static byte[] sha256(byte[]... parts) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            for (byte[] p : parts) {
                md.update(p);
            }
            return md.digest();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static final byte[] LEAF = {0x00};
    private static final byte[] NODE = {0x01};

    public static byte[] leafHash(byte[] entry) {
        return sha256(LEAF, entry);
    }

    static byte[] nodeHash(byte[] left, byte[] right) {
        return sha256(NODE, left, right);
    }

    /** Section 4.1. Arguments are treated as unsigned 64-bit values. */
    public static boolean isValidSubtree(long start, long end) {
        if (Long.compareUnsigned(start, end) > 0) {
            return false;
        }
        long size = end - start;
        if (Long.compareUnsigned(size, 1L << 63) > 0) {
            return start == 0; // BIT_CEIL would overflow
        }
        long bitCeil = size <= 1 && size >= 0 ? 1 : Long.highestOneBit(size - 1) << 1;
        return (start & (bitCeil - 1)) == 0;
    }

    /** MTH(D[start:end]). */
    public static byte[] hash(List<byte[]> leaves, long start, long end) {
        long n = end - start;
        if (n == 0) {
            return sha256();
        }
        if (n == 1) {
            return leaves.get(Math.toIntExact(start));
        }
        long k = splitPoint(n);
        return nodeHash(hash(leaves, start, start + k), hash(leaves, start + k, end));
    }

    /** Largest power of two strictly smaller than n (n &gt; 1). */
    private static long splitPoint(long n) {
        return Long.highestOneBit(n - 1);
    }

    /** Section 4.3: inclusion proof for entry {@code index} in subtree [start, end). */
    public static List<byte[]> inclusionProof(List<byte[]> leaves, long start, long end, long index) {
        if (!isValidSubtree(start, end) || index < start || index >= end) {
            throw new IllegalArgumentException("No inclusion proof for " + index + " in [" + start + ", " + end + ")");
        }
        List<byte[]> out = new ArrayList<>();
        path(leaves, index - start, start, end, out);
        return out;
    }

    private static void path(List<byte[]> leaves, long m, long lo, long hi, List<byte[]> out) {
        long n = hi - lo;
        if (n == 1) {
            return;
        }
        long k = splitPoint(n);
        if (m < k) {
            path(leaves, m, lo, lo + k, out);
            out.add(hash(leaves, lo + k, hi));
        } else {
            path(leaves, m - k, lo + k, hi, out);
            out.add(hash(leaves, lo, lo + k));
        }
    }

    /**
     * Section 4.3.2: evaluates an inclusion proof, returning the implied subtree hash.
     *
     * @return the expected subtree hash, or {@code null} if evaluation fails
     */
    public static byte[] evaluateInclusionProof(long start, long end, long index, byte[] entryHash, List<byte[]> proof) {
        if (start < 0 || !isValidSubtree(start, end) || index < start || index >= end) {
            return null;
        }
        long fn = index - start;
        long sn = end - start - 1;
        byte[] r = entryHash;
        for (byte[] p : proof) {
            if (p.length != HASH_SIZE || sn == 0) {
                return null;
            }
            if ((fn & 1) == 1 || fn == sn) {
                r = nodeHash(p, r);
                while ((fn & 1) == 0) {
                    fn >>>= 1;
                    sn >>>= 1;
                }
            } else {
                r = nodeHash(r, p);
            }
            fn >>>= 1;
            sn >>>= 1;
        }
        return sn == 0 ? r : null;
    }

    /** Section 4.4.1: SUBTREE_PROOF(start, end, D_n). */
    public static List<byte[]> consistencyProof(List<byte[]> leaves, long n, long start, long end) {
        if (!isValidSubtree(start, end) || end > n) {
            throw new IllegalArgumentException("[" + start + ", " + end + ") is not a subtree of a tree of size " + n);
        }
        List<byte[]> out = new ArrayList<>();
        if (start != end) {
            subproof(leaves, start, end, 0, n, true, out);
        }
        return out;
    }

    private static void subproof(List<byte[]> leaves, long s, long e, long lo, long hi, boolean known, List<byte[]> out) {
        long n = hi - lo;
        if (s == 0 && e == n) {
            if (!known) {
                out.add(hash(leaves, lo, hi));
            }
            return;
        }
        long k = splitPoint(n);
        if (e <= k) {
            subproof(leaves, s, e, lo, lo + k, known, out);
            out.add(hash(leaves, lo + k, hi));
        } else if (k <= s) {
            subproof(leaves, s - k, e - k, lo + k, hi, known, out);
            out.add(hash(leaves, lo, lo + k));
        } else {
            subproof(leaves, 0, e - k, lo + k, hi, false, out);
            out.add(hash(leaves, lo, lo + k));
        }
    }

    /** Section 4.4.3: verifies that subtree [start, end) with hash {@code nodeHash} is consistent with the tree of size n. */
    public static boolean verifyConsistencyProof(long n, long start, long end, List<byte[]> proof, byte[] nodeHash,
            byte[] rootHash) {
        if (start < 0 || n < 0 || !isValidSubtree(start, end) || end > n) {
            return false;
        }
        if (start == end) {
            return proof.isEmpty() && Arrays.equals(nodeHash, sha256());
        }
        for (byte[] p : proof) {
            if (p.length != HASH_SIZE) {
                return false;
            }
        }
        long fn = start;
        long sn = end - 1;
        long tn = n - 1;
        if (sn == tn) {
            while (fn != sn) {
                fn >>>= 1;
                sn >>>= 1;
                tn >>>= 1;
            }
        } else {
            while (fn != sn && (sn & 1) == 1) {
                fn >>>= 1;
                sn >>>= 1;
                tn >>>= 1;
            }
        }
        int i = 0;
        byte[] fr;
        byte[] sr;
        if (fn == sn) {
            fr = nodeHash;
            sr = nodeHash;
        } else {
            if (proof.isEmpty()) {
                return false;
            }
            fr = proof.get(i++);
            sr = fr;
        }
        for (; i < proof.size(); i++) {
            byte[] c = proof.get(i);
            if (tn == 0) {
                return false;
            }
            if ((sn & 1) == 1 || sn == tn) {
                if (fn < sn) {
                    fr = nodeHash(c, fr);
                }
                sr = nodeHash(c, sr);
                while ((sn & 1) == 0) {
                    fn >>>= 1;
                    sn >>>= 1;
                    tn >>>= 1;
                }
            } else {
                sr = nodeHash(sr, c);
            }
            fn >>>= 1;
            sn >>>= 1;
            tn >>>= 1;
        }
        return tn == 0 && MessageDigest.isEqual(fr, nodeHash) && MessageDigest.isEqual(sr, rootHash);
    }

    /** Section 4.5.1: the two subtrees that efficiently cover [start, end). */
    public static Subtree[] coveringSubtrees(long start, long end) {
        if (start > end) {
            throw new IllegalArgumentException("start > end");
        }
        if (end - start <= 1) {
            return new Subtree[] {new Subtree(start, end), new Subtree(end, end)};
        }
        long last = end - 1;
        int split = 63 - Long.numberOfLeadingZeros(start ^ last);
        long mask = (1L << split) - 1;
        long mid = last & ~mask;
        int leftSplit = 64 - Long.numberOfLeadingZeros(~start & mask);
        long leftStart = start & ~((1L << leftSplit) - 1);
        return new Subtree[] {new Subtree(leftStart, mid), new Subtree(mid, end)};
    }

    public static byte[] concat(List<byte[]> hashes) {
        byte[] out = new byte[hashes.size() * HASH_SIZE];
        for (int i = 0; i < hashes.size(); i++) {
            System.arraycopy(hashes.get(i), 0, out, i * HASH_SIZE, HASH_SIZE);
        }
        return out;
    }

    /** Splits a concatenated proof into hashes; {@code null} if the length is not a multiple of the hash size. */
    public static List<byte[]> split(byte[] proof) {
        if (proof.length % HASH_SIZE != 0) {
            return null;
        }
        List<byte[]> out = new ArrayList<>();
        for (int i = 0; i < proof.length; i += HASH_SIZE) {
            out.add(Arrays.copyOfRange(proof, i, i + HASH_SIZE));
        }
        return out;
    }
}
