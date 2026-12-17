package com.goyoung.pki.mtc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.goyoung.pki.mtc.Merkle.Subtree;

/** Test vectors from Appendix C of draft-ietf-plants-merkle-tree-certs-09. */
class MerkleTest {
    private static final HexFormat HEX = HexFormat.of();
    private static final int MAX = 130;

    private static List<byte[]> leaves() {
        List<byte[]> d = new ArrayList<>();
        for (int i = 0; i < MAX; i++) {
            d.add(Merkle.leafHash(new byte[] {(byte) i}));
        }
        return d;
    }

    private static void line(MessageDigest h, String s) {
        h.update((s + "\n").getBytes(StandardCharsets.US_ASCII));
    }

    @Test
    void c11_subtreeHashes() throws Exception {
        List<byte[]> d = leaves();
        MessageDigest h = MessageDigest.getInstance("SHA-256");
        for (int end = 0; end <= MAX; end++) {
            for (int start = 0; start <= end; start++) {
                if (Merkle.isValidSubtree(start, end)) {
                    line(h, "[" + start + ", " + end + ") " + HEX.formatHex(Merkle.hash(d, start, end)));
                }
            }
        }
        assertEquals("b82806ad4265bb151c1119c0f4db437bb4d1a1f887b3a7fba1cd4ebf552e3e81", HEX.formatHex(h.digest()));
    }

    @Test
    void c12_inclusionProofs() throws Exception {
        List<byte[]> d = leaves();
        MessageDigest h = MessageDigest.getInstance("SHA-256");
        byte[] junk = new byte[32];
        for (int end = 0; end <= MAX; end++) {
            for (int start = 0; start <= end; start++) {
                if (!Merkle.isValidSubtree(start, end)) {
                    continue;
                }
                byte[] subtreeHash = Merkle.hash(d, start, end);
                for (int index = start; index < end; index++) {
                    List<byte[]> proof = Merkle.inclusionProof(d, start, end, index);
                    StringBuilder sb = new StringBuilder(index + " [" + start + ", " + end + ")");
                    proof.forEach(p -> sb.append(' ').append(HEX.formatHex(p)));
                    line(h, sb.toString());

                    assertArrayEquals(subtreeHash, Merkle.evaluateInclusionProof(start, end, index, d.get(index), proof));
                    if (!proof.isEmpty()) {
                        assertNull(Merkle.evaluateInclusionProof(start, end, index, d.get(index),
                                proof.subList(0, proof.size() - 1)));
                    }
                    List<byte[]> longer = new ArrayList<>(proof);
                    longer.add(junk);
                    assertNull(Merkle.evaluateInclusionProof(start, end, index, d.get(index), longer));
                }
            }
        }
        assertEquals("ac2a8f989e44d99e399db448050ff5f19757df53cfb716aa81015d3955d8163f", HEX.formatHex(h.digest()));
    }

    @Test
    void c13_consistencyProofs() throws Exception {
        List<byte[]> d = leaves();
        MessageDigest h = MessageDigest.getInstance("SHA-256");
        byte[] junk = new byte[32];
        for (int n = 0; n <= MAX; n++) {
            byte[] root = Merkle.hash(d, 0, n);
            for (int end = 0; end <= n; end++) {
                for (int start = 0; start <= end; start++) {
                    if (!Merkle.isValidSubtree(start, end)) {
                        continue;
                    }
                    List<byte[]> proof = Merkle.consistencyProof(d, n, start, end);
                    StringBuilder sb = new StringBuilder("[" + start + ", " + end + ") " + n);
                    proof.forEach(p -> sb.append(' ').append(HEX.formatHex(p)));
                    line(h, sb.toString());

                    byte[] node = Merkle.hash(d, start, end);
                    assertTrue(Merkle.verifyConsistencyProof(n, start, end, proof, node, root));
                    if (!proof.isEmpty()) {
                        assertFalse(Merkle.verifyConsistencyProof(n, start, end, proof.subList(0, proof.size() - 1), node, root));
                    }
                    List<byte[]> longer = new ArrayList<>(proof);
                    longer.add(junk);
                    assertFalse(Merkle.verifyConsistencyProof(n, start, end, longer, node, root));
                    byte[] badNode = node.clone();
                    badNode[0] ^= 1;
                    assertFalse(Merkle.verifyConsistencyProof(n, start, end, proof, badNode, root));
                    if (start != end) {
                        byte[] badRoot = root.clone();
                        badRoot[31] ^= 1;
                        assertFalse(Merkle.verifyConsistencyProof(n, start, end, proof, node, badRoot));
                    }
                }
            }
        }
        assertEquals("10fa99b37bf9bf9ffa26b412fbd98bd75363256d0b75d61bc4538b9c9c5a0a74", HEX.formatHex(h.digest()));
    }

    @Test
    void c14_coveringSubtrees() throws Exception {
        MessageDigest h = MessageDigest.getInstance("SHA-256");
        for (int end = 0; end <= MAX; end++) {
            for (int start = 0; start <= end; start++) {
                Subtree[] s = Merkle.coveringSubtrees(start, end);
                assertTrue(Merkle.isValidSubtree(s[0].start(), s[0].end()));
                assertTrue(Merkle.isValidSubtree(s[1].start(), s[1].end()));
                line(h, "[" + s[0].start() + ", " + s[0].end() + ") [" + s[1].start() + ", " + s[1].end() + ")");
            }
        }
        assertEquals("7fd9c8b926e9d2b5cf831560e8ce295a5ef97ad5c5ede4ea0dea28a8c8fc8bb0", HEX.formatHex(h.digest()));
    }

    @Test
    void c21_largeSubtreeValidity() {
        long[] ok = {(1L << 47) + 1, (1L << 48) - 1, (1L << 62) + 1, Long.MAX_VALUE, (1L << 63) + 1, -1L};
        for (long end : ok) {
            assertTrue(Merkle.isValidSubtree(0, end));
        }
        long[][] bad = {{1L << 46, (1L << 47) + 1}, {1L << 46, (1L << 48) - 1}, {1L << 61, (1L << 62) + 1},
            {1L << 61, Long.MAX_VALUE}, {1L << 62, (1L << 63) + 1}, {1L << 62, -1L}};
        for (long[] b : bad) {
            assertFalse(Merkle.isValidSubtree(b[0], b[1]));
        }
    }

    @Test
    void c24_largeCoveringSubtrees() {
        assertCover(0x0L, 0x800000000000L, 0x0L, 0x400000000000L, 0x400000000000L, 0x800000000000L);
        assertCover(0x500000000000L, 0xd00000000000L, 0x400000000000L, 0x800000000000L, 0x800000000000L, 0xd00000000000L);
        assertCover(0x7fffffffffffL, 0x800000000001L, 0x7fffffffffffL, 0x800000000000L, 0x800000000000L, 0x800000000001L);
    }

    private static void assertCover(long start, long end, long ls, long le, long rs, long re) {
        Subtree[] s = Merkle.coveringSubtrees(start, end);
        assertEquals(new Subtree(ls, le), s[0]);
        assertEquals(new Subtree(rs, re), s[1]);
    }
}
