package com.goyoung.pki.mtc;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;

import com.goyoung.pki.mtc.Merkle.Subtree;

/**
 * A log's landmark sequence (draft section 6.4.1). Landmarks are agreed tree sizes whose subtrees are
 * predistributed to relying parties, letting certificates drop their cosignatures entirely.
 */
public final class Landmarks {
    public record Landmark(long number, long treeSize, long expiry) {
    }

    private final Path file;
    private final List<Landmark> list = new ArrayList<>();

    public Landmarks(Path file) throws IOException {
        this.file = file;
        list.add(new Landmark(0, 0, 0));
        if (Files.exists(file)) {
            for (String line : Files.readAllLines(file)) {
                if (!line.isBlank()) {
                    String[] p = line.trim().split("\\s+");
                    list.add(new Landmark(Long.parseLong(p[0]), Long.parseLong(p[1]), Long.parseLong(p[2])));
                }
            }
        }
    }

    public Landmark last() {
        return list.get(list.size() - 1);
    }

    public List<Landmark> all() {
        return List.copyOf(list);
    }

    public Landmark allocate(long treeSize, long expiry) throws IOException {
        Landmark prev = last();
        if (treeSize <= prev.treeSize()) {
            throw new IllegalStateException("No new entries since landmark " + prev.number());
        }
        Landmark l = new Landmark(prev.number() + 1, treeSize, Math.max(expiry, prev.expiry()));
        Files.writeString(file, l.number() + " " + l.treeSize() + " " + l.expiry() + "\n",
                StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        list.add(l);
        return l;
    }

    /** The landmark's two subtrees, covering the entries added since the previous landmark. */
    public Subtree[] subtrees(Landmark l) {
        if (l.number() == 0) {
            return new Subtree[] {new Subtree(0, 0), new Subtree(0, 0)};
        }
        return Merkle.coveringSubtrees(list.get((int) l.number() - 1).treeSize(), l.treeSize());
    }

    /** The landmark subtree to build a landmark-relative certificate for entry {@code index} against, or null if none yet. */
    public Subtree subtreeFor(long index) {
        for (Landmark l : list) {
            if (l.treeSize() > index) {
                for (Subtree s : subtrees(l)) {
                    if (s.contains(index)) {
                        return s;
                    }
                }
            }
        }
        return null;
    }
}
