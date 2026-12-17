package com.goyoung.pki.mtc;

import java.io.ByteArrayOutputStream;
import java.io.IOException;

/** TLS presentation language (RFC 8446 section 3) encoding helpers. */
final class Wire {
    private Wire() {
    }

    static final class Writer {
        private final ByteArrayOutputStream out = new ByteArrayOutputStream();

        Writer uint(long v, int bytes) {
            for (int i = bytes - 1; i >= 0; i--) {
                out.write((int) (v >>> (8 * i)));
            }
            return this;
        }

        Writer raw(byte[] b) {
            out.writeBytes(b);
            return this;
        }

        /** Variable-length vector with a {@code lengthBytes}-byte length prefix. */
        Writer vector(byte[] b, int lengthBytes) {
            if (lengthBytes < 8 && b.length >= (1L << (8 * lengthBytes))) {
                throw new IllegalArgumentException("Vector too long for " + lengthBytes + "-byte length");
            }
            return uint(b.length, lengthBytes).raw(b);
        }

        byte[] bytes() {
            return out.toByteArray();
        }
    }

    static final class Reader {
        private final byte[] in;
        private int pos;

        Reader(byte[] in) {
            this.in = in;
        }

        long uint(int bytes) throws IOException {
            if (remaining() < bytes) {
                throw new IOException("Truncated structure");
            }
            long v = 0;
            for (int i = 0; i < bytes; i++) {
                v = (v << 8) | (in[pos++] & 0xff);
            }
            return v;
        }

        byte[] raw(int n) throws IOException {
            if (n < 0 || remaining() < n) {
                throw new IOException("Truncated structure");
            }
            byte[] b = java.util.Arrays.copyOfRange(in, pos, pos + n);
            pos += n;
            return b;
        }

        byte[] vector(int lengthBytes) throws IOException {
            return raw((int) uint(lengthBytes));
        }

        int remaining() {
            return in.length - pos;
        }

        void expectEnd() throws IOException {
            if (remaining() != 0) {
                throw new IOException("Trailing data after structure");
            }
        }
    }
}
