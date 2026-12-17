package com.goyoung.pki.mtc;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.Signature;

import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;

import com.goyoung.pki.crypto.KeyAlg;
import com.goyoung.pki.crypto.PemIo;
import com.goyoung.pki.mtc.Merkle.Subtree;

/**
 * A log cosigner (draft section 5.3): a key plus a trust anchor ID that signs subtrees of a log.
 * The key is used only for {@code CosignedSubtree} messages (and, for the CA cosigner, CRLs).
 */
public final class Cosigner {
    private static final byte[] LABEL = "subtree/v1\n\0".getBytes(StandardCharsets.US_ASCII);

    private final TrustAnchorId id;
    private final KeyAlg alg;
    private final PrivateKey key;
    private final SubjectPublicKeyInfo spki;
    private final Provider provider;

    private Cosigner(TrustAnchorId id, PrivateKey key, SubjectPublicKeyInfo spki, Provider provider) {
        this.id = id;
        this.key = key;
        this.spki = spki;
        this.provider = provider;
        this.alg = KeyAlg.of(spki).orElseThrow(() -> new IllegalStateException("Unsupported cosigner key"));
    }

    public TrustAnchorId id() {
        return id;
    }

    public KeyAlg alg() {
        return alg;
    }

    public SubjectPublicKeyInfo publicKey() {
        return spki;
    }

    PrivateKey privateKey() {
        return key;
    }

    static Path keyFile(Path dir, TrustAnchorId id) {
        return dir.resolve(id + ".key.pem");
    }

    public static Path publicKeyFile(Path dir, TrustAnchorId id) {
        return dir.resolve(id + ".pub.pem");
    }

    public static Cosigner create(Path dir, TrustAnchorId id, KeyAlg alg, char[] password, Provider provider)
            throws IOException, GeneralSecurityException {
        if (Files.exists(keyFile(dir, id))) {
            throw new IOException("Cosigner " + id + " already exists in " + dir);
        }
        KeyPair kp = alg.generate(provider);
        PemIo.writePrivateKey(keyFile(dir, id), kp.getPrivate(), password, provider);
        PemIo.writePublicKey(publicKeyFile(dir, id), kp.getPublic());
        return new Cosigner(id, kp.getPrivate(), SubjectPublicKeyInfo.getInstance(kp.getPublic().getEncoded()), provider);
    }

    public static Cosigner load(Path dir, TrustAnchorId id, char[] password, Provider provider) throws IOException {
        return new Cosigner(id, PemIo.readPrivateKey(keyFile(dir, id), password, provider),
                PemIo.readSpki(publicKeyFile(dir, id)), provider);
    }

    /**
     * The CosignedSubtree message (section 5.3.1).
     *
     * @param timestamp POSIX seconds for a checkpoint signature (start must be 0), or 0 for a plain subtree signature
     */
    public static byte[] message(TrustAnchorId cosigner, TrustAnchorId logId, long timestamp, Subtree subtree, byte[] hash) {
        if (!Merkle.isValidSubtree(subtree.start(), subtree.end()) || (timestamp != 0 && subtree.start() != 0)) {
            throw new IllegalArgumentException("Refusing to sign an invalid subtree");
        }
        return new Wire.Writer()
                .raw(LABEL)
                .vector(cosigner.originName(), 1)
                .uint(timestamp, 8)
                .vector(logId.originName(), 1)
                .uint(subtree.start(), 8)
                .uint(subtree.end(), 8)
                .raw(hash)
                .bytes();
    }

    public byte[] sign(TrustAnchorId logId, long timestamp, Subtree subtree, byte[] hash) {
        try {
            Signature s = Signature.getInstance(alg.signatureAlg(), provider);
            s.initSign(key);
            s.update(message(id, logId, timestamp, subtree, hash));
            return s.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static boolean verify(SubjectPublicKeyInfo spki, TrustAnchorId cosigner, TrustAnchorId logId, long timestamp,
            Subtree subtree, byte[] hash, byte[] signature, Provider provider) {
        try {
            KeyAlg alg = KeyAlg.of(spki).orElseThrow();
            Signature s = Signature.getInstance(alg.signatureAlg(), provider);
            s.initVerify(PemIo.toPublicKey(spki, provider));
            s.update(message(cosigner, logId, timestamp, subtree, hash));
            return s.verify(signature);
        } catch (GeneralSecurityException | RuntimeException e) {
            return false;
        }
    }
}
