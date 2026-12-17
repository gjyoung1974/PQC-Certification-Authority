package com.goyoung.pki;

import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.Provider;
import java.time.Instant;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;

import com.goyoung.pki.crypto.Crypto;
import com.goyoung.pki.crypto.KeyAlg;
import com.goyoung.pki.crypto.PemIo;
import com.goyoung.pki.mtc.Cosigner;
import com.goyoung.pki.mtc.MtcCa;
import com.goyoung.pki.mtc.MtcVerifier;
import com.goyoung.pki.mtc.TrustAnchorId;
import com.goyoung.pki.x509.X509Ca;

/**
 * The PKI as a whole: three parallel ways to certify the same TLS server.
 *
 * <pre>
 * &lt;home&gt;/pq/root, pq/issuing                 ML-DSA X.509 chain (private PKI, PQ root pilots)
 * &lt;home&gt;/classical/root, classical/issuing   ECDSA P-384 X.509 chain (fallback for legacy clients)
 * &lt;home&gt;/mtc                                Merkle Tree Certificate CA
 * </pre>
 */
public final class Pki {
    public enum Chain {
        PQ, CLASSICAL, MTC;

        public String dirName() {
            return name().toLowerCase(java.util.Locale.ROOT);
        }
    }

    private final Config config;
    private final Provider provider;

    public Pki(Config config) {
        this.config = config;
        this.provider = Crypto.provider(config);
    }

    public Config config() {
        return config;
    }

    public Provider provider() {
        return provider;
    }

    /** Subscriber key types each hierarchy will certify. */
    public static Set<KeyAlg> allowedSubscriberKeys(Chain chain) {
        return switch (chain) {
            case PQ -> EnumSet.of(KeyAlg.ML_DSA_44, KeyAlg.ML_DSA_65, KeyAlg.ML_DSA_87);
            case CLASSICAL -> EnumSet.of(KeyAlg.EC_P256, KeyAlg.EC_P384);
            case MTC -> EnumSet.allOf(KeyAlg.class);
        };
    }

    public Path dir(Chain chain) {
        return config.home().resolve(chain.dirName());
    }

    /** Creates every hierarchy that does not exist yet. Existing keys are never overwritten. */
    public void init(char[] password) throws IOException, GeneralSecurityException {
        for (Chain c : List.of(Chain.PQ, Chain.CLASSICAL)) {
            Path rootDir = dir(c).resolve("root");
            if (X509Ca.exists(rootDir)) {
                continue;
            }
            String kind = c == Chain.PQ ? "PQ" : "Classical";
            X509Ca root = X509Ca.createRoot(rootDir, config.get("org") + " " + kind + " Root R1",
                    KeyAlg.parse(config.get(c.dirName() + ".root.alg")), config, password);
            X509Ca issuing = root.createIssuingCa(dir(c).resolve("issuing"), config.get("org") + " " + kind + " TLS Issuing CA 1",
                    KeyAlg.parse(config.get(c.dirName() + ".issuing.alg")), password);
            root.generateCrl(config.getInt("root.crl.days"));
            issuing.generateCrl(config.getInt("issuing.crl.days"));
        }
        if (!MtcCa.exists(dir(Chain.MTC))) {
            MtcCa.create(dir(Chain.MTC), config, password).generateCrl(config.getInt("issuing.crl.days"));
        }
    }

    public X509Ca root(Chain chain, char[] password) throws IOException {
        return X509Ca.load(dir(chain).resolve("root"), config, password);
    }

    public X509Ca issuing(Chain chain, char[] password) throws IOException {
        return X509Ca.load(dir(chain).resolve("issuing"), config, password);
    }

    public MtcCa mtc(char[] password) throws IOException {
        return MtcCa.load(dir(Chain.MTC), config, password);
    }

    /**
     * A relying party for the Merkle Tree CA, built only from public material. Its policy requires
     * all three cosigners: CA ML-DSA, CA ECDSA and the mirror.
     */
    public MtcVerifier mtcVerifier() throws IOException {
        Path d = dir(Chain.MTC);
        Map<TrustAnchorId, SubjectPublicKeyInfo> extra = new HashMap<>();
        Set<TrustAnchorId> required = new HashSet<>();
        for (String key : List.of("mtc.ecdsa.id", "mtc.mirror.id")) {
            TrustAnchorId id = new TrustAnchorId(config.get(key));
            extra.put(id, PemIo.readSpki(Cosigner.publicKeyFile(d.resolve("cosigners"), id)));
            required.add(id);
        }
        return new MtcVerifier(PemIo.readCert(d.resolve("ca.crt.pem")), extra, required,
                MtcVerifier.loadTrustedSubtrees(d.resolve("trusted-subtrees.txt"), Instant.now()), provider);
    }

    /**
     * Verifies a directly-signed chain, leaf first, ending at a self-signed root: signatures, issuer
     * naming and validity periods. (Revocation and name constraints are the caller's concern.)
     */
    public void verifyChain(List<X509CertificateHolder> chain, Instant now) throws GeneralSecurityException {
        for (int i = 0; i < chain.size(); i++) {
            X509CertificateHolder cert = chain.get(i);
            X509CertificateHolder issuer = chain.get(Math.min(i + 1, chain.size() - 1));
            if (!cert.getIssuer().equals(issuer.getSubject())) {
                throw new GeneralSecurityException("Chain is broken at position " + i);
            }
            if (now.isBefore(cert.getNotBefore().toInstant()) || now.isAfter(cert.getNotAfter().toInstant())) {
                throw new GeneralSecurityException("Certificate at position " + i + " is outside its validity period");
            }
            try {
                if (!cert.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider(provider).build(issuer))) {
                    throw new GeneralSecurityException("Bad signature at position " + i);
                }
            } catch (GeneralSecurityException e) {
                throw e;
            } catch (Exception e) {
                throw new GeneralSecurityException("Cannot verify signature at position " + i, e);
            }
        }
    }
}
