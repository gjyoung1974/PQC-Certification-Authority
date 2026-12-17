package com.goyoung.pki.mtc;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.Provider;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.Properties;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.ExtensionsGenerator;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier;
import org.bouncycastle.asn1.x509.TBSCertificate;
import org.bouncycastle.asn1.x509.Time;
import org.bouncycastle.asn1.x509.V3TBSCertificateGenerator;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509CertificateHolder;

import com.goyoung.pki.Config;
import com.goyoung.pki.crypto.Crypto;
import com.goyoung.pki.crypto.KeyAlg;
import com.goyoung.pki.crypto.PemIo;
import com.goyoung.pki.mtc.Merkle.Subtree;
import com.goyoung.pki.mtc.MtcProof.Cosignature;
import com.goyoung.pki.x509.Revocations;
import com.goyoung.pki.x509.TlsPolicy;
import com.goyoung.pki.x509.X509Ca;

/**
 * A Merkle Tree Certificate CA (draft-ietf-plants-merkle-tree-certs-09).
 *
 * <p>Instead of signing each certificate, the CA appends an entry to its issuance log and, at each
 * checkpoint, signs the subtrees covering the new entries. A certificate is the entry plus an
 * inclusion proof into a signed subtree. Three cosigners sign every subtree: the CA cosigner
 * (ML-DSA, ID = CA ID), a second CA-operated classical cosigner (ECDSA), and a mirror.
 */
public final class MtcCa {
    public static final ASN1ObjectIdentifier ID_ALG_MTC_PROOF = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.67");
    public static final ASN1ObjectIdentifier ID_ALG_UNSIGNED = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.36");
    public static final ASN1ObjectIdentifier ID_PE_MTC_CA_SHA256 = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.1.38");
    static final AlgorithmIdentifier MTC_PROOF_ALG = new AlgorithmIdentifier(ID_ALG_MTC_PROOF);
    private static final long LOG_NUMBER = 1;
    private static final long INDEX_MASK = (1L << 48) - 1;

    private final Path dir;
    private final Path logDir;
    private final Config config;
    private final Provider provider;
    private final TrustAnchorId caId;
    private final TrustAnchorId logId;
    private final IssuanceLog log;
    private final Cosigner caCosigner;
    private final Cosigner classicalCosigner;
    private final LocalMirror mirror;
    private final Landmarks landmarks;
    private final X509CertificateHolder caCert;

    private MtcCa(Path dir, Config config, Provider provider, Cosigner ca, Cosigner classical, Cosigner mirrorKey)
            throws IOException {
        this.dir = dir;
        this.config = config;
        this.provider = provider;
        this.caId = ca.id();
        this.logId = caId.child(0, LOG_NUMBER);
        this.logDir = dir.resolve("log-" + LOG_NUMBER);
        this.log = new IssuanceLog(logDir, LOG_NUMBER);
        this.caCosigner = ca;
        this.classicalCosigner = classical;
        this.mirror = new LocalMirror(mirrorKey, logDir.resolve("mirror.state"));
        this.landmarks = new Landmarks(logDir.resolve("landmarks.txt"));
        this.caCert = PemIo.readCert(dir.resolve("ca.crt.pem"));
    }

    public static boolean exists(Path dir) {
        return Files.exists(dir.resolve("ca.crt.pem"));
    }

    public static MtcCa create(Path dir, Config config, char[] password) throws IOException, GeneralSecurityException {
        if (exists(dir)) {
            throw new IOException("A Merkle Tree CA already exists in " + dir);
        }
        Provider p = Crypto.provider(config);
        Path keys = dir.resolve("cosigners");
        Cosigner ca = Cosigner.create(keys, new TrustAnchorId(config.get("mtc.ca.id")),
                KeyAlg.parse(config.get("mtc.ca.alg")), password, p);
        if (!ca.alg().isPostQuantum()) {
            throw new IllegalArgumentException("mtc.ca.alg must be an ML-DSA parameter set");
        }
        Cosigner classical = Cosigner.create(keys, new TrustAnchorId(config.get("mtc.ecdsa.id")),
                KeyAlg.parse(config.get("mtc.ecdsa.alg")), password, p);
        Cosigner mirror = Cosigner.create(keys, new TrustAnchorId(config.get("mtc.mirror.id")),
                KeyAlg.parse(config.get("mtc.mirror.alg")), password, p);
        PemIo.writeCert(dir.resolve("ca.crt.pem"), caCertificate(ca, config));
        return new MtcCa(dir, config, p, ca, classical, mirror);
    }

    public static MtcCa load(Path dir, Config config, char[] password) throws IOException {
        Provider p = Crypto.provider(config);
        Path keys = dir.resolve("cosigners");
        return new MtcCa(dir, config, p,
                Cosigner.load(keys, new TrustAnchorId(config.get("mtc.ca.id")), password, p),
                Cosigner.load(keys, new TrustAnchorId(config.get("mtc.ecdsa.id")), password, p),
                Cosigner.load(keys, new TrustAnchorId(config.get("mtc.mirror.id")), password, p));
    }

    /**
     * The CA's X.509 representation (section 5.5): an unsigned certificate (RFC 9925) naming the CA
     * by its trust anchor ID and carrying the critical Merkle Tree CA extension.
     */
    private static X509CertificateHolder caCertificate(Cosigner ca, Config config) throws IOException {
        long maxLog = config.getInt("mtc.max.log.number");
        BigInteger minSerial = BigInteger.ONE.shiftLeft(48);
        BigInteger maxSerial = BigInteger.valueOf(maxLog).shiftLeft(48).or(BigInteger.valueOf(INDEX_MASK));
        ExtensionsGenerator g = new ExtensionsGenerator();
        g.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        g.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        g.addExtension(Extension.subjectKeyIdentifier, false, new SubjectKeyIdentifier(ca.id().binary()));
        g.addExtension(ID_PE_MTC_CA_SHA256, true, new DERSequence(new ASN1Encodable[] {
            ca.publicKey().getAlgorithm(), new ASN1Integer(minSerial), new ASN1Integer(maxSerial)}));
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        AlgorithmIdentifier unsigned = new AlgorithmIdentifier(ID_ALG_UNSIGNED);
        V3TBSCertificateGenerator t = new V3TBSCertificateGenerator();
        t.setSerialNumber(new ASN1Integer(Crypto.randomSerial()));
        t.setSignature(unsigned);
        t.setIssuer(ca.id().toName());
        t.setSubject(ca.id().toName());
        t.setStartDate(new Time(Date.from(now)));
        t.setEndDate(new Time(Date.from(now.atZone(ZoneOffset.UTC).plusYears(config.getInt("root.validity.years")).toInstant())));
        t.setSubjectPublicKeyInfo(ca.publicKey());
        t.setExtensions(g.generate());
        return assemble(t.generateTBSCertificate(), unsigned, new byte[0]);
    }

    private static X509CertificateHolder assemble(TBSCertificate tbs, AlgorithmIdentifier alg, byte[] signatureValue) {
        return new X509CertificateHolder(Certificate.getInstance(
                new DERSequence(new ASN1Encodable[] {tbs, alg, new DERBitString(signatureValue)})));
    }

    public X509CertificateHolder certificate() {
        return caCert;
    }

    public TrustAnchorId id() {
        return caId;
    }

    public long logSize() {
        return log.size();
    }

    public long checkpointSize() throws IOException {
        return Long.parseLong(state().getProperty("checkpoint.size", "0"));
    }

    public List<TrustAnchorId> cosignerIds() {
        return List.of(caCosigner.id(), classicalCosigner.id(), mirror.cosigner().id());
    }

    public int maxLifetimeDays() {
        return config.getInt("mtc.leaf.validity.days");
    }

    /**
     * Certifies a request by appending it to the issuance log. The certificate itself only exists
     * after the next {@link #checkpoint()}.
     *
     * @return the entry's index in the log
     */
    public synchronized long submit(TlsPolicy.Request req, int days) throws IOException {
        long index = log.size();
        int lifetime = Math.min(days, maxLifetimeDays());
        Instant[] v = TlsPolicy.validity(Instant.now(), lifetime);

        ExtensionsGenerator g = new ExtensionsGenerator();
        X509Ca.addLeafExtensions(g, req, config);
        g.addExtension(Extension.authorityKeyIdentifier, false, new AuthorityKeyIdentifier(caId.binary()));
        if (lifetime > 7) { // BR: only short-lived subscriber certificates may omit a CRL distribution point
            GeneralName crl = new GeneralName(GeneralName.uniformResourceIdentifier, config.get("base.url") + "/mtc.crl");
            g.addExtension(Extension.cRLDistributionPoints, false, new CRLDistPoint(new DistributionPoint[] {
                new DistributionPoint(new DistributionPointName(new GeneralNames(crl)), null, null)}));
        }
        V3TBSCertificateGenerator t = new V3TBSCertificateGenerator();
        t.setSerialNumber(new ASN1Integer(serial(index)));
        t.setSignature(MTC_PROOF_ALG);
        t.setIssuer(caId.toName());
        t.setStartDate(new Time(Date.from(v[0])));
        t.setEndDate(new Time(Date.from(v[1])));
        t.setSubject(new X500Name(new RDN[0]));
        t.setSubjectPublicKeyInfo(req.spki());
        t.setExtensions(g.generate());
        TBSCertificate tbs = t.generateTBSCertificate();

        Files.createDirectories(logDir.resolve("tbs"));
        Files.write(tbsFile(index), tbs.getEncoded());
        long appended = log.append(LogEntry.forCertificate(tbs, new byte[0]));
        if (appended != index) {
            throw new IllegalStateException("Concurrent append to the issuance log");
        }
        return index;
    }

    /** Certificate serial numbers encode the log position: {@code (log_number << 48) | index}. */
    public static BigInteger serial(long index) {
        return BigInteger.valueOf(LOG_NUMBER).shiftLeft(48).or(BigInteger.valueOf(index));
    }

    public static long indexOf(BigInteger serial) {
        return serial.longValue() & INDEX_MASK;
    }

    /**
     * Runs the issuance job of section 6.3: signs a checkpoint, signs the (at most two) subtrees
     * covering everything appended since the last checkpoint, collects the cosignatures, and
     * builds a standalone certificate for each new entry.
     */
    public synchronized List<X509CertificateHolder> checkpoint() throws IOException {
        long prev = checkpointSize();
        long size = log.size();
        List<X509CertificateHolder> issued = new ArrayList<>();
        if (size == prev) {
            return issued;
        }
        byte[] root = log.rootHash(size);
        long now = Instant.now().getEpochSecond();
        Subtree whole = new Subtree(0, size);

        // The mirror only follows the log forward, and only signs what it can prove consistent.
        mirror.advance(size, root, log.consistencyProof(size, new Subtree(0, mirror.size())));

        Properties cp = new Properties();
        cp.setProperty("origin", new String(logId.originName(), java.nio.charset.StandardCharsets.US_ASCII));
        cp.setProperty("size", Long.toString(size));
        cp.setProperty("root", Base64.getEncoder().encodeToString(root));
        cp.setProperty("timestamp", Long.toString(now));
        cp.setProperty("cosignature." + caCosigner.id(), b64(caCosigner.sign(logId, now, whole, root)));
        cp.setProperty("cosignature." + classicalCosigner.id(), b64(classicalCosigner.sign(logId, now, whole, root)));
        cp.setProperty("cosignature." + mirror.cosigner().id(), b64(mirror.cosignCheckpoint(logId, now)));
        store(cp, logDir.resolve("checkpoint.properties"), "Latest cosigned checkpoint");

        Subtree[] cover = Merkle.coveringSubtrees(prev, size);
        List<List<Cosignature>> coverSigs = new ArrayList<>();
        for (Subtree s : cover) {
            byte[] h = log.hash(s);
            coverSigs.add(s.size() == 0 ? List.of() : List.of(
                    new Cosignature(caCosigner.id(), caCosigner.sign(logId, 0, s, h)),
                    new Cosignature(classicalCosigner.id(), classicalCosigner.sign(logId, 0, s, h)),
                    new Cosignature(mirror.cosigner().id(), mirror.cosign(logId, s, h, log.consistencyProof(size, s)))));
        }
        for (long index = prev; index < size; index++) {
            int which = cover[0].contains(index) ? 0 : 1;
            X509CertificateHolder cert = build(index, cover[which], coverSigs.get(which));
            PemIo.writeCert(dir.resolve("issued").resolve(index + ".pem"), cert);
            issued.add(cert);
        }
        Properties st = state();
        st.setProperty("checkpoint.size", Long.toString(size));
        store(st, logDir.resolve("state.properties"), "Merkle Tree CA state");
        return issued;
    }

    private X509CertificateHolder build(long index, Subtree subtree, List<Cosignature> sigs) throws IOException {
        TBSCertificate tbs = TBSCertificate.getInstance(Files.readAllBytes(tbsFile(index)));
        MtcProof proof = new MtcProof(new byte[0], subtree, Merkle.concat(log.inclusionProof(subtree, index)), sigs);
        return assemble(tbs, MTC_PROOF_ALG, proof.encode());
    }

    /**
     * Allocates a landmark at the latest checkpoint (section 6.4.2) and republishes the trusted
     * subtree list that relying parties would receive through their update channel.
     */
    public synchronized Landmarks.Landmark allocateLandmark() throws IOException {
        long expiry = Instant.now().plus(Duration.ofDays(maxLifetimeDays())).getEpochSecond();
        Landmarks.Landmark l = landmarks.allocate(checkpointSize(), expiry);
        StringBuilder sb = new StringBuilder("# log_number start end sha256 expiry\n");
        long now = Instant.now().getEpochSecond();
        for (Landmarks.Landmark a : landmarks.all()) {
            if (a.number() == 0 || a.expiry() <= now) {
                continue;
            }
            for (Subtree s : landmarks.subtrees(a)) {
                if (s.size() > 0) {
                    sb.append(LOG_NUMBER).append(' ').append(s.start()).append(' ').append(s.end()).append(' ')
                            .append(HexFormat.of().formatHex(log.hash(s))).append(' ').append(a.expiry()).append('\n');
                }
            }
        }
        Files.writeString(dir.resolve("trusted-subtrees.txt"), sb);
        return l;
    }

    /**
     * Builds the landmark-relative certificate for an entry (section 6.4.4): the same assertion as the
     * standalone certificate, proven against a predistributed landmark subtree, with no signatures.
     *
     * @return the certificate, or null if no landmark covers the entry yet
     */
    public X509CertificateHolder landmarkCertificate(long index) throws IOException {
        Subtree s = landmarks.subtreeFor(index);
        if (s == null) {
            return null;
        }
        X509CertificateHolder cert = build(index, s, List.of());
        PemIo.writeCert(dir.resolve("issued").resolve(index + ".landmark.pem"), cert);
        return cert;
    }

    public void revoke(BigInteger serial, int reason) throws IOException {
        new Revocations(dir).revoke(serial, reason);
    }

    /** The CA cosigner key may sign CRLs directly (section 5.4); it never signs a TBSCertificate. */
    public X509CRLHolder generateCrl(int validDays) throws IOException {
        return new Revocations(dir).generate(caId.toName(), caId.binary(), caCosigner.privateKey(),
                caCosigner.alg().signatureAlg(), validDays, provider);
    }

    private Path tbsFile(long index) {
        return logDir.resolve("tbs").resolve(index + ".der");
    }

    private Properties state() throws IOException {
        Properties p = new Properties();
        Path f = logDir.resolve("state.properties");
        if (Files.exists(f)) {
            try (InputStream in = Files.newInputStream(f)) {
                p.load(in);
            }
        }
        return p;
    }

    private static void store(Properties p, Path file, String comment) throws IOException {
        try (OutputStream out = Files.newOutputStream(file)) {
            p.store(out, comment);
        }
    }

    private static String b64(byte[] b) {
        return Base64.getEncoder().encodeToString(b);
    }
}
