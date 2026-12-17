package com.goyoung.pki.x509;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.Provider;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.List;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.ExtensionsGenerator;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.PolicyInformation;
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import com.goyoung.pki.Config;
import com.goyoung.pki.crypto.Crypto;
import com.goyoung.pki.crypto.KeyAlg;
import com.goyoung.pki.crypto.PemIo;

/**
 * A directly-signing X.509 CA (root or issuing). On disk: {@code ca.crt.pem}, {@code ca.key.pem}
 * (encrypted PKCS#8), {@code chain.pem}, plus revocation state.
 */
public final class X509Ca {
    private final Path dir;
    private final Config config;
    private final Provider provider;
    private final X509CertificateHolder cert;
    private final PrivateKey key;
    private final KeyAlg alg;
    /** Path segment under base.url where this CA's certificate (.crt) and CRL (.crl) are published. */
    private final String urlName;

    private X509Ca(Path dir, Config config, Provider provider, X509CertificateHolder cert, PrivateKey key) {
        this.dir = dir;
        this.config = config;
        this.provider = provider;
        this.cert = cert;
        this.key = key;
        this.alg = KeyAlg.of(cert.getSubjectPublicKeyInfo())
                .orElseThrow(() -> new IllegalStateException("Unsupported CA key type in " + dir));
        Path abs = dir.toAbsolutePath();
        this.urlName = abs.getParent().getFileName() + "-" + abs.getFileName();
    }

    public X509CertificateHolder certificate() {
        return cert;
    }

    public Path dir() {
        return dir;
    }

    public KeyAlg alg() {
        return alg;
    }

    public List<X509CertificateHolder> chain() throws IOException {
        return PemIo.readCerts(dir.resolve("chain.pem"));
    }

    public static boolean exists(Path dir) {
        return Files.exists(dir.resolve("ca.key.pem"));
    }

    public static X509Ca load(Path dir, Config config, char[] password) throws IOException {
        Provider p = Crypto.provider(config);
        return new X509Ca(dir, config, p, PemIo.readCert(dir.resolve("ca.crt.pem")),
                PemIo.readPrivateKey(dir.resolve("ca.key.pem"), password, p));
    }

    /** Creates a self-signed root. */
    public static X509Ca createRoot(Path dir, String commonName, KeyAlg alg, Config config, char[] password)
            throws IOException, GeneralSecurityException {
        refuseOverwrite(dir);
        Provider p = Crypto.provider(config);
        KeyPair kp = alg.generate(p);
        SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(kp.getPublic().getEncoded());
        X500Name name = name(config, commonName);
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        X509v3CertificateBuilder b = new X509v3CertificateBuilder(name, Crypto.randomSerial(), Date.from(now),
                Date.from(plusYears(now, config.getInt("root.validity.years"))), name, spki);
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        b.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        b.addExtension(Extension.subjectKeyIdentifier, false, new SubjectKeyIdentifier(Crypto.keyIdentifier(p, spki)));
        X509CertificateHolder cert = sign(b, alg, kp.getPrivate(), p);
        PemIo.writePrivateKey(dir.resolve("ca.key.pem"), kp.getPrivate(), password, p);
        PemIo.writeCert(dir.resolve("ca.crt.pem"), cert);
        PemIo.writeChain(dir.resolve("chain.pem"), List.of(cert));
        return new X509Ca(dir, config, p, cert, kp.getPrivate());
    }

    /**
     * Creates an issuing CA under this CA, constrained to TLS server authentication with pathLen 0.
     */
    public X509Ca createIssuingCa(Path subDir, String commonName, KeyAlg subAlg, char[] password)
            throws IOException, GeneralSecurityException {
        refuseOverwrite(subDir);
        KeyPair kp = subAlg.generate(provider);
        SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(kp.getPublic().getEncoded());
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        Instant notAfter = plusYears(now, config.getInt("issuing.validity.years"));
        if (notAfter.isAfter(cert.getNotAfter().toInstant())) {
            notAfter = cert.getNotAfter().toInstant();
        }
        X509v3CertificateBuilder b = new X509v3CertificateBuilder(cert.getSubject(), Crypto.randomSerial(),
                Date.from(now), Date.from(notAfter), name(config, commonName), spki);
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
        b.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        b.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth));
        b.addExtension(Extension.subjectKeyIdentifier, false,
                new SubjectKeyIdentifier(Crypto.keyIdentifier(provider, spki)));
        addIssuerExtensions(b);
        X509CertificateHolder subCert = sign(b, alg, key, provider);
        PemIo.writePrivateKey(subDir.resolve("ca.key.pem"), kp.getPrivate(), password, provider);
        PemIo.writeCert(subDir.resolve("ca.crt.pem"), subCert);
        List<X509CertificateHolder> chain = new java.util.ArrayList<>(List.of(subCert));
        chain.addAll(chain());
        PemIo.writeChain(subDir.resolve("chain.pem"), chain);
        return new X509Ca(subDir, config, provider, subCert, kp.getPrivate());
    }

    /**
     * Issues a TLS server certificate: empty subject with a critical SAN, digitalSignature only,
     * serverAuth only, no subject key identifier (BR 7.1.2.7).
     */
    public X509CertificateHolder issueTlsServer(TlsPolicy.Request req, int days) throws IOException {
        Instant[] v = TlsPolicy.validity(Instant.now(), days);
        Instant notAfter = v[1].isAfter(cert.getNotAfter().toInstant()) ? cert.getNotAfter().toInstant() : v[1];
        X509v3CertificateBuilder b = new X509v3CertificateBuilder(cert.getSubject(), Crypto.randomSerial(),
                Date.from(v[0]), Date.from(notAfter), new X500Name(new org.bouncycastle.asn1.x500.RDN[0]), req.spki());
        ExtensionsGenerator g = new ExtensionsGenerator();
        addLeafExtensions(g, req, config);
        Extensions leafExts = g.generate();
        for (ASN1ObjectIdentifier oid : leafExts.getExtensionOIDs()) {
            b.addExtension(leafExts.getExtension(oid));
        }
        addIssuerExtensions(b);
        X509CertificateHolder leaf = sign(b, alg, key, provider);
        PemIo.writeCert(dir.resolve("issued").resolve(leaf.getSerialNumber().toString(16) + ".pem"), leaf);
        return leaf;
    }

    /** Extensions that describe the subscriber; shared with the Merkle Tree CA. */
    public static void addLeafExtensions(ExtensionsGenerator g, TlsPolicy.Request req, Config config)
            throws IOException {
        g.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
        g.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth));
        g.addExtension(Extension.subjectAlternativeName, true, req.generalNames());
        g.addExtension(Extension.certificatePolicies, false,
                new DERSequence(new PolicyInformation(new ASN1ObjectIdentifier(config.get("policy.oid")))));
    }

    private void addIssuerExtensions(X509v3CertificateBuilder b) throws IOException {
        String base = config.get("base.url") + "/" + urlName;
        b.addExtension(Extension.authorityKeyIdentifier, false, new AuthorityKeyIdentifier(keyId()));
        b.addExtension(Extension.authorityInfoAccess, false, new AuthorityInformationAccess(
                new AccessDescription(AccessDescription.id_ad_caIssuers, uri(base + ".crt"))));
        b.addExtension(Extension.cRLDistributionPoints, false, new CRLDistPoint(new DistributionPoint[] {
            new DistributionPoint(new DistributionPointName(new GeneralNames(uri(base + ".crl"))), null, null)}));
    }

    public void revoke(BigInteger serial, int reason) throws IOException {
        new Revocations(dir).revoke(serial, reason);
    }

    public X509CRLHolder generateCrl(int validDays) throws IOException {
        return new Revocations(dir).generate(cert.getSubject(), keyId(), key, alg.signatureAlg(), validDays, provider);
    }

    private byte[] keyId() {
        return SubjectKeyIdentifier.fromExtensions(cert.getExtensions()).getKeyIdentifier();
    }

    private static X509CertificateHolder sign(X509v3CertificateBuilder b, KeyAlg signerAlg, PrivateKey signerKey,
            Provider p) throws IOException {
        try {
            return b.build(new JcaContentSignerBuilder(signerAlg.signatureAlg()).setProvider(p).build(signerKey));
        } catch (OperatorCreationException e) {
            throw new IOException(e);
        }
    }

    private static X500Name name(Config config, String commonName) {
        return new X500NameBuilder(BCStyle.INSTANCE)
                .addRDN(BCStyle.C, config.get("country"))
                .addRDN(BCStyle.O, config.get("org"))
                .addRDN(BCStyle.CN, commonName)
                .build();
    }

    private static GeneralName uri(String s) {
        return new GeneralName(GeneralName.uniformResourceIdentifier, s);
    }

    private static Instant plusYears(Instant t, int years) {
        return t.atZone(ZoneOffset.UTC).plusYears(years).toInstant();
    }

    private static void refuseOverwrite(Path dir) throws IOException {
        if (exists(dir)) {
            throw new IOException("A CA already exists in " + dir + "; refusing to overwrite its key");
        }
        Files.createDirectories(dir);
    }
}
