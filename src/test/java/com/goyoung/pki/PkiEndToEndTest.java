package com.goyoung.pki;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.ExtensionsGenerator;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.plants.MTCCertificationAuthorityCertificate;
import org.bouncycastle.cert.plants.MerkleTreeCertificateValidator;
import org.bouncycastle.cert.plants.jcajce.JcaMTCCosignerVerifierProvider;
import org.bouncycastle.cert.plants.jcajce.JcaSha256MerkleTreeHash;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.goyoung.pki.Pki.Chain;
import com.goyoung.pki.crypto.KeyAlg;
import com.goyoung.pki.crypto.PemIo;
import com.goyoung.pki.mtc.Cosigner;
import com.goyoung.pki.mtc.MtcCa;
import com.goyoung.pki.mtc.MtcProof;
import com.goyoung.pki.mtc.MtcVerifier;
import com.goyoung.pki.mtc.MtcVerifier.VerificationException;
import com.goyoung.pki.mtc.TrustAnchorId;
import com.goyoung.pki.x509.TlsPolicy;
import com.goyoung.pki.x509.TlsPolicy.PolicyException;
import com.goyoung.pki.x509.X509Ca;

class PkiEndToEndTest {
    private static final char[] PW = "correct horse battery".toCharArray();

    @TempDir
    static Path home;
    static Pki pki;

    @BeforeAll
    static void init() throws Exception {
        pki = new Pki(new Config(home));
        pki.init(PW);
    }

    private static PKCS10CertificationRequest csr(KeyAlg alg, boolean withSan, String... dns) throws Exception {
        KeyPair kp = alg.generate(pki.provider());
        JcaPKCS10CertificationRequestBuilder b = new JcaPKCS10CertificationRequestBuilder(new X500Name(new RDN[0]), kp.getPublic());
        if (withSan) {
            GeneralName[] names = new GeneralName[dns.length];
            for (int i = 0; i < dns.length; i++) {
                names[i] = new GeneralName(GeneralName.dNSName, dns[i]);
            }
            ExtensionsGenerator g = new ExtensionsGenerator();
            g.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(names));
            b.addAttribute(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest, g.generate());
        }
        return b.build(new JcaContentSignerBuilder(alg.signatureAlg()).setProvider(pki.provider()).build(kp.getPrivate()));
    }

    private static TlsPolicy.Request vet(Chain chain, KeyAlg alg, String... dns) throws Exception {
        return TlsPolicy.vet(csr(alg, true, dns), Pki.allowedSubscriberKeys(chain), pki.provider());
    }

    @Test
    void hierarchiesUseConfiguredAlgorithms() throws Exception {
        assertEquals(KeyAlg.ML_DSA_87, pki.root(Chain.PQ, PW).alg());
        assertEquals(KeyAlg.ML_DSA_65, pki.issuing(Chain.PQ, PW).alg());
        assertEquals(KeyAlg.EC_P384, pki.root(Chain.CLASSICAL, PW).alg());
        assertEquals(KeyAlg.EC_P384, pki.issuing(Chain.CLASSICAL, PW).alg());
        X509CertificateHolder issuing = pki.issuing(Chain.PQ, PW).certificate();
        assertEquals(0, BasicConstraints.fromExtensions(issuing.getExtensions()).getPathLenConstraint().intValue());
        assertTrue(issuing.getExtension(Extension.keyUsage).isCritical());
    }

    @Test
    void privateKeysAreEncryptedAtRest() throws Exception {
        Path key = pki.dir(Chain.PQ).resolve("root").resolve("ca.key.pem");
        assertTrue(Files.readString(key).startsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
        assertThrows(java.io.IOException.class, () -> pki.root(Chain.PQ, "wrong passphrase".toCharArray()));
    }

    @Test
    void pqChainIssuesAndVerifies() throws Exception {
        X509Ca ca = pki.issuing(Chain.PQ, PW);
        X509CertificateHolder leaf = ca.issueTlsServer(vet(Chain.PQ, KeyAlg.ML_DSA_44, "www.example.test", "*.example.test"), 90);
        List<X509CertificateHolder> chain = new ArrayList<>(List.of(leaf));
        chain.addAll(ca.chain());
        assertEquals(3, chain.size());
        pki.verifyChain(chain, Instant.now());

        assertEquals("2.16.840.1.101.3.4.3.18", leaf.getSignatureAlgorithm().getAlgorithm().getId()); // ML-DSA-65
        assertNull(leaf.getSignatureAlgorithm().getParameters());
        assertEquals(0, leaf.getSubject().getRDNs().length);
        assertTrue(leaf.getExtension(Extension.subjectAlternativeName).isCritical());
        assertEquals(KeyUsage.digitalSignature, ((DERBitString) KeyUsage.fromExtensions(leaf.getExtensions()).toASN1Primitive()).intValue());
        assertNull(leaf.getExtension(Extension.subjectKeyIdentifier));
        assertNotNull(leaf.getExtension(Extension.cRLDistributionPoints));
        assertTrue(leaf.getSerialNumber().bitLength() > 64);
        long days = java.time.Duration.between(leaf.getNotBefore().toInstant(), leaf.getNotAfter().toInstant()).toDays();
        assertTrue(days <= TlsPolicy.maxValidityDays(Instant.now()));

        // A leaf swapped under the other hierarchy's chain must not verify.
        List<X509CertificateHolder> wrong = new ArrayList<>(List.of(leaf));
        wrong.addAll(pki.issuing(Chain.CLASSICAL, PW).chain());
        assertThrows(GeneralSecurityException.class, () -> pki.verifyChain(wrong, Instant.now()));
    }

    @Test
    void classicalChainIssuesAndVerifies() throws Exception {
        X509Ca ca = pki.issuing(Chain.CLASSICAL, PW);
        X509CertificateHolder leaf = ca.issueTlsServer(vet(Chain.CLASSICAL, KeyAlg.EC_P256, "www.example.test"), 90);
        List<X509CertificateHolder> chain = new ArrayList<>(List.of(leaf));
        chain.addAll(ca.chain());
        pki.verifyChain(chain, Instant.now());
        assertEquals("1.2.840.10045.4.3.3", leaf.getSignatureAlgorithm().getAlgorithm().getId()); // ecdsa-with-SHA384
    }

    @Test
    void policyRejectsBadRequests() throws Exception {
        assertThrows(PolicyException.class, () -> vet(Chain.PQ, KeyAlg.EC_P256, "www.example.test"));
        assertThrows(PolicyException.class, () -> vet(Chain.CLASSICAL, KeyAlg.ML_DSA_65, "www.example.test"));
        assertThrows(PolicyException.class, () -> TlsPolicy.vet(csr(KeyAlg.ML_DSA_44, false),
                Pki.allowedSubscriberKeys(Chain.PQ), pki.provider()));
        for (String bad : List.of("localhost", "foo_bar.example.test", "a.*.example.test", "*.*.example.test",
                "example.test.", "-a.example.test", "192.0.2.1")) {
            assertThrows(PolicyException.class, () -> vet(Chain.PQ, KeyAlg.ML_DSA_44, bad), bad);
        }
        // Proof of possession: a CSR whose signature does not match its key.
        byte[] der = csr(KeyAlg.EC_P256, true, "www.example.test").getEncoded();
        der[der.length - 5] ^= 0x01;
        PKCS10CertificationRequest forged = new PKCS10CertificationRequest(der);
        assertThrows(PolicyException.class,
                () -> TlsPolicy.vet(forged, Pki.allowedSubscriberKeys(Chain.CLASSICAL), pki.provider()));
    }

    @Test
    void validityCeilingFollowsBaselineRequirementsSchedule() {
        assertEquals(200, TlsPolicy.maxValidityDays(Instant.parse("2026-12-16T00:00:00Z")));
        assertEquals(200, TlsPolicy.maxValidityDays(Instant.parse("2027-03-14T23:59:59Z")));
        assertEquals(100, TlsPolicy.maxValidityDays(Instant.parse("2027-03-15T00:00:00Z")));
        assertEquals(47, TlsPolicy.maxValidityDays(Instant.parse("2029-03-15T00:00:00Z")));
    }

    @Test
    void revocationAppearsInSignedCrl() throws Exception {
        X509Ca ca = pki.issuing(Chain.PQ, PW);
        X509CertificateHolder leaf = ca.issueTlsServer(vet(Chain.PQ, KeyAlg.ML_DSA_44, "revoked.example.test"), 30);
        ca.revoke(leaf.getSerialNumber(), 1);
        X509CRLHolder crl = ca.generateCrl(7);
        assertTrue(crl.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider(pki.provider()).build(ca.certificate())));
        assertNotNull(crl.getRevokedCertificate(leaf.getSerialNumber()));
        X509CRLHolder next = ca.generateCrl(7);
        assertTrue(number(next) > number(crl));
    }

    private static long number(X509CRLHolder crl) {
        return org.bouncycastle.asn1.ASN1Integer.getInstance(crl.getExtension(Extension.cRLNumber).getParsedValue()).getValue().longValue();
    }

    @Test
    void trustAnchorIdEncodingsMatchDraftExamples() throws Exception {
        TrustAnchorId id = new TrustAnchorId("32473.1");
        assertArrayEquals(HexFormat.of().parseHex("81fd5901"), id.binary());
        assertEquals("oid/1.3.6.1.4.1.32473.1", new String(id.originName()));
        // RFC 4514 form from the draft: 1.3.6.1.5.5.7.25.3=#0d0481fd5901
        assertEquals("30143112301006082b060105050719030d0481fd5901", HexFormat.of().formatHex(id.toName().getEncoded()));
        assertEquals(id, TrustAnchorId.fromName(id.toName()));
        assertEquals("32473.1.0.1", id.child(0, 1).dotted());
        assertTrue(new TrustAnchorId("32473.9").compareTo(new TrustAnchorId("32473.1.0")) < 0); // shorter sorts first
    }

    @Test
    void merkleTreeCertificatesEndToEnd() throws Exception {
        MtcCa ca = pki.mtc(PW);
        MtcVerifier verifier = pki.mtcVerifier();

        // The CA certificate is unsigned (RFC 9925) and names the CA by trust anchor ID.
        X509CertificateHolder caCert = ca.certificate();
        assertEquals(MtcCa.ID_ALG_UNSIGNED, caCert.getSignatureAlgorithm().getAlgorithm());
        assertEquals(0, caCert.getSignature().length);
        assertTrue(caCert.getExtension(MtcCa.ID_PE_MTC_CA_SHA256).isCritical());

        // Batch: five entries, one checkpoint, one set of signatures shared by all of them.
        long base = ca.logSize(); // other tests may already have appended to the shared log
        assertEquals(base, ca.checkpointSize());
        KeyAlg[] algs = {KeyAlg.ML_DSA_44, KeyAlg.ML_DSA_65, KeyAlg.EC_P256, KeyAlg.ML_DSA_44, KeyAlg.ML_DSA_87};
        for (int i = 0; i < algs.length; i++) {
            assertEquals(base + i, ca.submit(vet(Chain.MTC, algs[i], "host" + i + ".example.test"), 7));
        }
        List<X509CertificateHolder> batch = ca.checkpoint();
        assertEquals(5, batch.size());
        assertEquals(base + 5, ca.checkpointSize());
        assertTrue(ca.checkpoint().isEmpty());
        for (int i = 0; i < batch.size(); i++) {
            X509CertificateHolder cert = batch.get(i);
            assertEquals(MtcCa.serial(base + i), cert.getSerialNumber());
            MtcVerifier.Result r = verifier.verify(cert, Instant.now());
            assertEquals(base + i, r.index());
            assertFalse(r.viaTrustedSubtree());
            assertEquals(Set.copyOf(ca.cosignerIds()), r.cosigners());
        }

        // A second batch exercises a log that already has history, and the mirror's consistency checks.
        ca.submit(vet(Chain.MTC, KeyAlg.ML_DSA_44, "later.example.test"), 7);
        ca.submit(vet(Chain.MTC, KeyAlg.ML_DSA_44, "later2.example.test"), 7);
        List<X509CertificateHolder> second = ca.checkpoint();
        assertEquals(2, second.size());
        for (X509CertificateHolder cert : second) {
            verifier.verify(cert, Instant.now());
        }
        X509CertificateHolder good = second.get(0);

        // Tampering with any certified field breaks the inclusion proof.
        byte[] der = good.getEncoded();
        int at = indexOf(der, "later.example.test".getBytes());
        der[at] = 'b';
        X509CertificateHolder tampered = new X509CertificateHolder(der);
        assertThrows(VerificationException.class, () -> verifier.verify(tampered, Instant.now()));

        // Substituting the subject key breaks it too, even though the log only holds the key's hash.
        assertThrows(VerificationException.class,
                () -> verifier.verify(withProof(swapKey(good), proofOf(good)), Instant.now()));

        // Dropping a required cosignature (here: the mirror) is rejected; so is a corrupted one.
        MtcProof proof = proofOf(good);
        MtcProof noMirror = new MtcProof(proof.extensions(), proof.subtree(), proof.inclusionProof(),
                proof.signatures().subList(0, 2));
        VerificationException e = assertThrows(VerificationException.class,
                () -> verifier.verify(withProof(good, noMirror), Instant.now()));
        assertTrue(e.getMessage().contains("cosignatures"));
        List<MtcProof.Cosignature> bad = new ArrayList<>(proof.signatures());
        byte[] sig = bad.get(0).signature().clone();
        sig[10] ^= 1;
        bad.set(0, new MtcProof.Cosignature(bad.get(0).cosigner(), sig));
        assertThrows(VerificationException.class, () -> verifier.verify(
                withProof(good, new MtcProof(proof.extensions(), proof.subtree(), proof.inclusionProof(), bad)), Instant.now()));

        // Expired certificates fail.
        assertThrows(VerificationException.class, () -> verifier.verify(good, Instant.now().plusSeconds(8 * 86400)));

        // Landmark-relative certificates: no signatures at all, accepted only with predistributed subtrees.
        assertNull(ca.landmarkCertificate(base));
        ca.allocateLandmark();
        X509CertificateHolder lm = ca.landmarkCertificate(base + 5);
        assertTrue(proofOf(lm).signatures().isEmpty());
        assertTrue(lm.getEncoded().length < good.getEncoded().length - 5000);
        assertThrows(VerificationException.class, () -> verifier.verify(lm, Instant.now())); // stale relying party
        MtcVerifier updated = pki.mtcVerifier();
        assertTrue(updated.verify(lm, Instant.now()).viaTrustedSubtree());
        assertArrayEquals(good.toASN1Structure().getTBSCertificate().getEncoded(), lm.toASN1Structure().getTBSCertificate().getEncoded());

        // The CA cosigner key signs the CRL directly.
        ca.revoke(good.getSerialNumber(), 4);
        X509CRLHolder crl = ca.generateCrl(7);
        assertTrue(crl.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider(pki.provider())
                .build(caCert.getSubjectPublicKeyInfo())));
        assertNotNull(crl.getRevokedCertificate(good.getSerialNumber()));
    }

    /** Independent check: BouncyCastle's own MTC validator must accept what this CA issues. */
    @Test
    void bouncyCastleValidatorAcceptsOurCertificates() throws Exception {
        MtcCa ca = pki.mtc(PW);
        long index = ca.submit(vet(Chain.MTC, KeyAlg.ML_DSA_44, "interop.example.test"), 7);
        X509CertificateHolder cert = ca.checkpoint().stream()
                .filter(c -> MtcCa.indexOf(c.getSerialNumber()) == index).findFirst().orElseThrow();
        X509CertificateHolder caCert = ca.certificate();

        JcaMTCCosignerVerifierProvider.Builder b = new JcaMTCCosignerVerifierProvider.Builder().setProvider(pki.provider());
        b.addCosigner(ca.id().binary(), PemIo.toPublicKey(caCert.getSubjectPublicKeyInfo(), pki.provider()));
        for (TrustAnchorId id : ca.cosignerIds().subList(1, 3)) {
            SubjectPublicKeyInfo spki = PemIo.readSpki(Cosigner.publicKeyFile(pki.dir(Chain.MTC).resolve("cosigners"), id));
            b.addCosigner(id.binary(), PemIo.toPublicKey(spki, pki.provider()));
        }
        MerkleTreeCertificateValidator.ValidationParams params = new MerkleTreeCertificateValidator.ValidationParams(
                b.build(), new JcaSha256MerkleTreeHash(), 3, MTCCertificationAuthorityCertificate.extractAuthorityInfo(caCert));
        assertTrue(MerkleTreeCertificateValidator.validateCertificate(cert, params));
        assertArrayEquals(ca.id().binary(), MTCCertificationAuthorityCertificate.extractCaId(caCert));

        byte[] der = cert.getEncoded();
        der[indexOf(der, "interop.example.test".getBytes())] = 'x';
        boolean accepted;
        try {
            accepted = MerkleTreeCertificateValidator.validateCertificate(new X509CertificateHolder(der), params);
        } catch (Exception e) {
            accepted = false;
        }
        assertFalse(accepted);
    }

    private static MtcProof proofOf(X509CertificateHolder cert) throws Exception {
        return MtcProof.decode(cert.getSignature());
    }

    private static X509CertificateHolder withProof(X509CertificateHolder cert, MtcProof proof) {
        Certificate c = cert.toASN1Structure();
        return new X509CertificateHolder(Certificate.getInstance(new DERSequence(
                new ASN1Encodable[] {c.getTBSCertificate(), c.getSignatureAlgorithm(), new DERBitString(proof.encode())})));
    }

    private static X509CertificateHolder swapKey(X509CertificateHolder cert) throws Exception {
        byte[] der = cert.getEncoded();
        byte[] key = cert.getSubjectPublicKeyInfo().getPublicKeyData().getBytes();
        der[indexOf(der, java.util.Arrays.copyOf(key, 16)) + 3] ^= 0x40;
        return new X509CertificateHolder(der);
    }

    private static int indexOf(byte[] haystack, byte[] needle) {
        outer:
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        throw new IllegalArgumentException("not found");
    }
}
