package com.goyoung.pki.cli;

import java.io.Console;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.ExtensionsGenerator;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;

import com.goyoung.pki.Config;
import com.goyoung.pki.Pki;
import com.goyoung.pki.Pki.Chain;
import com.goyoung.pki.crypto.KeyAlg;
import com.goyoung.pki.crypto.PemIo;
import com.goyoung.pki.mtc.Landmarks;
import com.goyoung.pki.mtc.MtcCa;
import com.goyoung.pki.mtc.MtcVerifier;
import com.goyoung.pki.x509.TlsPolicy;
import com.goyoung.pki.x509.X509Ca;

/** Command-line front end. Run with no arguments for usage. */
public final class Main {
    private static final String USAGE = """
            Usage: pqc-ca [--home DIR] <command> [options]

              init                                   Create the PQ, classical and Merkle Tree CAs
              status                                 Show CAs, algorithms and log state
              genreq  --alg ALG --dns a.example,b.example [--ip 192.0.2.1] --out PREFIX
                                                     Generate a subscriber key + CSR (ALG: ML-DSA-44/65/87, EC-P256, EC-P384)
              issue   --chain pq|classical|mtc --csr FILE [--days N] [--out FILE]
                                                     Issue a TLS server certificate (mtc: submit + checkpoint)
              mtc-submit --csr FILE [--days N]       Append to the issuance log without checkpointing (batching)
              mtc-checkpoint                         Cosign the log and emit certificates for pending entries
              mtc-landmark                           Allocate a landmark and publish trusted subtrees
              mtc-landmark-cert --index N [--out FILE]
                                                     Build the signature-less landmark-relative certificate
              revoke  --chain pq|classical|mtc --serial HEX [--reason N]
              crl                                    Re-sign all CRLs
              verify  --cert FILE                    Verify a certificate (file may include its chain)

            Private keys are encrypted with the passphrase in $PKI_PASSPHRASE (or prompted for).
            --home defaults to $PKI_HOME, else ./pki-data.
            """;

    private Main() {
    }

    public static void main(String[] argv) {
        try {
            System.exit(run(argv));
        } catch (TlsPolicy.PolicyException e) {
            System.err.println("Rejected by issuance policy: " + e.getMessage());
            System.exit(2);
        } catch (MtcVerifier.VerificationException | java.security.GeneralSecurityException e) {
            System.err.println("VERIFICATION FAILED: " + e.getMessage());
            System.exit(3);
        } catch (Exception e) {
            System.err.println("Error: " + e.getMessage());
            System.exit(1);
        }
    }

    static int run(String[] argv) throws Exception {
        List<String> positional = new ArrayList<>();
        Map<String, String> opt = new HashMap<>();
        for (int i = 0; i < argv.length; i++) {
            if (argv[i].startsWith("--")) {
                if (i + 1 >= argv.length) {
                    throw new IllegalArgumentException("Option " + argv[i] + " needs a value");
                }
                opt.put(argv[i].substring(2), argv[++i]);
            } else {
                positional.add(argv[i]);
            }
        }
        if (positional.size() != 1) {
            System.out.print(USAGE);
            return positional.isEmpty() ? 0 : 1;
        }
        String envHome = System.getenv("PKI_HOME");
        Path home = Path.of(opt.getOrDefault("home", envHome != null ? envHome : "pki-data"));
        Files.createDirectories(home);
        Pki pki = new Pki(new Config(home));
        Config cfg = pki.config();

        switch (positional.get(0)) {
            case "init" -> {
                pki.init(passphrase(true));
                System.out.println("Initialised PKI in " + home.toAbsolutePath());
                status(pki);
            }
            case "status" -> status(pki);
            case "genreq" -> genreq(pki, opt);
            case "issue" -> {
                Chain chain = chain(opt);
                PKCS10CertificationRequest csr = PemIo.readCsr(Path.of(need(opt, "csr")));
                TlsPolicy.Request req = TlsPolicy.vet(csr, Pki.allowedSubscriberKeys(chain), pki.provider());
                if (chain == Chain.MTC) {
                    MtcCa ca = pki.mtc(passphrase(false));
                    long index = ca.submit(req, days(opt, cfg, "mtc.leaf.validity.days"));
                    X509CertificateHolder cert = ca.checkpoint().stream()
                            .filter(c -> MtcCa.indexOf(c.getSerialNumber()) == index).findFirst().orElseThrow();
                    Path out = out(opt, pki.dir(chain).resolve("issued").resolve(index + ".pem"), cert);
                    System.out.println("Issued Merkle Tree Certificate, log index " + index + " (" + cert.getEncoded().length
                            + " bytes DER, no intermediates): " + out);
                } else {
                    X509Ca ca = pki.issuing(chain, passphrase(false));
                    X509CertificateHolder cert = ca.issueTlsServer(req, days(opt, cfg, "leaf.validity.days"));
                    List<X509CertificateHolder> full = new ArrayList<>(List.of(cert));
                    full.addAll(ca.chain());
                    Path out = Path.of(opt.getOrDefault("out", "cert-" + cert.getSerialNumber().toString(16) + ".pem"));
                    PemIo.writeChain(out, full);
                    System.out.println("Issued serial " + cert.getSerialNumber().toString(16) + " valid until "
                            + cert.getNotAfter().toInstant() + ": " + out + " (leaf + chain)");
                }
            }
            case "mtc-submit" -> {
                TlsPolicy.Request req = TlsPolicy.vet(PemIo.readCsr(Path.of(need(opt, "csr"))),
                        Pki.allowedSubscriberKeys(Chain.MTC), pki.provider());
                long index = pki.mtc(passphrase(false)).submit(req, days(opt, cfg, "mtc.leaf.validity.days"));
                System.out.println("Logged as entry " + index + "; run mtc-checkpoint to obtain the certificate");
            }
            case "mtc-checkpoint" -> {
                MtcCa ca = pki.mtc(passphrase(false));
                List<X509CertificateHolder> issued = ca.checkpoint();
                System.out.println("Checkpoint at tree size " + ca.checkpointSize() + ": " + issued.size()
                        + " certificate(s) written to " + pki.dir(Chain.MTC).resolve("issued"));
            }
            case "mtc-landmark" -> {
                Landmarks.Landmark l = pki.mtc(passphrase(false)).allocateLandmark();
                System.out.println("Allocated landmark " + l.number() + " at tree size " + l.treeSize()
                        + "; trusted subtrees published to " + pki.dir(Chain.MTC).resolve("trusted-subtrees.txt"));
            }
            case "mtc-landmark-cert" -> {
                long index = Long.parseLong(need(opt, "index"));
                X509CertificateHolder cert = pki.mtc(passphrase(false)).landmarkCertificate(index);
                if (cert == null) {
                    System.err.println("No landmark covers entry " + index + " yet; run mtc-landmark first");
                    return 1;
                }
                Path out = out(opt, pki.dir(Chain.MTC).resolve("issued").resolve(index + ".landmark.pem"), cert);
                System.out.println("Landmark-relative certificate (" + cert.getEncoded().length + " bytes DER): " + out);
            }
            case "revoke" -> {
                Chain chain = chain(opt);
                BigInteger serial = new BigInteger(need(opt, "serial"), 16);
                int reason = Integer.parseInt(opt.getOrDefault("reason", "0"));
                char[] pw = passphrase(false);
                if (chain == Chain.MTC) {
                    MtcCa ca = pki.mtc(pw);
                    ca.revoke(serial, reason);
                    ca.generateCrl(cfg.getInt("issuing.crl.days"));
                } else {
                    X509Ca ca = pki.issuing(chain, pw);
                    ca.revoke(serial, reason);
                    ca.generateCrl(cfg.getInt("issuing.crl.days"));
                }
                System.out.println("Revoked " + serial.toString(16) + " and re-issued the CRL");
            }
            case "crl" -> {
                char[] pw = passphrase(false);
                for (Chain c : List.of(Chain.PQ, Chain.CLASSICAL)) {
                    pki.root(c, pw).generateCrl(cfg.getInt("root.crl.days"));
                    pki.issuing(c, pw).generateCrl(cfg.getInt("issuing.crl.days"));
                }
                pki.mtc(pw).generateCrl(cfg.getInt("issuing.crl.days"));
                System.out.println("CRLs re-signed");
            }
            case "verify" -> verify(pki, Path.of(need(opt, "cert")));
            default -> {
                System.out.print(USAGE);
                return 1;
            }
        }
        return 0;
    }

    private static void status(Pki pki) throws IOException {
        for (Chain c : List.of(Chain.PQ, Chain.CLASSICAL)) {
            for (String level : List.of("root", "issuing")) {
                Path f = pki.dir(c).resolve(level).resolve("ca.crt.pem");
                if (Files.exists(f)) {
                    X509CertificateHolder cert = PemIo.readCert(f);
                    System.out.printf("%-10s %-8s %-10s %s (until %s)%n", c.dirName(), level,
                            KeyAlg.of(cert.getSubjectPublicKeyInfo()).map(KeyAlg::label).orElse("?"),
                            cert.getSubject(), cert.getNotAfter().toInstant());
                }
            }
        }
        Path m = pki.dir(Chain.MTC).resolve("ca.crt.pem");
        if (Files.exists(m)) {
            X509CertificateHolder cert = PemIo.readCert(m);
            System.out.printf("%-10s %-8s %-10s trust anchor ID %s%n", "mtc", "ca",
                    KeyAlg.of(cert.getSubjectPublicKeyInfo()).map(KeyAlg::label).orElse("?"),
                    com.goyoung.pki.mtc.TrustAnchorId.fromName(cert.getSubject()));
        }
    }

    private static void genreq(Pki pki, Map<String, String> opt) throws Exception {
        KeyAlg alg = KeyAlg.parse(need(opt, "alg"));
        List<GeneralName> names = new ArrayList<>();
        for (String d : opt.getOrDefault("dns", "").split(",")) {
            if (!d.isBlank()) {
                names.add(new GeneralName(GeneralName.dNSName, d.trim()));
            }
        }
        for (String ip : opt.getOrDefault("ip", "").split(",")) {
            if (!ip.isBlank()) {
                names.add(new GeneralName(GeneralName.iPAddress,
                        new DEROctetString(java.net.InetAddress.getByName(ip.trim()).getAddress())));
            }
        }
        if (names.isEmpty()) {
            throw new IllegalArgumentException("genreq needs --dns and/or --ip");
        }
        KeyPair kp = alg.generate(pki.provider());
        ExtensionsGenerator g = new ExtensionsGenerator();
        g.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(names.toArray(new GeneralName[0])));
        PKCS10CertificationRequest csr = new JcaPKCS10CertificationRequestBuilder(new X500Name(new RDN[0]), kp.getPublic())
                .addAttribute(org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers.pkcs_9_at_extensionRequest, g.generate())
                .build(new JcaContentSignerBuilder(alg.signatureAlg()).setProvider(pki.provider()).build(kp.getPrivate()));
        String prefix = need(opt, "out");
        PemIo.writePrivateKey(Path.of(prefix + ".key.pem"), kp.getPrivate(), passphrase(false), pki.provider());
        PemIo.write(Path.of(prefix + ".csr.pem"), "CERTIFICATE REQUEST", csr.getEncoded());
        System.out.println("Wrote " + prefix + ".key.pem (encrypted) and " + prefix + ".csr.pem");
    }

    private static void verify(Pki pki, Path file) throws Exception {
        List<X509CertificateHolder> certs = PemIo.readCerts(file);
        if (certs.isEmpty()) {
            throw new IOException("No certificate in " + file);
        }
        X509CertificateHolder leaf = certs.get(0);
        if (MtcCa.ID_ALG_MTC_PROOF.equals(leaf.getSignatureAlgorithm().getAlgorithm())) {
            MtcVerifier.Result r = pki.mtcVerifier().verify(leaf, Instant.now());
            System.out.println("OK: Merkle Tree Certificate, log " + r.logNumber() + " entry " + r.index()
                    + ", subtree [" + r.subtree().start() + ", " + r.subtree().end() + "), authenticated by "
                    + (r.viaTrustedSubtree() ? "a trusted landmark subtree (no signatures needed)"
                            : "cosigners " + r.cosigners()));
            return;
        }
        for (Chain c : List.of(Chain.PQ, Chain.CLASSICAL)) {
            Path chainFile = pki.dir(c).resolve("issuing").resolve("chain.pem");
            if (!Files.exists(chainFile)) {
                continue;
            }
            List<X509CertificateHolder> chain = PemIo.readCerts(chainFile);
            if (chain.get(0).getSubject().equals(leaf.getIssuer())) {
                List<X509CertificateHolder> full = new ArrayList<>(List.of(leaf));
                full.addAll(chain);
                pki.verifyChain(full, Instant.now());
                System.out.println("OK: chains to " + chain.get(chain.size() - 1).getSubject() + " ("
                        + c.dirName() + " hierarchy)");
                return;
            }
        }
        throw new java.security.GeneralSecurityException("Issuer is not one of this PKI's CAs: " + leaf.getIssuer());
    }

    private static Path out(Map<String, String> opt, Path dflt, X509CertificateHolder cert) throws IOException {
        if (opt.containsKey("out")) {
            Path p = Path.of(opt.get("out"));
            PemIo.writeCert(p, cert);
            return p;
        }
        return dflt;
    }

    private static Chain chain(Map<String, String> opt) {
        return Chain.valueOf(need(opt, "chain").toUpperCase(Locale.ROOT));
    }

    private static int days(Map<String, String> opt, Config cfg, String key) {
        return opt.containsKey("days") ? Integer.parseInt(opt.get("days")) : cfg.getInt(key);
    }

    private static String need(Map<String, String> opt, String key) {
        String v = opt.get(key);
        if (v == null) {
            throw new IllegalArgumentException("Missing --" + key);
        }
        return v;
    }

    private static char[] passphrase(boolean confirm) {
        String env = System.getenv("PKI_PASSPHRASE");
        char[] pw;
        if (env != null && !env.isEmpty()) {
            pw = env.toCharArray();
        } else {
            Console console = System.console();
            if (console == null) {
                throw new IllegalStateException("Set PKI_PASSPHRASE (no terminal available to prompt for the key passphrase)");
            }
            pw = console.readPassword("Key passphrase: ");
            if (confirm && !java.util.Arrays.equals(pw, console.readPassword("Repeat passphrase: "))) {
                throw new IllegalStateException("Passphrases do not match");
            }
        }
        if (pw == null || pw.length < 12) {
            throw new IllegalStateException("Passphrase must be at least 12 characters");
        }
        return pw;
    }
}
