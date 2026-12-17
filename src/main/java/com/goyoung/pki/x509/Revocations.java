package com.goyoung.pki.x509;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.PrivateKey;
import java.security.Provider;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;

import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import com.goyoung.pki.crypto.PemIo;

/**
 * Per-CA revocation state ({@code revoked.txt}, {@code crlnumber}) and CRL generation. Shared by the
 * X.509 CAs and the Merkle Tree CA, whose cosigner key may sign CRLs directly.
 */
public final class Revocations {
    private final Path dir;

    public Revocations(Path dir) {
        this.dir = dir;
    }

    public record Entry(BigInteger serial, Instant when, int reason) {
    }

    public void revoke(BigInteger serial, int reason) throws IOException {
        for (Entry e : entries()) {
            if (e.serial().equals(serial)) {
                throw new IllegalStateException("Serial " + serial.toString(16) + " is already revoked");
            }
        }
        String line = serial.toString(16) + " " + Instant.now().truncatedTo(ChronoUnit.SECONDS) + " " + reason + "\n";
        Files.writeString(dir.resolve("revoked.txt"), line, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
    }

    public List<Entry> entries() throws IOException {
        List<Entry> out = new ArrayList<>();
        Path f = dir.resolve("revoked.txt");
        if (Files.exists(f)) {
            for (String line : Files.readAllLines(f)) {
                if (line.isBlank()) {
                    continue;
                }
                String[] p = line.trim().split("\\s+");
                out.add(new Entry(new BigInteger(p[0], 16), Instant.parse(p[1]), Integer.parseInt(p[2])));
            }
        }
        return out;
    }

    /** Signs a full CRL and writes {@code crl.pem}. The CRL number increases monotonically across runs. */
    public X509CRLHolder generate(X500Name issuer, byte[] authorityKeyId, PrivateKey key, String signatureAlg,
            int validDays, Provider provider) throws IOException {
        Path numberFile = dir.resolve("crlnumber");
        BigInteger number = Files.exists(numberFile)
                ? new BigInteger(Files.readString(numberFile).trim()).add(BigInteger.ONE)
                : BigInteger.ONE;
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        X509v2CRLBuilder b = new X509v2CRLBuilder(issuer, Date.from(now));
        b.setNextUpdate(Date.from(now.plus(Duration.ofDays(validDays))));
        for (Entry e : entries()) {
            b.addCRLEntry(e.serial(), Date.from(e.when()), e.reason());
        }
        b.addExtension(Extension.authorityKeyIdentifier, false, new AuthorityKeyIdentifier(authorityKeyId));
        b.addExtension(Extension.cRLNumber, false, new ASN1Integer(number));
        try {
            X509CRLHolder crl = b.build(new JcaContentSignerBuilder(signatureAlg).setProvider(provider).build(key));
            PemIo.write(dir.resolve("crl.pem"), "X509 CRL", crl.getEncoded());
            Files.writeString(numberFile, number.toString());
            return crl;
        } catch (OperatorCreationException e) {
            throw new IOException(e);
        }
    }
}
