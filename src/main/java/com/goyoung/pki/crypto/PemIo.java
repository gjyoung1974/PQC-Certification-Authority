package com.goyoung.pki.crypto;

import java.io.IOException;
import java.io.Reader;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.List;

import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.openssl.jcajce.JcaPKCS8Generator;
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8DecryptorProviderBuilder;
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8EncryptorBuilder;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.OutputEncryptor;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;
import org.bouncycastle.pkcs.PKCSException;
import org.bouncycastle.util.io.pem.PemObject;
import org.bouncycastle.util.io.pem.PemWriter;

/** PEM reading/writing. Private keys are only ever written as PBES2-encrypted PKCS#8 (PBKDF2-HMAC-SHA256 + AES-256-CBC). */
public final class PemIo {
    private static final int PBKDF2_ITERATIONS = 600_000;

    private PemIo() {
    }

    public static String pem(String type, byte[] der) {
        StringWriter sw = new StringWriter();
        try (PemWriter w = new PemWriter(sw)) {
            w.writeObject(new PemObject(type, der));
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        return sw.toString();
    }

    public static void write(Path file, String type, byte[] der) throws IOException {
        Files.createDirectories(file.toAbsolutePath().getParent());
        Files.writeString(file, pem(type, der));
    }

    public static void writeCert(Path file, X509CertificateHolder cert) throws IOException {
        write(file, "CERTIFICATE", cert.getEncoded());
    }

    public static void writeChain(Path file, List<X509CertificateHolder> chain) throws IOException {
        StringBuilder sb = new StringBuilder();
        for (X509CertificateHolder c : chain) {
            sb.append(pem("CERTIFICATE", c.getEncoded()));
        }
        Files.createDirectories(file.toAbsolutePath().getParent());
        Files.writeString(file, sb);
    }

    public static void writePrivateKey(Path file, PrivateKey key, char[] password, Provider provider)
            throws IOException {
        if (password == null || password.length == 0) {
            throw new IllegalArgumentException("Refusing to write an unencrypted private key");
        }
        try {
            OutputEncryptor enc = new JceOpenSSLPKCS8EncryptorBuilder(JcaPKCS8Generator.AES_256_CBC)
                    .setProvider(provider)
                    .setPRF(JcaPKCS8Generator.PRF_HMACSHA256)
                    .setIterationCount(PBKDF2_ITERATIONS)
                    .setPassword(password)
                    .build();
            StringWriter sw = new StringWriter();
            try (PemWriter w = new PemWriter(sw)) {
                w.writeObject(new JcaPKCS8Generator(key, enc));
            }
            Files.createDirectories(file.toAbsolutePath().getParent());
            Files.writeString(file, sw.toString());
            try {
                Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
            } catch (UnsupportedOperationException ignored) {
                // non-POSIX filesystem
            }
        } catch (OperatorCreationException e) {
            throw new IOException(e);
        }
    }

    public static PrivateKey readPrivateKey(Path file, char[] password, Provider provider) throws IOException {
        Object o = readObject(file);
        if (!(o instanceof PKCS8EncryptedPrivateKeyInfo enc)) {
            throw new IOException(file + " is not an encrypted PKCS#8 private key");
        }
        try {
            PrivateKeyInfo info = enc.decryptPrivateKeyInfo(
                    new JceOpenSSLPKCS8DecryptorProviderBuilder().setProvider(provider).build(password));
            return new JcaPEMKeyConverter().setProvider(provider).getPrivateKey(info);
        } catch (PKCSException | OperatorCreationException e) {
            throw new IOException("Cannot decrypt " + file + " (wrong passphrase?)", e);
        }
    }

    public static void writePublicKey(Path file, PublicKey key) throws IOException {
        write(file, "PUBLIC KEY", key.getEncoded());
    }

    public static SubjectPublicKeyInfo readSpki(Path file) throws IOException {
        Object o = readObject(file);
        if (o instanceof SubjectPublicKeyInfo spki) {
            return spki;
        }
        throw new IOException(file + " is not a PEM public key");
    }

    public static PublicKey toPublicKey(SubjectPublicKeyInfo spki, Provider provider) throws GeneralSecurityException {
        try {
            return KeyFactory.getInstance(spki.getAlgorithm().getAlgorithm().getId(), provider)
                    .generatePublic(new X509EncodedKeySpec(spki.getEncoded()));
        } catch (IOException e) {
            throw new GeneralSecurityException(e);
        }
    }

    public static X509CertificateHolder readCert(Path file) throws IOException {
        List<X509CertificateHolder> all = readCerts(file);
        if (all.isEmpty()) {
            throw new IOException("No certificate in " + file);
        }
        return all.get(0);
    }

    public static List<X509CertificateHolder> readCerts(Path file) throws IOException {
        List<X509CertificateHolder> out = new ArrayList<>();
        try (Reader r = Files.newBufferedReader(file, StandardCharsets.US_ASCII); PEMParser p = new PEMParser(r)) {
            Object o;
            while ((o = p.readObject()) != null) {
                if (o instanceof X509CertificateHolder c) {
                    out.add(c);
                }
            }
        }
        return out;
    }

    /** Reads a PKCS#10 request in PEM or raw DER form. */
    public static PKCS10CertificationRequest readCsr(Path file) throws IOException {
        byte[] raw = Files.readAllBytes(file);
        if (raw.length > 0 && raw[0] == 0x30) {
            return new PKCS10CertificationRequest(raw);
        }
        Object o = readObject(file);
        if (o instanceof PKCS10CertificationRequest csr) {
            return csr;
        }
        throw new IOException(file + " is not a PKCS#10 certification request");
    }

    private static Object readObject(Path file) throws IOException {
        try (Reader r = Files.newBufferedReader(file, StandardCharsets.US_ASCII); PEMParser p = new PEMParser(r)) {
            Object o = p.readObject();
            if (o == null) {
                throw new IOException("No PEM object in " + file);
            }
            return o;
        }
    }
}
