package com.goyoung.pki.crypto;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Security;
import java.math.BigInteger;

import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;

import com.goyoung.pki.Config;

/** Provider bootstrap and small hashing helpers. All crypto goes through one configurable JCA provider. */
public final class Crypto {
    private static final SecureRandom RANDOM = new SecureRandom();

    private Crypto() {
    }

    public static Provider provider(Config config) {
        String cls = config.get("provider.class");
        for (Provider p : Security.getProviders()) {
            if (p.getClass().getName().equals(cls)) {
                return p;
            }
        }
        try {
            Provider p = (Provider) Class.forName(cls).getDeclaredConstructor().newInstance();
            Security.addProvider(p);
            return p;
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("Cannot load JCA provider " + cls, e);
        }
    }

    public static byte[] sha256(Provider provider, byte[]... parts) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256", provider);
            for (byte[] p : parts) {
                md.update(p);
            }
            return md.digest();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Key identifier per RFC 7093 method 1: leftmost 160 bits of SHA-256 over the public key bits (no SHA-1). */
    public static byte[] keyIdentifier(Provider provider, SubjectPublicKeyInfo spki) {
        byte[] h = sha256(provider, spki.getPublicKeyData().getBytes());
        return java.util.Arrays.copyOf(h, 20);
    }

    /** Non-sequential serial with 159 bits of CSPRNG output (BR 7.1: at least 64), always positive, at most 20 octets. */
    public static BigInteger randomSerial() {
        BigInteger s;
        do {
            s = new BigInteger(159, RANDOM);
        } while (s.bitLength() < 65);
        return s;
    }
}
