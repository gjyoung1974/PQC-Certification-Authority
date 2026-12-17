package com.goyoung.pki.x509;

import java.net.IDN;
import java.security.Provider;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;

import com.goyoung.pki.crypto.KeyAlg;

/**
 * Issuance rules for TLS server certificates, following the CA/Browser Forum TLS Baseline Requirements
 * where a signing tool can enforce them. Domain control validation is out of scope and must happen
 * before a request reaches this code.
 */
public final class TlsPolicy {
    private TlsPolicy() {
    }

    /** A vetted request: the subscriber key and the names to certify. */
    public record Request(SubjectPublicKeyInfo spki, KeyAlg keyAlg, List<GeneralName> names) {
        public GeneralNames generalNames() {
            return new GeneralNames(names.toArray(new GeneralName[0]));
        }
    }

    /**
     * Maximum subscriber certificate validity under BR 6.3.2 (ballot SC-081) on a given issuance date:
     * 398 days, then 200 from 2026-03-15, 100 from 2027-03-15, 47 from 2029-03-15.
     */
    public static int maxValidityDays(Instant issuance) {
        LocalDate d = issuance.atZone(ZoneOffset.UTC).toLocalDate();
        if (!d.isBefore(LocalDate.of(2029, 3, 15))) {
            return 47;
        }
        if (!d.isBefore(LocalDate.of(2027, 3, 15))) {
            return 100;
        }
        if (!d.isBefore(LocalDate.of(2026, 3, 15))) {
            return 200;
        }
        return 398;
    }

    /** Validity window for a leaf: slightly backdated start; the BR count the period inclusively, hence -1s. */
    public static Instant[] validity(Instant now, int requestedDays) {
        int days = Math.min(requestedDays, maxValidityDays(now));
        if (days < 1) {
            throw new IllegalArgumentException("Validity must be at least one day");
        }
        Instant notBefore = now.minus(Duration.ofMinutes(5)).truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
        return new Instant[] {notBefore, notBefore.plus(Duration.ofDays(days)).minusSeconds(1)};
    }

    /**
     * Checks proof of possession, key strength and requested names.
     *
     * @param allowed key types acceptable for the hierarchy the certificate will chain to
     */
    public static Request vet(PKCS10CertificationRequest csr, Set<KeyAlg> allowed, Provider provider) {
        SubjectPublicKeyInfo spki = csr.getSubjectPublicKeyInfo();
        KeyAlg alg = KeyAlg.of(spki).orElseThrow(() -> new PolicyException(
                "Unsupported subscriber key type " + spki.getAlgorithm().getAlgorithm()));
        if (!allowed.contains(alg)) {
            throw new PolicyException("Key type " + alg.label() + " is not allowed here; expected one of "
                    + allowed.stream().map(KeyAlg::label).toList());
        }
        try {
            if (!csr.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider(provider).build(spki))) {
                throw new PolicyException("CSR signature is invalid (no proof of possession)");
            }
        } catch (PolicyException e) {
            throw e;
        } catch (Exception e) {
            throw new PolicyException("CSR signature could not be verified: " + e.getMessage());
        }
        return new Request(spki, alg, names(csr));
    }

    private static List<GeneralName> names(PKCS10CertificationRequest csr) {
        Extensions requested = csr.getRequestedExtensions();
        GeneralNames san = requested == null ? null : GeneralNames.fromExtensions(requested, Extension.subjectAlternativeName);
        if (san == null || san.getNames().length == 0) {
            throw new PolicyException("CSR has no subjectAltName; TLS certificates are issued for SAN entries only");
        }
        List<GeneralName> out = new ArrayList<>();
        for (GeneralName n : san.getNames()) {
            switch (n.getTagNo()) {
                case GeneralName.dNSName -> out.add(new GeneralName(GeneralName.dNSName, checkDnsName(n.getName().toString())));
                case GeneralName.iPAddress -> {
                    int len = DEROctetString.getInstance(n.getName()).getOctets().length;
                    if (len != 4 && len != 16) {
                        throw new PolicyException("Malformed iPAddress SAN");
                    }
                    out.add(n);
                }
                default -> throw new PolicyException("Only dNSName and iPAddress SANs are permitted in TLS certificates");
            }
        }
        return out;
    }

    /** BR 7.1.4.2.1: P-labels/LDH labels only, wildcard only as the entire left-most label. */
    static String checkDnsName(String raw) {
        String name = raw.toLowerCase(Locale.ROOT);
        if (name.isEmpty() || name.length() > 253 || name.endsWith(".")) {
            throw new PolicyException("Invalid DNS name: " + raw);
        }
        String rest = name.startsWith("*.") ? name.substring(2) : name;
        String[] labels = rest.split("\\.", -1);
        if (labels.length < 2) {
            throw new PolicyException("DNS name must be fully qualified: " + raw);
        }
        for (String l : labels) {
            if (!l.matches("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")) {
                throw new PolicyException("Invalid DNS label '" + l + "' in " + raw);
            }
            if (l.startsWith("xn--")) {
                try {
                    IDN.toUnicode(l, IDN.USE_STD3_ASCII_RULES);
                } catch (IllegalArgumentException e) {
                    throw new PolicyException("Invalid IDN label in " + raw);
                }
            }
        }
        if (labels[labels.length - 1].matches("[0-9]+")) {
            throw new PolicyException("DNS name looks like an IP address: " + raw);
        }
        return name;
    }

    public static boolean isCsrAttributePresent(PKCS10CertificationRequest csr) {
        return csr.getAttributes(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest).length > 0;
    }

    /** A request was rejected by issuance policy. */
    public static final class PolicyException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        public PolicyException(String message) {
            super(message);
        }
    }
}
