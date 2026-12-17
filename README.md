# PQC Certification Authority

This is a lab CA for prototyping post-quantum TLS server certificates!      


It certifies the same server three ways, matching where the browser root programs are heading:

| Hierarchy | What it is | Keys | Use |
|---|---|---|---|
| `pq` | Directly-signed X.509, pure ML-DSA (FIPS 204, RFC 9881) | Root ML-DSA-87, issuing ML-DSA-65 | Private/enterprise TLS, PQ root pilots |
| `classical` | Directly-signed X.509, ECDSA | Root and issuing P-384 | Fallback for clients without PQ support |
| `mtc` | Merkle Tree Certificates (`draft-ietf-plants-merkle-tree-certs-09`) | ML-DSA-65 + ECDSA P-384 + mirror ML-DSA-65 cosigners | The public Web PKI direction |

Requires Java 21 and Maven. Built on BouncyCastle 1.87.

Background on the design, the standards and root-program plans behind it, how it was verified and
what is still missing: [docs/MODERNIZATION.md](docs/MODERNIZATION.md).

## Quick start

```sh
mvn package
alias pqc-ca='java -jar target/pqc-ca-1.0.0-SNAPSHOT.jar'
export PKI_PASSPHRASE='at least twelve characters'   # or omit to be prompted

pqc-ca init                                           # creates ./pki-data
pqc-ca genreq --alg ML-DSA-44 --dns www.example.test --out www   # www.key.pem + www.csr.pem

pqc-ca issue --chain pq        --csr www.csr.pem --out www-pq.pem     # leaf + chain
pqc-ca issue --chain mtc       --csr www.csr.pem --out www-mtc.pem    # standalone MTC, no intermediates
pqc-ca verify --cert www-mtc.pem

pqc-ca mtc-landmark                                   # publish trusted subtrees
pqc-ca mtc-landmark-cert --index 0 --out www-lm.pem   # same cert, zero signatures
```

Run `pqc-ca` with no arguments for all commands (`revoke`, `crl`, `mtc-submit`, `mtc-checkpoint`,
`status`). Defaults live in `src/main/resources/pki-defaults.properties`; override any of them in
`pki-data/pki.properties` **before** `init`.

The X.509 output verifies with OpenSSL 3.5+:
`openssl verify -x509_strict -CAfile pki-data/pq/root/ca.crt.pem -untrusted pki-data/pq/issuing/ca.crt.pem www-pq.pem`

## How Merkle Tree Certificates work here

The MTC CA never signs a certificate. `mtc-submit` appends a log entry (the TBSCertificate with the
public key replaced by its hash). `mtc-checkpoint` signs the one or two subtrees covering
everything new, and each certificate is its entry plus an inclusion proof into a signed subtree, so
one set of signatures serves the whole batch.

* **Standalone certificate** carries three cosignatures: CA ML-DSA (cosigner ID = CA ID), CA ECDSA,
  and a mirror's ML-DSA. About 8.3 kB with the defaults.
* **Landmark-relative certificate** proves inclusion in a subtree the relying party already holds
  (`trusted-subtrees.txt`) and carries no signatures. About 1.6 kB, versus about 12.2 kB for the
  equivalent ML-DSA X.509 leaf plus issuing CA certificate.

The CA itself is represented by an unsigned certificate (RFC 9925) named by its trust anchor ID.
Cosigner IDs default to the documentation PEN `32473`; set `mtc.*.id` to IDs under your own PEN.

## What it enforces

* **FIPS 204**: pure ML-DSA, empty context, absent AlgorithmIdentifier parameters; no HashML-DSA.
* **CA/B Forum TLS BRs**: validity clamped to the SC-081 schedule (200 days now, 100 from
  2027-03-15, 47 from 2029-03-15); 159-bit CSPRNG serials; `serverAuth`-only EKU; `digitalSignature`
  only; SAN-only naming with empty subject; DNS name syntax and wildcard placement; issuing CAs with
  `pathLen 0`; CRLs with monotonically increasing numbers; no OCSP; no SHA-1 anywhere (key
  identifiers use RFC 7093).
* **Proof of possession** on every CSR, and per-hierarchy subscriber key types.
* **Key handling**: private keys are only written as PBES2 PKCS#8 (PBKDF2-HMAC-SHA256, 600k
  iterations, AES-256), mode `0600`; an existing CA key is never overwritten.
* **MTC**: strict MTCProof parsing, serial bounds from the CA certificate, all-of cosigner policy,
  and a mirror that refuses to sign anything it cannot prove consistent with what it has seen.

## What it does not do

Read this before relying on it for anything beyond a lab.

* **Not a FIPS 140-3 validated module.** It uses general-purpose BouncyCastle. The validated
  BouncyCastle (`bc-fips` 2.1.3) does not yet include ML-DSA. All crypto goes through one JCA
  provider (`provider.class`), so a validated module or HSM provider can be substituted when one
  supports ML-DSA.
* **Keys are passphrase-encrypted files, not in an HSM.** A real CA needs FIPS 140-3 Level 3
  hardware for CA and cosigner keys.
* **No domain control validation and no ACME.** Certificates assert the CABF DV policy OID
  (`policy.oid`) but the tool trusts whatever names are in the CSR.
* **The mirror is a local stand-in.** Transparency only means something when the mirror is run by
  an independent operator (C2SP `tlog-mirror`/`tlog-witness`). The log is not served to monitors
  (no `tlog-tiles` endpoint), and `verify` takes trusted subtrees from the CA's own file.
* **No Certificate Transparency SCTs** on the classical chain, no linting, no audit logging.
* **MTC is an Internet-Draft.** Encodings and OIDs can change between revisions.

## Layout

```
src/main/java/com/goyoung/pki/
  crypto/   KeyAlg, provider bootstrap, encrypted PEM I/O
  x509/     X509Ca, TlsPolicy (BR rules, CSR vetting), Revocations (CRLs)
  mtc/      Merkle (tree + proofs), IssuanceLog, Cosigner, LocalMirror, Landmarks,
            MtcCa, MtcProof, MtcVerifier (relying party)
  cli/      Main
docs/       MODERNIZATION.md: rationale, standards mapping, verification, known gaps
legacy/     the original 2019 sources, not built
```

## Tests

`mvn test` runs the Appendix C test vectors from the MTC draft (subtree hashes, inclusion and
consistency proofs, covering subtrees), end-to-end issuance and tamper tests for all three
hierarchies, and a cross-check that BouncyCastle's own MTC validator accepts this CA's certificates.
