# Modernization notes

Why this repository looks the way it does: what was replaced in December 2026, which standards and
root-program plans drove each decision, how the result was verified, and what is still missing.
For day-to-day usage see the [README](../README.md).

## What was replaced

The original project (2019, now in `legacy/`) was seven standalone `main()` classes on
BouncyCastle 1.40:

| Legacy class | Replaced by |
|---|---|
| `SignRoot`, `SignSubCA` | `pqc-ca init` |
| `SignEECert` (CA-generated subscriber key) | `pqc-ca genreq` + `pqc-ca issue` |
| `Sign_EECertPKCS10`, `Sign_EECertPKCS102`, `Sign_SubCA_Cert_PKCS10` | `pqc-ca issue --csr` |
| `SignRootCRL` | `pqc-ca crl`, `pqc-ca revoke` |

Problems in the legacy code that the rewrite fixes:

| Legacy behaviour | Now |
|---|---|
| RSA-2048/4096 with SHA-256 only | ML-DSA (FIPS 204) and ECDSA P-384 |
| Serial numbers from `java.util.Random`, or hard-coded `2` and `5` | 159 bits from `SecureRandom` |
| Private keys written as unencrypted DER | PBES2-encrypted PKCS#8 only, mode `0600` |
| 15-year and 15-month leaf certificates | Clamped to the CA/B Forum schedule |
| Issuer names hard-coded, not taken from the CA certificate | Always the signing CA's subject |
| CSR contents copied without checking the signature | Proof of possession and name checks on every CSR |
| SANs hard-coded in source | Taken from the CSR |
| CRL `nextUpdate` computed with `setYear(getDate() + 183)` (a bug) | Configurable days, monotonic CRL number |
| Deprecated `X509V3CertificateGenerator` API | Current BouncyCastle 1.87 builders |

## Standards implemented

| Standard | Where | Notes |
|---|---|---|
| FIPS 204 (ML-DSA) | `crypto/KeyAlg` | Pure ML-DSA, empty context. ML-DSA-44/65/87. |
| RFC 9881 (ML-DSA in X.509) | `x509/X509Ca` | Absent AlgorithmIdentifier parameters; no HashML-DSA. |
| CA/B Forum TLS Baseline Requirements | `x509/TlsPolicy`, `x509/X509Ca` | See README, "What it enforces". |
| `draft-ietf-plants-merkle-tree-certs-09` | `mtc/` | Sections 4 to 7: subtrees, logs, cosigners, certificates, relying party. |
| `draft-ietf-tls-trust-anchor-ids-08` | `mtc/TrustAnchorId` | ID encodings and the distinguished-name form only. |
| RFC 9925 (unsigned certificates) | `mtc/MtcCa` | Representation of the Merkle Tree CA. |
| RFC 9162 section 2.1 (Merkle trees) | `mtc/Merkle` | Tree hash, inclusion and consistency proofs. |
| RFC 7093 (key identifiers) | `crypto/Crypto` | SHA-256 based, so SHA-1 is not used anywhere. |

A note on "FIPS 200": that standard sets general minimum security requirements for federal systems
and says nothing about post-quantum algorithms. The PQC standards are FIPS 203 (ML-KEM), FIPS 204
(ML-DSA) and FIPS 205 (SLH-DSA). A CA signs, so FIPS 204 is the one implemented here. ML-KEM is
negotiated by the TLS server and client and never involves the CA. SLH-DSA is not implemented.

## Root-program roadmap this was built against

The table below is the roadmap supplied when the work was commissioned. **It was taken as
requirements and has not been independently verified**; check each program's current policy before
depending on a date or parameter.

| Program | Stated plan | How this CA addresses it |
|---|---|---|
| Chrome | Quantum-resistant root program built on Merkle Tree Certificates; MTC connections backed by a traditional X.509 certificate during the feasibility phase; public MTC bootstrapping Q1 2027; PQ root store Q3 2027 | `mtc` hierarchy, plus `pq`/`classical` chains for the same key as the fallback |
| Chrome, Microsoft | Trust removed for ECDSA P-256 CA keys on 2027-03-15 | `classical` root and issuing CA use P-384. P-256 remains allowed for subscriber keys. |
| Apple | MTCs for TLS, three cosignatures per tree head: operator ML-DSA, operator ECDSA, mirror ML-DSA | `MtcCa` signs every checkpoint and subtree with exactly those three cosigners; `Pki.mtcVerifier()` requires all three |
| Mozilla | Endorses MTCs; Firefox already accepts pure ML-DSA chains for private PKIs | `pq` hierarchy |
| Microsoft | Pilots for pure ML-DSA roots | `pq` hierarchy (ML-DSA-87 root) |

S/MIME composite certificates (Apple's stated plan for email) are out of scope: this CA issues TLS
server certificates only.

## Design decisions

* **Three parallel hierarchies, not one hybrid.** No root program in the roadmap asks for composite
  or hybrid X.509 for TLS, so a server holds separate certificates and selects per client.
* **ML-DSA-87 root, ML-DSA-65 issuing CA and cosigners.** A root is long-lived and rarely sent on
  the wire, so it takes the largest parameter set. All are configurable (`pq.*.alg`, `mtc.*.alg`).
  If a root program mandates ML-DSA-44 cosigners (the C2SP `tlog-cosignature` format is built around
  it), change `mtc.ca.alg` before `init`.
* **Own MTC implementation instead of BouncyCastle's `org.bouncycastle.cert.plants`.** BouncyCastle
  1.87 predates draft -09 and that package is absent from the FIPS distribution. BouncyCastle's
  validator is used in the tests as an independent cross-check instead.
* **The ECDSA cosigner has its own trust anchor ID.** The draft allows one CA cosigner whose ID
  equals the CA ID; that is the ML-DSA key. The ECDSA key is a second cosigner run by the same
  operator (`mtc.ecdsa.id`).
* **The MTC cosigner key never signs a TBSCertificate.** It signs subtrees and the MTC CRL only, as
  section 5.4 of the draft requires. The directly-signing CAs use separate keys.
* **Empty subject, critical SAN.** The Baseline Requirements discourage the common name, and it
  saves bytes in the log.
* **MTC lifetime capped at `mtc.leaf.validity.days` (7).** Landmark expiry is derived from the
  maximum lifetime, so requests for longer are shortened. At 7 days or less the certificate is
  short-lived under the BRs and carries no CRL distribution point.
* **One pluggable JCA provider (`provider.class`).** Nothing calls BouncyCastle's lightweight crypto
  API directly, so a validated module can replace it without code changes.
* **Encrypted PEM files, not a keystore.** Portable, and OpenSSL can read them. This is a lab
  convenience, not a substitute for an HSM.

## Verification performed

| Check | Result |
|---|---|
| MTC draft Appendix C.1.1 to C.1.4 accumulated vectors (subtree hashes, inclusion proofs, consistency proofs, covering subtrees), trees up to 130 leaves | All four hashes match |
| Appendix C.2 large-tree validity and covering-subtree vectors | Pass |
| Trust anchor ID example encodings from the trust-anchor-ids draft | Match |
| BouncyCastle 1.87 `MerkleTreeCertificateValidator` on certificates issued here, three cosignatures required | Accepts valid, rejects tampered |
| `openssl verify -x509_strict` (OpenSSL 4.1) on `pq` and `classical` chains | OK |
| OpenSSL verification of CRLs, CSRs, and decryption of the encrypted keys | OK |
| Tamper tests: altered SAN, substituted subject key, missing cosignature, corrupted cosignature, expired certificate, wrong passphrase, forged CSR signature | All rejected |

`mvn test` reruns everything except the OpenSSL checks, which were run by hand.

## Known gaps

Ordered roughly by how much each matters for moving beyond a lab.

1. **No FIPS 140-3 validated cryptography.** General-purpose BouncyCastle 1.87 is used. The
   validated distribution on Maven Central (`bc-fips` 2.1.3) contains no ML-DSA. Revisit when a
   validated module with ML-DSA is available, then set `provider.class`.
2. **Keys are files.** CA and cosigner keys need FIPS 140-3 Level 3 hardware in production.
3. **No domain control validation, no ACME.** The CABF DV policy OID is asserted by default
   (`policy.oid`) while names are taken from the CSR on trust.
4. **The mirror is local.** `mtc/LocalMirror` checks consistency proofs like a real cosigner, but it
   shares an operator and a disk with the CA. Real transparency needs an independent mirror speaking
   C2SP `tlog-mirror` or `tlog-witness`.
5. **The log is not published.** No `tlog-tiles` endpoint, so monitors cannot read it. The
   checkpoint is written to `log-1/checkpoint.properties`, not the C2SP signed-note format.
6. **Relying-party shortcuts.** `pqc-ca verify` reads `trusted-subtrees.txt` straight from the CA
   and does not check landmark subtrees against cosigned checkpoints (draft section 7.4), and it
   does not consult CRLs.
7. **In-memory tree.** `IssuanceLog` recomputes hashes from all leaves; fine for thousands of
   entries, not millions.
8. **Single log.** Log number 1 only; no rollover to a new log after a failure (draft section
   12.2.1), and old landmark-relative certificates are not rebuilt automatically.
9. **No TLS integration.** Nothing here negotiates trust anchor IDs or selects between standalone
   and landmark-relative certificates in a handshake (draft section 8).
10. **No Certificate Transparency SCTs** on the classical chain, no certificate linting, no audit
    log, no role separation.
11. **Draft churn.** MTC and trust anchor IDs are Internet-Drafts; OIDs and encodings may change.
    The revision implemented (-09) is named in the class comments of `mtc/Merkle` and `mtc/MtcCa`.

## Updating to a newer MTC draft

1. Diff the new revision against -09, concentrating on sections 4 to 7 and Appendix A (OIDs).
2. Update the Appendix C hashes in `MerkleTest` first; if they changed, the tree algorithms did.
3. Wire formats live in `MtcProof`, `LogEntry` and `Cosigner.message`; OIDs in `MtcCa` and
   `TrustAnchorId`.
4. Certificates issued under the old revision will not verify under a changed encoding. Start a new
   CA directory rather than migrating a log.
