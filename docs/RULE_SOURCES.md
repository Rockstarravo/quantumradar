# Rule sources

Every citation in the built-in rules (`internal/knowledge/baseline.json`) is listed here, with what it supports. A test (`TestEveryCitationIsListed`) fails when the rules cite a page that is missing from this list.

The original NIST sources were read on NIST's own site (csrc.nist.gov and nvlpubs.nist.gov) on 2026-12-13. The quotes are copied from the publications. A rating is only added or changed with a quote from its source, checked the same way.

## Judgements: what is vulnerable, deprecated or disallowed

| Source | Supports | Quote |
| --- | --- | --- |
| [NIST IR 8547, Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final) (final, October 2026) | RSA, ECDSA, EdDSA, DH, ECDH and X25519 are quantum-vulnerable; AES at every size and SHA-256 and up need no transition | Table 2: ECDSA, EdDSA and RSA are *"Deprecated after 2030, Disallowed after 2035"*; the same applies to DH and MQV. Sec. 4.1.3: *"all NIST-approved symmetric primitives that provide at least 128 bits of classical security are believed to meet the requirements of at least Category 1 security"*. Table 6 lists AES-128, AES-192 and AES-256. |
| [SP 800-131A Rev. 2, Transitioning the Use of Cryptographic Algorithms and Key Lengths](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final) | Keys under 112 bits of security (RSA, DSA and DH under 2048 bits, EC under 224 bits) are too weak today; SHA-1 and three-key TDEA (3DES) are deprecated or disallowed; its list of approved ciphers excludes RC2 and RC4 | *"Private-key lengths providing less than 112 bits of security shall not be used to generate digital signatures."* Three-key TDEA encryption: *"Deprecated through 2023, Disallowed after 2023"*. *"The use of SHA-1 for digital signature generation is disallowed (except where specifically allowed …)"*. |
| [SP 800-131A Rev. 3, Transitioning the Use of Cryptographic Algorithms and Key Lengths](https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd) (initial public draft, October 2024) | SHA-224, SHA-512/224 and SHA3-224 are deprecated through 2030 and disallowed after; P-224 is acceptable through 2030 | *"SHA-1, SHA-224, SHA-512/224, and SHA3-224: Deprecated through 2030, Disallowed after 2030"*. P-224: *"acceptable through December 31, 2030 … After December 31, 2030, the use of these curves is deprecated."* This is a draft; the citation moves to the final version when NIST publishes it. |
| [FIPS 186-5, Digital Signature Standard](https://csrc.nist.gov/pubs/fips/186-5/final) | DSA is no longer approved for new signatures, at any size | *"This standard no longer approves the DSA for digital signature generation. However, the DSA may be used to verify signatures generated prior to the implementation date of this standard."* |
| [SP 800-52 Rev. 2, Guidelines for TLS Implementations](https://csrc.nist.gov/pubs/sp/800/52/r2/final) | TLS 1.0 and 1.1 are deprecated; TLS 1.2 and 1.3 are the versions to use; MD5 is not NIST-approved | *"Servers that support government-only applications shall be configured to use TLS 1.2 and should be configured to use TLS 1.3 as well. These servers should not be configured to use TLS 1.1 and shall not use TLS 1.0"*. *"MD5 is not a NIST-approved algorithm"*. |
| [FIPS 46-3, Data Encryption Standard](https://csrc.nist.gov/pubs/fips/46-3/final) | DES is withdrawn | The publication's status on its page is *"Withdrawn"*. |

## Standards: what to move to

These define the algorithms the rules recommend or rate resistant. Each title was checked on its page.

| Source | Defines |
| --- | --- |
| [FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final) | ML-KEM, the replacement for RSA key transport, DH, ECDH and X25519 |
| [FIPS 204, Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final) | ML-DSA, the replacement for RSA, DSA, ECDSA and EdDSA signatures |
| [FIPS 205, Stateless Hash-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/205/final) | SLH-DSA, the conservative alternative to ML-DSA |
| [SP 800-208, Recommendation for Stateful Hash-Based Signature Schemes](https://csrc.nist.gov/pubs/sp/800/208/final) | LMS and XMSS |
| [FIPS 197, Advanced Encryption Standard](https://csrc.nist.gov/pubs/fips/197/final) | AES |
| [FIPS 180-4, Secure Hash Standard](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) | SHA-1 and the SHA-2 family |
| [FIPS 202, SHA-3 Standard](https://csrc.nist.gov/pubs/fips/202/final) | SHA-3 |

<!-- generated from internal/knowledge/baseline.json -->
## Source ratings

### dsa-2048-and-up · NIST · deprecated

[FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final), Digital Signature Standard

> This standard no longer approves the DSA for digital signature generation. However, the DSA may be used to verify signatures generated prior to the implementation date of this standard.

### dsa-size-unknown · NIST · deprecated

[FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final), Digital Signature Standard

> This standard no longer approves the DSA for digital signature generation. However, the DSA may be used to verify signatures generated prior to the implementation date of this standard.

### chacha20-poly1305 · IETF · acceptable

[RFC 8439](https://www.rfc-editor.org/rfc/rfc8439.html), Sec. 4

> The ChaCha20 cipher is designed to provide 256-bit security.

### chacha20 · IETF · acceptable

[RFC 8439](https://www.rfc-editor.org/rfc/rfc8439.html), Sec. 4

> The ChaCha20 cipher is designed to provide 256-bit security.

### rc4 · IETF · broken

[RFC 8758](https://www.rfc-editor.org/rfc/rfc8758.html), Sec. 2

> Arcfour (and RC4) has known weaknesses [RFC7465] [RFC8429] and MUST NOT be used.

### tlsv1-2 · NIST · acceptable

[SP 800-52 Rev. 2](https://csrc.nist.gov/pubs/sp/800/52/r2/final), Sec. 3.1

> Servers that support government-only applications shall be configured to use TLS 1.2 and should be configured to use TLS 1.3 as well.

### tlsv1-3 · NIST · acceptable

[SP 800-52 Rev. 2](https://csrc.nist.gov/pubs/sp/800/52/r2/final), Sec. 3.1

> Servers that support government-only applications shall be configured to use TLS 1.2 and should be configured to use TLS 1.3 as well.
