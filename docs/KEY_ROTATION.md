# Ed25519 Signing Key Storage and Rotation: Placement.pk OpenBadges 3.0

**Goal:** rotate keys with zero downtime, keep old certificates verifiable, and contain a stolen key fast.

**Assumption:** certificates are OpenBadges 3.0 credentials signed as VC-JWTs, with the key named by `kid` in the header.

## Scheduled versus compromise rotation

| | Scheduled rotation | Compromise rotation |
|---|---|---|
| Old public key | Stays in the JWKS | Removed from the JWKS |
| Old certificates | Keep verifying | Revoked and re-issued |
| Downtime for verifiers | None | Affected certificates fail until re-issued |
| Timing | Planned, published 7 days ahead | Immediate |

## 1. Multi-key JWKS design

`GET /.well-known/jwks.json` lists the current key, the next key (before activation) and every retired, uncompromised key.

```json
{
  "keys": [
    {"kty":"OKP","crv":"Ed25519","use":"sig","alg":"Ed25519","kid":"pp-ed25519-2026","x":"<public key>"},
    {"kty":"OKP","crv":"Ed25519","use":"sig","alg":"Ed25519","kid":"pp-ed25519-2027","x":"<public key>"}
  ]
}
```

- `kid` is unique and never reused.
- `alg` is `Ed25519` (RFC 9864 deprecates the older `EdDSA` name). Test target wallets; some may still expect `EdDSA`.
- Served over HTTPS with `Cache-Control: public, max-age=3600`.

### Key states

| State | Signs new certificates | Listed in JWKS |
|---|---|---|
| Next | No | Yes |
| Active (exactly one) | Yes | Yes |
| Retired | No | Yes, for as long as its certificates are valid |
| Compromised | No | No |

### Scheduled rotation (every 12 months)

| When | Step | Check before moving on |
|---|---|---|
| T-7 days | Create the new key in KMS and publish its public key | A test signature verifies using the public JWKS |
| T | Switch the signer's active `kid` | New certificates carry the new `kid` |
| T+1 hour | Disable signing with the old key; keep its public key | A sample of old certificates still verifies |
| Ongoing | Monitor verification failures by `kid` | Zero failures caused by rotation |

Rollback before the old key is disabled: point the signer back to it. Nothing is re-issued.

### Verifier rules

1. Accept only the allowed Ed25519 algorithm.
2. Look up `kid` only in Placement.pk's JWKS; ignore `jku` or `jwk` headers in the token.
3. On an unknown `kid`, refresh the JWKS once (rate limited), then reject.
4. Check revocation status.

## 2. Compromise containment

**Triggers:** key material found in a repository, log or backup; a KMS `Sign` call with no matching issuance record; a certificate that verifies but is not in the issuance ledger.

| Target time | Action |
|---|---|
| 0 to 15 min | Disable the key in KMS, stop issuance, open an incident |
| 15 to 30 min | Remove its `kid` from the JWKS, purge caches, publish a notice |
| 30 to 60 min | Activate a new KMS key and confirm the signer uses it |
| Within 24 hours | Forensics: preserve KMS and access logs, find the entry point, reconcile every signature with the ledger |
| Within 72 hours | Re-issue legitimate certificates from the ledger with the new `kid`; email holders |

- **Affected window:** from the earliest possible exposure to the moment the key is disabled. If the start cannot be proven, it is the key's whole active life. Forensics and holder notices start with this window.
- **What to revoke:** set the status bit for every certificate in the window. Because the whole `kid` is no longer trusted, re-issue all valid certificates it signed, including earlier ones.
- **Why remove the key:** a thief can backdate a forged certificate, so a date cutoff cannot separate real from fake.
- **Cost:** old certificates signed with that key stop verifying until re-issued. The zero-downtime guarantee applies to scheduled rotation, not to compromise.
- **Offline verifiers** may hold a cached key. The public notice must tell them to refresh.
- **The ledger** (certificate ID, holder, `kid`, hash, issue time) is append-only and held separately, so attackers cannot rewrite it.

### Revoking a single credential

- Each certificate carries a `credentialStatus` entry pointing to a signed W3C Bitstring Status List. Confirm target wallets support it.
- Revocation sets one bit; no key change is needed. Target: live within 15 minutes, status cache at most 5 minutes.
- Record who revoked it, why and when. Wrongly revoked certificates are re-issued with a new ID.
- After a compromise, status lists are re-signed with the new key.

## 3. Secret storage and access control

- **Custody:** AWS KMS key spec `ECC_NIST_EDWARDS25519`, algorithm `ED25519_SHA_512` with `RAW` messages. The private key never leaves KMS.
- **Size limit:** KMS signs raw messages of up to 4,096 bytes, so keep the credential compact and test this. If larger credentials are needed, use an HSM or vault without that limit.
- **Legacy file:** replace `openbadges_ed25519.key` with a new KMS key, keep the old public key in the JWKS, then securely destroy every copy of the file. If it may have been exposed, follow section 2.

| Role | Allowed | Not allowed |
|---|---|---|
| Signing service | `kms:Sign` on the active key | Create, disable or delete keys |
| Key administrator (MFA) | Create, disable, schedule deletion with a second approver | Sign |
| Auditor | Read logs and key metadata | Sign or change keys |
| Developers and CI | Use separate test keys | Any access to production keys |

- **Audit logging:** CloudTrail records every KMS call and ships to a separate, locked account.
- **Alerts:** any key policy change, disable or deletion request; `Sign` calls from another identity; signature count differing from the ledger.
- **Recovery:** never depend on restoring a private key. If it is lost, create a new one; published public keys keep old certificates verifiable.

## Success measures and review

- 0 verification failures caused by scheduled rotation.
- Compromised key disabled within 15 minutes.
- All affected certificates re-issued within 72 hours.
- Rotation and compromise drills twice a year, with results recorded.
