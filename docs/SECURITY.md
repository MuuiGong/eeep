# Security notes for this draft

| Risk | Draft behavior and remaining obligations |
|---|---|
| Fake exam notice suppresses unrelated help | Only a configured issuer and scoped authenticated input context can activate rules; visual detection does not qualify here. |
| Old policy reused after update | Require the currently reported version from a trusted resolver on each decision; no stale fallback. Durable version state and rollback defenses are deployment requirements. |
| Key confusion | Pin the audience, issuer, ref and message type; resolve keys by issuer/key/role and use a single approved algorithm. Rotate and archive public keys with an external process not implemented here. |
| Breach at an issuer or detector | Signatures cannot compensate for a dishonest authorized signer. Store independent operational evidence and use human review. |
| Sensitive material exposed | Public ref has no student mapping. Do not upload real exam content to external services by default. Limit access, rate and retention when deploying. |
| Incorrect association after cropping or editing | Confirm the media hash on original bytes. Image-level detector validity, ambiguity and multi-source mixtures are not claimed by this draft. |
| Service outage | Distinguish UNKNOWN from INACTIVE; choose behavior according to the already established exam context. |
| Physical cheating outside the opted-in ecosystem | Out of scope. This cannot disable cameras, OS tools or non-participating AI apps. |

The reference HTTP examples bind only to localhost and use intentionally public test keys. They are not deployable services. They do not implement production TLS termination, access control, image handling, log redaction, or rotation. Test with fictional questions only.
