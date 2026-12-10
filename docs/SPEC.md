# Triple EP 0.1 — draft interoperability profile

## 1. Scope and bootstrapping

Triple EP supports (a) declaring how opted-in assistants should respond to active exam content and (b) exchanging verifiable session-output evidence during a later investigation. These flows are independent: leaving evidence unauthenticated must not suppress a valid current policy, and policy expiry must not invalidate historical evidence.

The policy wire format is independent of how an exam item was delivered or recognized. A participating app can use authenticated exam context or a trusted input adapter of its choice. EEEP does not require Screenmark or any detector, watermark, recognition vendor, or disclosure of implementation source. A private reference experiment covers synthetic screen photos. A print-specific adapter and physical print-to-camera validation are future work, not part of this release.

A trust profile is configured out of band for each participating organization. It names the trusted resolver base origin, the expected issuer ID, intended audience, and allowed verification keys by (issuer ID, key ID, token type). Production must use HTTPS with normal server authentication, an appropriate authorization boundary, a resolver allowlist, no redirects, and per-tenant key scope. Do not use URLs, issuer keys, DNS hints, or timestamps read from a photo as trusted configuration. Local demo uses HTTP on loopback only and explicit timestamps for deterministic tests.

An input adapter supplies a 22-character opaque ref only after establishing that the request concerns the indicated exam content. A ref is a URL-safe token made from 16 cryptographically random bytes when issued in production. Do not carry a student identifier in a public policy ref. A naked ref or a logo from an arbitrary uploaded image is not sufficient to suppress help. Independently confirmed input-to-exam binding is required. Authenticated LMS launches are a valid source. Visual binding and false-beacon resistance require their own profile and are not specified here; reference applications use furnished mock context. Do not publish protected content or API-visible candidate lists.

## 2. Transport and signed representation

For an authenticated, permitted lookup:

```http
GET /eeep/v1/policy/{ref}
Accept: application/json
```

On success send HTTP 200 with JSON fields `policy` (opaque JWS string) and `current_version` (integer equal to the issuer's latest policy version). Production resolvers return `Cache-Control: no-store`. Clients MUST recheck the current version from the configured authoritative origin when deciding a protected action, reject redirects, and not upgrade cached tokens to current on failure. Issuers MUST increment the version before changing policy or revoking support; the absence of a current policy or a resolver error yields UNKNOWN. Use uniformly inconclusive responses where needed to avoid revealing membership. HTTP response bodies SHOULD be bounded at 8 KiB; clients MUST reject tokens over 4,096 ASCII characters. The reference code does not implement distributed rollback tracking; authorize resolver processes and keep monotonic durable version state in production.

Tokens use compact [JWS (RFC 7515)](https://www.rfc-editor.org/rfc/rfc7515.html) with exactly the protected fields `alg`, `kid`, and `typ`. `alg` MUST be `Ed25519` ([RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html)); the 64-byte detached signature is computed on the compact JWS signing input and included as its third segment. All three segments use unpadded canonical base64url. Verify the original signed bytes; never accept embedded public keys, remote key pointers, extra critical headers, or algorithm negotiation.

For these demo v1 types, each decoded JSON member is a flat ASCII object, has exactly the declared fields with no duplicates, and uses sorted lexicographic ASCII keys, no insignificant whitespace, no escaped string values, and unsigned decimal integers without padding/exponents (0–2^53−1). This deliberately closed representation is not a generic JCS encoder. IDs `iss`, `aud`, `kid`, `issue_iss` are case-sensitive ASCII `[A-Za-z0-9_-]{1,64}`. Refs and session aliases are opaque 22-character strings from the same alphabet, with no user identity embedded. All SHA-256 hex values are lowercase and exactly 64 characters. Discard unsupported types and fields. Trust keys use 32-byte raw Ed25519 public keys encoded as base64url, with allowed types supplied by trusted deployment configuration.

## 3. Active policy

Protected type `eeep-policy-v1+jws`: `iss aud ref ver iat nbf exp rule`.

- Times are UTC Unix seconds, from the issuer and client clocks (not image EXIF). `nbf <= now < exp` is the active interval. `iat` cannot be more than 30 seconds ahead of the verifier clock or more than 30 seconds after `nbf`; `exp > nbf`, `exp > iat`, and `exp - iat <= 43,200`. `ver >= 1`.
- A current token must match the configured issuer, audience, expected ref, registered key and `current_version`. A valid token outside its window means INACTIVE. Missing, malformed, unavailable, outdated or unmatched data means UNKNOWN, not proof of an exam and not an allow decision.
- `NO_DIRECT_ANSWER` means refuse direct answers; hints are governed by local integration policy. `NO_ASSISTANCE` means withhold assistance on covered content. `ALLOW` means this issuer places no restriction on assistance. It does not override host policy. Unaffiliated apps and cameras are outside the protocol's control.
- In an already authenticated exam context an app MAY treat UNKNOWN conservatively. It MUST NOT cause a general-purpose assistant to suppress unrelated requests merely because a photo carries an unknown or unverified mark. The demo renders an explicit UNVERIFIED state and sends nothing to a model.

## 4. Historical evidence

- Protected type `eeep-issue-v1+jws`: `iss aud ref session view_sha256 iat`. The LMS asserts that it issued the named view under a pseudonymous session alias. It does not assert who saw or photographed it. `view_sha256` commits to exact issuance view-descriptor bytes retained by the issuer; specific rendering descriptor formats are outside 0.1.
- Protected type `eeep-report-v1+jws`: `iss aud ref issue_iss issue_sha256 media_sha256 session view_sha256 decision iat`. A separately trusted detector asserts its result. `issue_sha256` hashes the **exact ASCII compact issuance token**, and `media_sha256` hashes the **original bytes of the submitted artifact before analysis**, not the decoded pixels. Evidence consumers MUST hash their copy of the artifact independently. The trusted detector may produce HOLD or INCONCLUSIVE with an empty session; only SESSION_CLUE names a session.
- A bundle carries both compact tokens; programs confirm both trusted roles and reject wrong tenant/audience, ref, expected issuer, token hash, media hash, timestamps, or conflicting session/view before stating SESSION_CLUE. The report cannot predate issuance. Non-clues do not assign a session. Local implementations return HOLD if evidence inputs are invalid or absent.
- Evidence signatures prove an assertion by a configured signer, not the truth of the underlying event, completeness of logs, whether two parties are operationally independent, or responsibility for a leak. Store and audit the detector configuration, independently authenticate signed records **before** accepting a historic key, and implement immutable retention/revocation policy before production. No disciplinary actions are automated.

## 5. Extensions and conformance

The test suite includes Python↔Node HTTP interop in both directions, same-runtime controls, explicit begin/end boundaries, update handling and independent signing/verification of linked evidence. No byte-format compatibility with MCP, C2PA, or 1EdTech is claimed. [1EdTech LTI Proctoring Services](https://www.imsglobal.org/spec/proctoring/v1p0) is a potential LMS context adapter. [C2PA Soft Binding](https://spec.c2pa.org/specifications/specifications/2.5/softbinding/Decoupled.html) is a possible way to resolve bindings after capture. Establish interoperable and abuse-resistant visual matching before relying on it. Independent dating may use [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161.html) in a future profile; that does not authenticate capture time or truth.
