# EEEP

[![EEEP: Verify the exam policy before answering.](docs/assets/eeep-protocol.svg)](https://eeep.pages.dev/)

**An open protocol for verifying exam policies before an AI app answers.**  
Pronounced **Triple EP**. The wire protocol is an experimental draft.

[Try the live verifier](https://eeep.pages.dev/#demo) · [Read the wire specification](docs/SPEC.md) · [한국어](docs/README.ko.md) · [Provider adoption brief](docs/ADOPTION.md) · [Trust and security](docs/SECURITY.md)

A policy written inside an exam photo is just image content. With EEEP, a participating AI app can verify a separate, signed policy issued by a trusted exam organizer. If the submitted item is verified and the restriction is active, the host can enforce it **before generation**. After expiry, EEEP no longer imposes that exam restriction.

## Try the verifier

[![The same signed exam item holds the direct answer while active and has no EEEP restriction after expiry.](docs/assets/eeep-policy-states.svg)](https://eeep.pages.dev/#demo)

The browser demo verifies a real Ed25519 signature using public test fixtures. Try **Exam in progress**, **Exam ended**, **Signature changed**, and **Wrong exam reference**. No API key, image upload, or model call is needed.

## What the protocol specifies

| Layer | Contract |
| --- | --- |
| Input binding | A trusted integration confirms the exam item and supplies its opaque reference. A watermark alone is not proof. |
| Policy lookup | The client fetches the signed policy and its current version from a preconfigured, authorized resolver. |
| Verification | Check the issuer, audience, item reference, key, current version, and signed time window. |
| Enforcement | A participating host applies the verified active rule. Unknown or unverified input must not suppress unrelated requests. |
| Evidence, separately | Link an attestation to the signed issuance and exact submitted media bytes. It identifies a possible issued output, not who took a photo. |

The wire contract is independent of any detector. An integration can use authenticated exam context or its own trusted method for matching an image to an item. **No watermark encoder or decoder is shipped here.** A separate private photo prototype targets screen images; printed exams are a proposed extension, not a supported feature. An app that has not integrated EEEP is unaffected.

## Run the interoperability tests

Use Python 3.12, Node.js 22+, and a shell with localhost access:

```sh
python -m pip install -r requirements.txt
python -m tests.conformance
```

The Python and Node implementations cross-check signed policies and evidence over HTTP, including expiry, version changes, wrong scope, and altered signatures. The [portable test vectors](vectors/policy-v1.json) are a starting point for an independent implementation.

| Read next | What you get |
| --- | --- |
| [Provider adoption brief](docs/ADOPTION.md) | What to implement and how to evaluate the first integration |
| [Wire specification](docs/SPEC.md) | Endpoints, JWS fields, validation rules, and failure behavior |
| [Reference and examples](docs/READING.md) | Where to start in the repository |
| [Contributing](CONTRIBUTING.md) | Compatibility expectations and how to propose changes |
| [Deployment notes](CLOUDFLARE.md) | Run the static verifier; it is not a policy server |

EEEP is a research draft, not a ratified standard or an integration with an AI provider. The demo does not establish production security or real-photo detection performance.
