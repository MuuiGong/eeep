# EEEP

**Pronounced “Triple EP.”** [Live verifier demo](https://eeep.pages.dev/) · [Specification](docs/SPEC.md) · [한국어](docs/README.ko.md)

**One exam policy, many tools.** A draft protocol for participating apps to verify online-exam rules before helping, and for investigators to verify evidence about where a leaked exam image came from.

| Role | Responsibility |
|---|---|
| Exam platform | Publishes a signed, expiring policy. Keeps student identity mapping locally. |
| Participating assistant | Verifies the current policy. Limits direct answers or assistance as configured during the active interval. |
| Evidence verifier | Links a signed detector report to the exact signed issuance and submitted file. Reports a session-output clue, never the photographer's identity. |

Triple EP does not modify an LLM or force third-party apps to adopt a policy. The draft can be tried without a model, an API key, or an account. Screenmark is a separate research project that can implement the detector interface. **No actual photo detector, C2PA/LTI adapter, production key infrastructure, or external model integration is included here.**

## Run the interoperability demo

Python 3.12, Node 22+ and a shell with local loopback support:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m tests.conformance
```

This starts two independent mock issuer servers (Python and Node), sends real localhost HTTP requests from both independent clients, and covers policy expiry, changes, unknown references, mis-scoped or altered assertions, and evidence linkage across both implementations. The mock assistants demonstrate the decision branch, not model-generated hints or timed closures in a third-party UI. Tests use publicly known fixture keys and synthetic, non-personal identifiers.

- [Draft wire specification](docs/SPEC.md)
- [Trust model and threat assumptions](docs/SECURITY.md)
- [Korean project summary](docs/README.ko.md)

## Implement your own client

A client must pin its issuer, key, audience and reference, then verify the compact Ed25519 JWS before applying a policy. Start with the [five portable golden vectors](vectors/policy-v1.json). They include a real signed example, stale state and wrong scope. See [Contributing](CONTRIBUTING.md) for compatibility rules and [Security](SECURITY.md) for deployment boundaries.

## Status

Experimental draft 0.1. Wire formats can change. Not registered with IANA, 1EdTech, C2PA, or any standards body. Unrelated to MCP at the wire level and not endorsed by any LLM provider. No production security, accessibility, or detection-rate claims.

## Static site

The independent website lives in `site/`. See [Cloudflare deployment notes](CLOUDFLARE.md). Public site wordmark: **EEEP**, pronounced Triple EP.
