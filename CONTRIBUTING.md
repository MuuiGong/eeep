# Contributing to EEEP

Begin with [the draft specification](docs/SPEC.md) and the [quickstart](README.md#run-the-interoperability-demo). To demonstrate an implementation, run our [golden vectors](vectors/policy-v1.json) and show an issuer or client from a different codebase interoperating with yours.

## Propose a change

1. State who needs the change and show one real integration scenario using synthetic data.
2. Update the wire contract and describe how older peers react before changing implementation code.
3. Add at least one positive and one failure vector, plus tests for both reference runtimes where behavior is implemented.
4. Run `python -m tests.vectors` and `python -m tests.conformance`. Explain any intentionally changed vector.

Never commit actual exam questions, real learner identifiers, authentication logs, or private keys. If a problem could expose real data, bypass live enforcement, or cause incorrect attribution, follow [the security policy](SECURITY.md) rather than posting details publicly.

## Draft compatibility

The release is an experimental draft, not a stable standard. Within a published profile type, changes to validation, signed semantics, or required fields need new vectors and a migration note. Incompatible payload changes require a new protected type and, if necessary, an explicit transport version; older verifier clients must reject unrecognized types rather than infer semantics.
