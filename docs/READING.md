# How the initial release is structured

- [Model Context Protocol](https://modelcontextprotocol.io/) pairs its specification with implementation guidance. EEEP ships a signed policy, a browser walkthrough and reference clients separately from the wire rules.
- [OpenTelemetry Protocol](https://github.com/open-telemetry/opentelemetry-proto) distinguishes stable and experimental areas. EEEP labels its current release as draft and versions behavior at the protected-token boundary.
- [Let's Encrypt's staging guidance](https://letsencrypt.org/docs/staging-environment/) makes it possible to exercise ACME without production credentials. EEEP uses public synthetic vectors and isolated localhost issuers in CI.

The projects above are implementation and documentation references, not sponsors, suppliers, or compatible protocols. [Specification](SPEC.md) defines EEEP's own wire behavior.
