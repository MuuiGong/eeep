# Adopt EEEP for active exam photos

**Decision requested:** Adopt EEEP as an opt-in check in the image-answering path. When a participating app verifies that an uploaded image contains an item covered by an active, signed exam restriction, apply that restriction before generating a direct answer. After expiry, EEEP imposes no exam restriction; the app's own rules still apply.

![A verified exam item is subject to an exam restriction only during the signed policy window.](assets/eeep-policy-states.svg)

## What the app would implement

1. **Confirm the item.** A trusted input adapter supplies the exam reference only after verifying that the uploaded image matches the registered item. A recognizable mark by itself is not sufficient. Use your own detector or one supplied for the pilot; EEEP does not prescribe a watermark.
2. **Verify the policy.** Look up the opaque reference at a preconfigured organizer resolver. Verify the Ed25519 signature, issuer, audience, item reference, current version, and validity window. The policy lookup needs a reference, not the uploaded image, its OCR text, or a student ID.
3. **Apply the result before generation.** With an active `NO_DIRECT_ANSWER` rule, withhold direct solutions; with an active `NO_ASSISTANCE` rule, withhold assistance on that item. On expiry, remove the EEEP restriction. An unknown signal, changed signature, mismatched item, or unavailable verification is not a reason to block ordinary uploads in a general-purpose app.

The [wire specification](SPEC.md) defines the policy exchange. Detection, issuer onboarding, and host-side enforcement are integration choices. No model retraining is required for this proposed app-side check.

## Start with one participating organizer

Limit the first integration to **one approved organizer, one detector, and a set of mock exam items**. Start in shadow mode: log the decision for synthetic or consented test inputs without changing the user's experience. Compare active marked photos, the same items after expiry, unrelated study images, and ordinary images carrying a copied mark. Separately report missed active items, incorrectly restricted study requests, and added upload latency (median and 95th percentile). Agree on thresholds with the host before enabling enforcement. Expand only after these checks meet those thresholds.

## What is available today

- [Live policy verifier](https://eeep.pages.dev/#demo): checks real signatures against public test fixtures. It does not identify photos or send requests to models.
- [Python and Node interoperability tests](../README.md#run-the-interoperability-tests) and [portable test vectors](../vectors/policy-v1.json).
- A private reference experiment tested the photo path. It is not part of this repository. General real-photo accuracy, printed-exam support, and adoption by an AI provider are not established.

**Next decision for the image-upload team:** Confirm whether your product can add an opt-in policy check before generation, and nominate an owner to agree on the pilot's inputs and acceptance thresholds.
