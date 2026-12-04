# Android throughput experiment — beta3-31

## Goal

Test whether the Android/JCA ChaCha20-Poly1305 provider and one avoidable ciphertext copy affect download throughput. This release deliberately does **not** change DataPlane locking, packet scheduling, MTU, or MASQUE behavior, so the phone comparison isolates the crypto/copy changes.

## Changes in beta3-31

- Use a per-thread JCA `Cipher("ChaCha20-Poly1305")` when the provider passes the same key/nonce/operation probe as the packet path; retain BouncyCastle fallback per thread if unavailable or rejected at runtime.
- Log the detected JCA provider (or BouncyCastle fallback) when the WireGuard data plane starts.
- Decrypt the ciphertext directly from the received UDP packet using offset/length instead of copying the ciphertext into a temporary byte array.
- Add self-checks for provider initialization, RFC ChaCha20-Poly1305 vectors, cross-provider interoperability, and offset-based decryption.

## Do not over-interpret

The user's reported download range and packet-rate estimate are hypotheses, not measurements from a controlled benchmark. This change tests a plausible code-path improvement; it does not yet prove that CPU, lock contention, or allocations caused the original speed gap.

## On-device comparison

Use the same phone, network, test endpoint, and app routing both before and after the beta. Run several downloads each time and note the journal line `ChaCha20-Poly1305: JCA/<provider>, BouncyCastle fallback` (or `BouncyCastle (JCA unavailable)`). Also note whether the session says `сервер ...` or `MASQUE server ...`; do not compare a UDP/WireGuard run against MASQUE/TCP as if only the crypto changed.

Next candidate after this isolated experiment: reduce time holding `DataPlane.lock` across AEAD, but only with explicit session-generation, send-counter, and replay-window tests. Do not parallelize packet decryption or change batching until there is evidence they are the next bottleneck.

## Beta numbering convention and handoff

For requests to publish a beta, continue the existing trailing beta build number by one and increment `versionCode` by one. Beta `1.10.51-beta3-31` (`versionCode 151`) is now published at https://github.com/kos19191/warp-scout-src/releases/tag/v1.10.51-beta3-31. The next beta request should use `1.10.51-beta3-32` (`versionCode 152`).

Keep this note current when new on-device observations arrive. On a follow-up, read this file and the current version in `app/build.gradle.kts` before repeating diagnosis or choosing the next beta number.
