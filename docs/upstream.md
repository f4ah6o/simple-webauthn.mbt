# Upstream feature tracking

Reviewed against [SimpleWebAuthn v14.2.0](https://github.com/MasterKale/SimpleWebAuthn/releases/tag/v14.2.0)
(2026-12-14 review).
This is a partial MoonBit port; the version is a comparison baseline, not a claim
of complete v14.2.0 compatibility.

| Upstream feature | MoonBit status | Boundary |
| --- | --- | --- |
| Authentication & registration `expectedTopOrigin` (#837) | Implemented | Single/list builders on both `VerifyAuthenticationOptions` and `VerifyRegistrationOptions`; shared sync/async client-data validation |
| Strict `expectedOrigin` / `expectedRPID` validation (#824) | Implemented | Empty or blank `expected_origins` and `expected_rp_id` are rejected in both registration and authentication verification |
| Default registration algorithms order (#842) | Implemented | `generate_registration_options()` defaults to `[ES384 (-35), EdDSA (-8), ES256 (-7), RS256 (-257)]` |
| Multi-algorithm COSE key parsing & signature verification | Implemented | Supports ES256/384/512, EdDSA (Ed25519), RS256/384/512, and PS256/384/512 in both sync (Node crypto) and async (WebCrypto) paths |
| Packed self-attestation algorithm match (#839) | Implemented | Verifies `attStmt.alg` matches the credential COSE key algorithm and validates signature cryptographically |
| CSPRNG challenge & user ID generation | Implemented | Uses `crypto.getRandomValues` / Node `crypto.randomBytes` via `@crypto.random_bytes` |
| `getBrowserCapabilities()` & `browserSupportsPasskeys()` | Implemented | Nine tri-state capabilities with UVPAA and conditional-get fallbacks |
| `sendSignal()` (WebAuthn Signal API) | Implemented | Supports `UnknownCredential`, `AllAcceptedCredentials`, and `CurrentUserDetails` |
| `overrideCreateOptions` / `overrideGetOptions` (#840) | Implemented | Optional JSON escape hatch on `StartRegistrationInput` / `StartAuthenticationInput` merged into `navigator.credentials.create/get` |
| Free-form transport strings | Implemented | `AuthenticatorTransport::Other(String)` preserves unknown/future non-empty transport strings |
| PQC ML-DSA algorithms | Pending | Standard WebCrypto/Node runtimes do not yet expose ML-DSA uniformly |
| Certificate attestation, cross-signed paths, trust-anchor/CRL updates (#832) | Pending | The port does not implement the upstream X.509 certificate path verification stack |
| Metadata service logger and `ConvenienceMetadataService` (#812) | Pending | Full upstream MDS blob verification/service behavior is outside this port |

## Cross-origin authentication & registration

Add the embedding site's **top-level** origin to `VerifyAuthenticationOptions`
or `VerifyRegistrationOptions`:

```moonbit
let options = @server.VerifyAuthenticationOptions::new(
  challenge, "https://login.example.com", "example.com", credential,
).with_expected_top_origin("https://app.example.com")
// Or: options.with_expected_top_origins([
//   "https://app.example.com", "https://portal.example.com",
// ])
```

`origin` still has to match `expected_origins`, and the challenge, RP ID,
authenticator flags, signature and counter checks remain separate requirements.
Reported nonempty `topOrigin` values must match the configured allowlist exactly
when `crossOrigin` is true. A reported nonempty `topOrigin` with `crossOrigin`
false or absent is rejected. An empty allowlist authorizes no reported origin.

Upstream currently allows cross-origin responses that omit `topOrigin` for Safari
compatibility, even when an expected top origin is configured. The port follows
that behavior; the allowlist cannot prove the embedding origin when it is absent.
Empty strings and JSON `null` are treated as unreported values. Other non-string
`topOrigin` values are rejected by the port's typed parser.

## Browser capability detection & Signal API

The exported support enum is `Supported`, `Unsupported`, or `Unknown`. A missing
`getClientCapabilities()` API produces an all-unknown set, even if older fallback
methods are available. With the client-capability API present, unknown
`userVerifyingPlatformAuthenticator` and `conditionalGet` fields may be resolved
through their equivalent older APIs. Explicit `true` and `false` values take
precedence over fallbacks. Passkey support describes browser functionality; it
does not establish that the user has a credential.

`send_signal(SignalRequest)` dispatches WebAuthn Signal API calls
(`PublicKeyCredential.signalUnknownCredential`,
`signalAllAcceptedCredentials`, and `signalCurrentUserDetails`) and returns
`Err(BrowserError::NotSupported(_))` when the browser does not expose the
corresponding method.

## Reviewing future upstream releases

1. Compare the pinned baseline with upstream's release changelog and changed
   server/browser APIs.
2. Update this matrix with implemented, pending and deliberately adapted behavior.
3. Port behavior-focused fixtures, including rejection cases, before changing
   algorithm offerings or verification support.
4. Run `moon fmt --check`, `moon info`, `moon check --target js`,
   `moon test --target js` and the [mutation gate](mutation-testing.md).
5. Record the exact upstream and turtles revisions alongside the test results.
