# simple-webauthn for MoonBit

A WebAuthn (FIDO2/Passkey) library for MoonBit, ported from [SimpleWebAuthn](https://github.com/MasterKale/SimpleWebAuthn).

## Features

- **Registration**: Generate options (CSPRNG challenges, ES384/EdDSA/ES256/RS256 defaults) and verify registration responses (including `none` and `packed` self-attestation, plus cross-origin `topOrigin`)
- **Authentication**: Generate options and verify authentication responses (sync & async)
- **Multi-Algorithm COSE Signature Verification**: ES256/384/512, EdDSA (Ed25519), RS256/384/512, and PS256/384/512 via WebCrypto / Node crypto FFI
- **Browser API**: Start registration/authentication ceremonies with `override_create_options` / `override_get_options`, browser capability/passkey detection, and WebAuthn Signal API (`send_signal()`)
- **Passkey Support**: Handles synced passkeys with flexible signCount policies and free-form authenticator transports
- **Type-safe**: Full MoonBit type safety with detailed error types

## Installation

Add the package with the current `moon` CLI:

```bash
moon add f4ah6o/simple-webauthn@0.2.0
```

### Migration from 0.1.x

Version 0.2.0 vendors the CBOR implementation because the published
`mizchi/cbor@0.1.1` source is incompatible with the current MoonBit compiler.
`AttestationObject.att_stmt` therefore changes from `mizchi/cbor.CborValue` to
`f4ah6o/simple-webauthn/cbor.CborValue`. Downstream code that directly imports
the CBOR package should upgrade the dependency and replace the import in its
`moon.pkg` with:

```bash
moon add --upgrade f4ah6o/simple-webauthn@0.2.0
```

```moonbit
import {
  "f4ah6o/simple-webauthn/cbor" @cbor,
}
```

The WebAuthn verification APIs and validation behavior are unchanged.

## Quick Start

### Registration Flow

```moonbit
// 1. Generate registration options (server)
let input = @server.GenerateRegistrationOptionsInput::new(
  "ACME Corp",      // RP name
  "example.com",    // RP ID
  "johndoe",        // username
  user_display_name=Some("John Doe"),
)
let options = @server.generate_registration_options(input)
// Send ToJson::to_json(options) to client

// 2. Verify registration response (server)
let verify_options = @server.VerifyRegistrationOptions::new(
  challenge_bytes,        // The challenge you sent
  "https://example.com",  // Expected origin
  "example.com",          // Expected RP ID
)
let result = @server.verify_registration_response(
  client_data_json,       // From client response
  attestation_object,     // From client response
  verify_options,
) catch {
  e => // Handle error
}
// Store: result.credential_id, result.credential_public_key, result.sign_count
```

### Authentication Flow

```moonbit
// 1. Generate authentication options (server)
let input = @server.GenerateAuthenticationOptionsInput::new(
  rp_id=Some("example.com"),
)
let options = @server.generate_authentication_options(input)
// Send ToJson::to_json(options) to client

// 2. Verify authentication response (server) - async version with real crypto
let credential = @server.AuthenticatorCredential::new(
  stored_credential_id,
  stored_public_key,
  stored_sign_count,
)
let verify_options = @server.VerifyAuthenticationOptions::new(
  challenge_bytes,
  "https://example.com",
  "example.com",
  credential,
)
try {
  let verified = @server.verify_authentication_response_async(
    credential_id,
    client_data_json,
    authenticator_data,
    signature,
    verify_options,
  )
  // Update stored_sign_count = verified.new_sign_count
} catch {
  e => // Handle AuthenticationVerifyError
}
```

## SignCount Policy

Control how signature counters are validated to detect cloned authenticators:

```moonbit
let options = @server.VerifyAuthenticationOptions::new(...)
  .with_sign_count_policy_strict()      // Counter must always increase
  // OR
  .with_sign_count_policy_permissive()  // Never fail (log warnings externally)
  // Default: AllowZero - both 0 is OK, otherwise must increase
```

| Policy | Behavior | Use Case |
|--------|----------|----------|
| `Strict` | Counter must always increase | High-security with hardware keys |
| `AllowZero` (default) | Allow both counters = 0 | Most applications, supports synced passkeys |
| `Permissive` | Never fail on counter | Prefer availability over clone detection |

## Project Structure

```
src/
├── browser/    # Browser-side API (start registration/authentication, capabilities, Signal API)
├── types/      # WebAuthn type definitions (COSE, credentials, transports, etc.)
├── helpers/    # Parsing utilities (base64url, clientData, authenticatorData)
├── crypto/     # Cryptographic operations (SHA-256, CSPRNG, COSE EC2/OKP/RSA verification)
└── server/     # Main API (generate/verify for registration & authentication)
```

## API Reference

### Registration

- `generate_registration_options(input)` - Create options for `navigator.credentials.create()`
- `verify_registration_response(clientData, attestation, options)` - Verify and extract credential (supports `none` and `packed` self-attestation, plus `expected_top_origins`)

### Authentication

- `generate_authentication_options(input)` - Create options for `navigator.credentials.get()`
- `verify_authentication_response_async(...)` - Verify with WebCrypto COSE signature verification (EC2/OKP/RSA)
- `verify_authentication_response(...)` - Sync version with Node crypto COSE signature verification (EC2/OKP/RSA)

### Browser

- `browser_supports_webauthn()` - Check if the runtime provides WebAuthn APIs
- `platform_authenticator_is_available()` - Check for built-in platform authenticators
- `browser_supports_webauthn_autofill()` - Check conditional UI/autofill support
- `get_browser_capabilities()` - Read nine WebAuthn capabilities as supported, unsupported, or unknown
- `browser_supports_passkeys()` - Check platform passkey, hybrid transport, or UVPAA support
- `start_registration(input)` - Run browser registration (with optional `override_create_options`) and return `RegistrationResponseJSON`
- `start_authentication(input)` - Run browser authentication (with optional `override_get_options`) and return `AuthenticationResponseJSON`
- `send_signal(signal)` - Dispatch WebAuthn Signal API updates (`UnknownCredential`, `AllAcceptedCredentials`, `CurrentUserDetails`)
- `cancel_ceremony()` - Abort an active browser WebAuthn ceremony

### Error Types

- `RegistrationVerifyError` - Detailed registration failure reasons
- `AuthenticationVerifyError` - Detailed authentication failure reasons
- `BrowserError` - Browser-side ceremony and runtime errors

## Development

```bash
just           # check + test
just fmt       # format code
just check     # type check
just test      # run tests
```

## Current Limitations

- X.509 certificate-chain attestation (`x5c` in `packed`, `android-key`, `tpm`, `apple`) and FIDO MDS blob verification are not yet implemented
- Post-quantum ML-DSA algorithms are not yet supported

## Upstream tracking and mutation testing

This repository tracks selected features from SimpleWebAuthn v14.2.0: cross-origin
authentication and registration (`with_expected_top_origin()` /
`with_expected_top_origins()`), strict `expectedOrigin` / `expectedRPID` validation,
multi-algorithm COSE verification (ES256/384/512, EdDSA, RS256/384/512, PS256/384/512),
packed self-attestation verification, browser capability/passkey detection, WebAuthn
Signal API (`send_signal()`), `override_create_options` / `override_get_options`, and
free-form transport strings. See the [compatibility matrix and behavioral
boundaries](docs/upstream.md) for implemented and pending features.

The [turtles mutation gate](docs/mutation-testing.md) covers the MoonBit
top-origin and capability decisions on the JS target, with a pinned tool revision
and reports retained by CI.

## License

Project source: Apache-2.0. The vendored CBOR implementation and tests are MIT-licensed; see `LICENSE-MIT` and `NOTICE`.
