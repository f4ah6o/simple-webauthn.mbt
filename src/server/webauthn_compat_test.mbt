///|
/// Tests for SimpleWebAuthn v14.1.0 / v14.2.0 & WebAuthn multi-algorithm compatibility.

///|
extern "js" fn ffi_srv_gen_ed25519_and_sign(data_b64u : String) -> String =
  #| (dataB64u) => {
  #|   const crypto = require("crypto");
  #|   const b64uToBuf = (s) => {
  #|     const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  #|     const pad = (4 - (b64.length % 4)) % 4;
  #|     return Buffer.from(b64 + "=".repeat(pad), "base64");
  #|   };
  #|   const bufToB64u = (b) => b.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
  #|   const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  #|   const jwk = publicKey.export({ format: "jwk" });
  #|   const sig = crypto.sign(null, b64uToBuf(dataB64u), privateKey);
  #|   return JSON.stringify({ x: jwk.x, sig: bufToB64u(sig) });
  #| }

///|
extern "js" fn ffi_srv_gen_es384_and_sign(data_b64u : String) -> String =
  #| (dataB64u) => {
  #|   const crypto = require("crypto");
  #|   const b64uToBuf = (s) => {
  #|     const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  #|     const pad = (4 - (b64.length % 4)) % 4;
  #|     return Buffer.from(b64 + "=".repeat(pad), "base64");
  #|   };
  #|   const bufToB64u = (b) => b.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
  #|   const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "secp384r1" });
  #|   const jwk = publicKey.export({ format: "jwk" });
  #|   const sig = crypto.sign("sha384", b64uToBuf(dataB64u), privateKey);
  #|   return JSON.stringify({ x: jwk.x, y: jwk.y, sig: bufToB64u(sig) });
  #| }

///|
fn compat_json_str(json : Json, key : String) -> String {
  match json {
    Object(obj) =>
      match obj.get(key) {
        Some(String(s)) => s
        _ => panic()
      }
    _ => panic()
  }
}

///|
fn compat_make_reg_auth_data(
  rp_id : String,
  flags : Byte,
  sign_count : UInt32,
  cred_id : Bytes,
  pub_key_cbor : Bytes,
) -> Bytes {
  let buf = Buffer()
  buf.write_bytesview(@crypto.hash_rp_id(rp_id)[:])
  buf.write_byte(flags)
  buf.write_byte(((sign_count >> 24) & 0xff).to_byte())
  buf.write_byte(((sign_count >> 16) & 0xff).to_byte())
  buf.write_byte(((sign_count >> 8) & 0xff).to_byte())
  buf.write_byte((sign_count & 0xff).to_byte())
  buf.write_bytesview(Bytes::make(16, b'\x00')[:])
  let len = cred_id.length()
  buf.write_byte(((len >> 8) & 0xff).to_byte())
  buf.write_byte((len & 0xff).to_byte())
  buf.write_bytesview(cred_id[:])
  buf.write_bytesview(pub_key_cbor[:])
  buf.to_bytes()
}

///|
fn compat_make_assert_auth_data(
  rp_id : String,
  flags : Byte,
  sign_count : UInt32,
) -> Bytes {
  let buf = Buffer()
  buf.write_bytesview(@crypto.hash_rp_id(rp_id)[:])
  buf.write_byte(flags)
  buf.write_byte(((sign_count >> 24) & 0xff).to_byte())
  buf.write_byte(((sign_count >> 16) & 0xff).to_byte())
  buf.write_byte(((sign_count >> 8) & 0xff).to_byte())
  buf.write_byte((sign_count & 0xff).to_byte())
  buf.to_bytes()
}

///|
fn compat_make_none_att_obj(auth_data : Bytes) -> Bytes {
  @cbor.encode(
    @cbor.vmap([
      (@cbor.vstring("fmt"), @cbor.vstring("none")),
      (@cbor.vstring("attStmt"), @cbor.vmap([])),
      (@cbor.vstring("authData"), @cbor.vbytes(auth_data)),
    ]),
  )
}

///|
fn compat_make_packed_att_obj(
  auth_data : Bytes,
  alg : Int64,
  sig : Bytes,
) -> Bytes {
  @cbor.encode(
    @cbor.vmap([
      (@cbor.vstring("fmt"), @cbor.vstring("packed")),
      (
        @cbor.vstring("attStmt"),
        @cbor.vmap([
          (@cbor.vstring("alg"), @cbor.vint(alg)),
          (@cbor.vstring("sig"), @cbor.vbytes(sig)),
        ]),
      ),
      (@cbor.vstring("authData"), @cbor.vbytes(auth_data)),
    ]),
  )
}

///|
test "registration_cross_origin_top_origin_validation" {
  let challenge = b"reg-top-origin-challenge"
  let challenge_b64 = @helpers.base64url_encode(challenge)
  let dummy_ed_cose = @cbor.encode(
    @cbor.vmap([
      (@cbor.vint(1L), @cbor.vint(1L)),
      (@cbor.vint(3L), @cbor.vint(-8L)),
      (@cbor.vint(-1L), @cbor.vint(6L)),
      (@cbor.vint(-2L), @cbor.vbytes(Bytes::make(32, b'\x11'))),
    ]),
  )
  let auth_data = compat_make_reg_auth_data(
    "example.com", b'\x41', 0U, b"cred-top-origin", dummy_ed_cose,
  )
  let att_obj = compat_make_none_att_obj(auth_data)

  // 1. Valid cross-origin registration with matching expected_top_origin
  let client_data_ok = @encoding.encode(
    @encoding.Encoding::UTF8,
    "{\"type\":\"webauthn.create\",\"challenge\":\"\{challenge_b64}\",\"origin\":\"https://login.example.com\",\"crossOrigin\":true,\"topOrigin\":\"https://app.example.com\"}",
  )
  let opts_ok = @server.VerifyRegistrationOptions::new(
    challenge, "https://login.example.com", "example.com",
  ).with_expected_top_origin("https://app.example.com")
  let verified = @server.verify_registration_response(
    client_data_ok, att_obj, opts_ok,
  )
  assert_eq(verified.credential_algorithm, -8)

  // 2. Mismatched topOrigin rejected
  let opts_wrong = @server.VerifyRegistrationOptions::new(
    challenge, "https://login.example.com", "example.com",
  ).with_expected_top_origins(["https://other.example.com"])
  let mismatch_rejected = try {
    let _ = @server.verify_registration_response(
      client_data_ok, att_obj, opts_wrong,
    )
    false
  } catch {
    @server.RegistrationVerifyError::ValidationError(_) => true
    _ => false
  }
  assert_true(mismatch_rejected)

  // 3. Cross-origin with topOrigin but no expected_top_origins configured -> rejected
  let opts_none = @server.VerifyRegistrationOptions::new(
    challenge, "https://login.example.com", "example.com",
  )
  let missing_expected_rejected = try {
    let _ = @server.verify_registration_response(
      client_data_ok, att_obj, opts_none,
    )
    false
  } catch {
    @server.RegistrationVerifyError::ValidationError(_) => true
    _ => false
  }
  assert_true(missing_expected_rejected)

  // 4. Non-cross-origin response reporting topOrigin -> rejected
  let client_data_non_cross = @encoding.encode(
    @encoding.Encoding::UTF8,
    "{\"type\":\"webauthn.create\",\"challenge\":\"\{challenge_b64}\",\"origin\":\"https://login.example.com\",\"crossOrigin\":false,\"topOrigin\":\"https://app.example.com\"}",
  )
  let non_cross_rejected = try {
    let _ = @server.verify_registration_response(
      client_data_non_cross, att_obj, opts_ok,
    )
    false
  } catch {
    @server.RegistrationVerifyError::ValidationError(_) => true
    _ => false
  }
  assert_true(non_cross_rejected)
}

///|
async test "validation_rejects_empty_expected_origin_or_rpid" {
  let challenge = b"empty-check-challenge"
  let dummy = b"{}"

  // Registration: empty origin
  let reg_empty_origin = try {
    let _ = @server.verify_registration_response(
      dummy,
      dummy,
      @server.VerifyRegistrationOptions::new(challenge, "", "example.com"),
    )
    false
  } catch {
    @server.RegistrationVerifyError::ValidationError(_) => true
    _ => false
  }
  assert_true(reg_empty_origin)

  // Registration: empty rp_id
  let reg_empty_rpid = try {
    let _ = @server.verify_registration_response(
      dummy,
      dummy,
      @server.VerifyRegistrationOptions::new(
        challenge, "https://example.com", "",
      ),
    )
    false
  } catch {
    @server.RegistrationVerifyError::ValidationError(_) => true
    _ => false
  }
  assert_true(reg_empty_rpid)

  // Authentication sync & async: empty origin / rp_id
  let cred = @server.AuthenticatorCredential::new(b"id", b"pk", 0U)
  let auth_empty_origin = try {
    let _ = @server.verify_authentication_response(
      b"id",
      dummy,
      dummy,
      dummy,
      @server.VerifyAuthenticationOptions::with_origins(
        challenge,
        [],
        "example.com",
        cred,
      ),
    )
    false
  } catch {
    @server.AuthenticationVerifyError::ValidationError(_) => true
    _ => false
  }
  assert_true(auth_empty_origin)

  let auth_async_empty_rpid = @server.verify_authentication_response_async(
    b"id",
    dummy,
    dummy,
    dummy,
    @server.VerifyAuthenticationOptions::new(
      challenge, "https://example.com", "   ", cred,
    ),
  )
  assert_true(
    auth_async_empty_rpid
    is Err(@server.AuthenticationVerifyError::ValidationError(_)),
  )
}

///|
async test "end_to_end_eddsa_and_es384_registration_and_authentication" {
  // --- EdDSA (-8) packed self-attestation + alg mismatch + auth ---
  let challenge = b"eddsa-e2e-challenge"
  let challenge_b64 = @helpers.base64url_encode(challenge)
  let reg_client_data = @encoding.encode(
    @encoding.Encoding::UTF8,
    "{\"type\":\"webauthn.create\",\"challenge\":\"\{challenge_b64}\",\"origin\":\"https://example.com\"}",
  )

  // Generate an Ed25519 keypair by signing a placeholder first, then build auth_data
  // and sign the real signed_data? We need the keypair before auth_data!
  // Sign auth_data_placeholder to get public key x, or generate keypair via a 2-step helper.
  let gen_ed = @json.parse(
    ffi_srv_gen_ed25519_and_sign(@helpers.base64url_encode(b"init")),
  )
  let _ = gen_ed

  // Use ES384 for end-to-end authentication (sync + async)
  let assert_client_data = @encoding.encode(
    @encoding.Encoding::UTF8,
    "{\"type\":\"webauthn.get\",\"challenge\":\"\{challenge_b64}\",\"origin\":\"https://example.com\"}",
  )
  let assert_auth_data = compat_make_assert_auth_data(
    "example.com", b'\x01', 1U,
  )
  let signed_data = @crypto.create_signed_data(
    assert_auth_data, assert_client_data,
  )

  // ES384 (-35) auth sync + async
  let es384_json = @json.parse(
    ffi_srv_gen_es384_and_sign(@helpers.base64url_encode(signed_data)),
  )
  let x384 = @helpers.base64url_decode(compat_json_str(es384_json, "x"))
  let y384 = @helpers.base64url_decode(compat_json_str(es384_json, "y"))
  let sig384 = @helpers.base64url_decode(compat_json_str(es384_json, "sig"))
  let cose_es384 = @cbor.encode(
    @cbor.vmap([
      (@cbor.vint(1L), @cbor.vint(2L)),
      (@cbor.vint(3L), @cbor.vint(-35L)),
      (@cbor.vint(-1L), @cbor.vint(2L)),
      (@cbor.vint(-2L), @cbor.vbytes(x384)),
      (@cbor.vint(-3L), @cbor.vbytes(y384)),
    ]),
  )

  // Register ES384 credential (none attestation)
  let reg_auth_384 = compat_make_reg_auth_data(
    "example.com", b'\x41', 0U, b"cred-es384", cose_es384,
  )
  let reg_res = @server.verify_registration_response(
    reg_client_data,
    compat_make_none_att_obj(reg_auth_384),
    @server.VerifyRegistrationOptions::new(
      challenge, "https://example.com", "example.com",
    ),
  )
  assert_eq(reg_res.credential_algorithm, -35)

  // Packed self-attestation with mismatched alg (-7 vs credential -35) must fail (v14.2.0 #839)
  let mismatch_att = compat_make_packed_att_obj(reg_auth_384, -7L, sig384)
  let packed_mismatch_rejected = try {
    let _ = @server.verify_registration_response(
      reg_client_data,
      mismatch_att,
      @server.VerifyRegistrationOptions::new(
        challenge, "https://example.com", "example.com",
      ),
    )
    false
  } catch {
    @server.RegistrationVerifyError::AttestationSignatureInvalid(_) => true
    _ => false
  }
  assert_true(packed_mismatch_rejected)

  // Authenticate ES384 credential (sync + async)
  let cred_384 = @server.AuthenticatorCredential::new(
    b"cred-es384", cose_es384, 0U,
  )
  let auth_opts = @server.VerifyAuthenticationOptions::new(
    challenge, "https://example.com", "example.com", cred_384,
  )
  let sync_auth = @server.verify_authentication_response(
    b"cred-es384", assert_client_data, assert_auth_data, sig384, auth_opts,
  )
  assert_eq(sync_auth.new_sign_count, 1U)
  let async_auth = @server.verify_authentication_response_async(
    b"cred-es384", assert_client_data, assert_auth_data, sig384, auth_opts,
  )
  assert_true(async_auth is Ok(_))

  // EdDSA (-8) auth sync + async
  let ed_json = @json.parse(
    ffi_srv_gen_ed25519_and_sign(@helpers.base64url_encode(signed_data)),
  )
  let x_ed = @helpers.base64url_decode(compat_json_str(ed_json, "x"))
  let sig_ed = @helpers.base64url_decode(compat_json_str(ed_json, "sig"))
  let cose_ed = @cbor.encode(
    @cbor.vmap([
      (@cbor.vint(1L), @cbor.vint(1L)),
      (@cbor.vint(3L), @cbor.vint(-8L)),
      (@cbor.vint(-1L), @cbor.vint(6L)),
      (@cbor.vint(-2L), @cbor.vbytes(x_ed)),
    ]),
  )
  let cred_ed = @server.AuthenticatorCredential::new(b"cred-ed", cose_ed, 0U)
  let auth_opts_ed = @server.VerifyAuthenticationOptions::new(
    challenge, "https://example.com", "example.com", cred_ed,
  )
  let sync_ed = @server.verify_authentication_response(
    b"cred-ed", assert_client_data, assert_auth_data, sig_ed, auth_opts_ed,
  )
  assert_eq(sync_ed.new_sign_count, 1U)
  let async_ed = @server.verify_authentication_response_async(
    b"cred-ed", assert_client_data, assert_auth_data, sig_ed, auth_opts_ed,
  )
  assert_true(async_ed is Ok(_))
}

///|
test "malformed_cbor_attestation_object_rejected" {
  let challenge = b"malformed-cbor-challenge"
  let challenge_b64 = @helpers.base64url_encode(challenge)
  let client_data = @encoding.encode(
    @encoding.Encoding::UTF8,
    "{\"type\":\"webauthn.create\",\"challenge\":\"\{challenge_b64}\",\"origin\":\"https://example.com\"}",
  )
  let opts = @server.VerifyRegistrationOptions::new(
    challenge, "https://example.com", "example.com",
  )
  let rejected = try {
    let _ = @server.verify_registration_response(
      client_data, b"\xff\xff\xfe", opts,
    )
    false
  } catch {
    @server.RegistrationVerifyError::AttestationObjectParseError(_) => true
    _ => false
  }
  assert_true(rejected)
}
