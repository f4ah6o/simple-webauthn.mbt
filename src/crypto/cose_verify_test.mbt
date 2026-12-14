///|
/// Tests for multi-algorithm COSE public key parsing, sync/async signature verification, and CSPRNG.

///|
extern "js" fn ffi_gen_and_sign_ec(
  named_curve : String,
  hash_name : String,
  data_b64u : String,
) -> String =
  #| (namedCurve, hashName, dataB64u) => {
  #|   const crypto = require("crypto");
  #|   const b64uToBuf = (s) => {
  #|     const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  #|     const pad = (4 - (b64.length % 4)) % 4;
  #|     return Buffer.from(b64 + "=".repeat(pad), "base64");
  #|   };
  #|   const bufToB64u = (b) => b.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
  #|   const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve });
  #|   const jwk = publicKey.export({ format: "jwk" });
  #|   const data = b64uToBuf(dataB64u);
  #|   const sigDer = crypto.sign(hashName, data, privateKey);
  #|   const sigRaw = crypto.sign(hashName, data, { key: privateKey, dsaEncoding: "ieee-p1363" });
  #|   return JSON.stringify({
  #|     x: jwk.x,
  #|     y: jwk.y,
  #|     sigDer: bufToB64u(sigDer),
  #|     sigRaw: bufToB64u(sigRaw),
  #|   });
  #| }

///|
extern "js" fn ffi_gen_and_sign_ed25519(data_b64u : String) -> String =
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
extern "js" fn ffi_gen_and_sign_rsa(
  hash_name : String,
  is_pss : Bool,
  salt_len : Int32,
  data_b64u : String,
) -> String =
  #| (hashName, isPss, saltLen, dataB64u) => {
  #|   const crypto = require("crypto");
  #|   const b64uToBuf = (s) => {
  #|     const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  #|     const pad = (4 - (b64.length % 4)) % 4;
  #|     return Buffer.from(b64 + "=".repeat(pad), "base64");
  #|   };
  #|   const bufToB64u = (b) => b.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
  #|   const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  #|   const jwk = publicKey.export({ format: "jwk" });
  #|   const data = b64uToBuf(dataB64u);
  #|   const sig = isPss
  #|     ? crypto.sign(hashName, data, {
  #|         key: privateKey,
  #|         padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
  #|         saltLength: saltLen,
  #|       })
  #|     : crypto.sign(hashName, data, {
  #|         key: privateKey,
  #|         padding: crypto.constants.RSA_PKCS1_PADDING,
  #|       });
  #|   return JSON.stringify({ n: jwk.n, e: jwk.e, sig: bufToB64u(sig) });
  #| }

///|
fn json_str_field(json : Json, key : String) -> String {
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
fn make_ec2_cose(alg : Int64, crv : Int64, x : Bytes, y : Bytes) -> Bytes {
  @cbor.encode(
    @cbor.vmap([
      (@cbor.vint(1L), @cbor.vint(2L)),
      (@cbor.vint(3L), @cbor.vint(alg)),
      (@cbor.vint(-1L), @cbor.vint(crv)),
      (@cbor.vint(-2L), @cbor.vbytes(x)),
      (@cbor.vint(-3L), @cbor.vbytes(y)),
    ]),
  )
}

///|
fn make_ed25519_cose(x : Bytes) -> Bytes {
  @cbor.encode(
    @cbor.vmap([
      (@cbor.vint(1L), @cbor.vint(1L)),
      (@cbor.vint(3L), @cbor.vint(-8L)),
      (@cbor.vint(-1L), @cbor.vint(6L)),
      (@cbor.vint(-2L), @cbor.vbytes(x)),
    ]),
  )
}

///|
fn make_rsa_cose(alg : Int64, n : Bytes, e : Bytes) -> Bytes {
  @cbor.encode(
    @cbor.vmap([
      (@cbor.vint(1L), @cbor.vint(3L)),
      (@cbor.vint(3L), @cbor.vint(alg)),
      (@cbor.vint(-1L), @cbor.vbytes(n)),
      (@cbor.vint(-2L), @cbor.vbytes(e)),
    ]),
  )
}

///|
async test "cose_verify_es384_sync_and_async" {
  let data = b"webauthn-es384-test-payload"
  let payload = @json.parse(
    ffi_gen_and_sign_ec("secp384r1", "sha384", @helpers.base64url_encode(data)),
  )
  let x = @helpers.base64url_decode(json_str_field(payload, "x"))
  let y = @helpers.base64url_decode(json_str_field(payload, "y"))
  let sig_der = @helpers.base64url_decode(json_str_field(payload, "sigDer"))
  let sig_raw = @helpers.base64url_decode(json_str_field(payload, "sigRaw"))

  let cose = make_ec2_cose(-35L, 2L, x, y)
  let key = @crypto.parse_cose_public_key(cose)
  assert_eq(key.algorithm(), -35)
  assert_true(@crypto.verify_cose_signature_sync(key, sig_der, data))
  assert_true(@crypto.verify_cose_signature_sync(key, sig_raw, data))
  assert_false(@crypto.verify_cose_signature_sync(key, sig_der, b"tampered"))
  assert_true(@crypto.verify_cose_signature_async(key, sig_der, data))
  assert_true(@crypto.verify_cose_signature_async(key, sig_raw, data))
  assert_false(@crypto.verify_cose_signature_async(key, sig_der, b"tampered"))
}

///|
async test "cose_verify_es512_sync_and_async" {
  let data = b"webauthn-es512-test-payload"
  let payload = @json.parse(
    ffi_gen_and_sign_ec("secp521r1", "sha512", @helpers.base64url_encode(data)),
  )
  let x = @helpers.base64url_decode(json_str_field(payload, "x"))
  let y = @helpers.base64url_decode(json_str_field(payload, "y"))
  let sig_der = @helpers.base64url_decode(json_str_field(payload, "sigDer"))

  let cose = make_ec2_cose(-36L, 3L, x, y)
  let key = @crypto.parse_cose_public_key(cose)
  assert_eq(key.algorithm(), -36)
  assert_true(@crypto.verify_cose_signature_sync(key, sig_der, data))
  assert_true(@crypto.verify_cose_signature_async(key, sig_der, data))
  assert_false(@crypto.verify_cose_signature_async(key, sig_der, b"tampered"))
}

///|
async test "cose_verify_ed25519_sync_and_async" {
  let data = b"webauthn-eddsa-test-payload"
  let payload = @json.parse(
    ffi_gen_and_sign_ed25519(@helpers.base64url_encode(data)),
  )
  let x = @helpers.base64url_decode(json_str_field(payload, "x"))
  let sig = @helpers.base64url_decode(json_str_field(payload, "sig"))

  let cose = make_ed25519_cose(x)
  let key = @crypto.parse_cose_public_key(cose)
  assert_eq(key.algorithm(), -8)
  assert_true(@crypto.verify_cose_signature_sync(key, sig, data))
  assert_false(@crypto.verify_cose_signature_sync(key, sig, b"tampered"))
  assert_true(@crypto.verify_cose_signature_async(key, sig, data))
  assert_false(@crypto.verify_cose_signature_async(key, sig, b"tampered"))
}

///|
async test "cose_verify_rs256_and_ps256_sync_and_async" {
  let data = b"webauthn-rsa-test-payload"
  // RS256 (-257)
  let rs_payload = @json.parse(
    ffi_gen_and_sign_rsa("sha256", false, 0, @helpers.base64url_encode(data)),
  )
  let rs_n = @helpers.base64url_decode(json_str_field(rs_payload, "n"))
  let rs_e = @helpers.base64url_decode(json_str_field(rs_payload, "e"))
  let rs_sig = @helpers.base64url_decode(json_str_field(rs_payload, "sig"))
  let rs_key = @crypto.parse_cose_public_key(make_rsa_cose(-257L, rs_n, rs_e))
  assert_eq(rs_key.algorithm(), -257)
  assert_true(@crypto.verify_cose_signature_sync(rs_key, rs_sig, data))
  assert_true(@crypto.verify_cose_signature_async(rs_key, rs_sig, data))
  assert_false(@crypto.verify_cose_signature_async(rs_key, rs_sig, b"tampered"))

  // PS256 (-37)
  let ps_payload = @json.parse(
    ffi_gen_and_sign_rsa("sha256", true, 32, @helpers.base64url_encode(data)),
  )
  let ps_n = @helpers.base64url_decode(json_str_field(ps_payload, "n"))
  let ps_e = @helpers.base64url_decode(json_str_field(ps_payload, "e"))
  let ps_sig = @helpers.base64url_decode(json_str_field(ps_payload, "sig"))
  let ps_key = @crypto.parse_cose_public_key(make_rsa_cose(-37L, ps_n, ps_e))
  assert_eq(ps_key.algorithm(), -37)
  assert_true(@crypto.verify_cose_signature_sync(ps_key, ps_sig, data))
  assert_true(@crypto.verify_cose_signature_async(ps_key, ps_sig, data))
  assert_false(@crypto.verify_cose_signature_async(ps_key, ps_sig, b"tampered"))
}

///|
test "random_bytes_generates_unique_csprng_output" {
  let a = @crypto.random_bytes(32)
  let b = @crypto.random_bytes(32)
  assert_eq(a.length(), 32)
  assert_eq(b.length(), 32)
  assert_true(a != b)
  assert_eq(@crypto.random_bytes(0).length(), 0)
}
