///|
/// Multi-algorithm COSE public key parsing, signature verification, and CSPRNG.
///
/// Supports WebAuthn COSE algorithms:
/// - EC2: ES256 (-7, P-256), ES384 (-35, P-384), ES512 (-36, P-521)
/// - OKP: EdDSA (-8, Ed25519)
/// - RSA: RS256 (-257), RS384 (-258), RS512 (-259), PS256 (-37), PS384 (-38), PS512 (-39)

///|
/// Parsed OKP (Octet Key Pair) public key (e.g., Ed25519 / EdDSA).
#derive(Debug, Eq)
pub struct OKPPublicKey {
  /// Public key bytes (32 bytes for Ed25519)
  x : Bytes
  /// COSE algorithm (-8 for EdDSA)
  alg : Int32
  /// COSE curve (6 for Ed25519)
  crv : Int32
}

///|
/// Create a new OKP public key.
pub fn OKPPublicKey::new(x : Bytes, alg : Int32, crv : Int32) -> OKPPublicKey {
  { x, alg, crv, }
}

///|
/// Parsed RSA public key (RS256/RS384/RS512/PS256/PS384/PS512).
#derive(Debug, Eq)
pub struct RSAPublicKey {
  /// RSA modulus n (big-endian unsigned bytes)
  n : Bytes
  /// RSA public exponent e (big-endian unsigned bytes)
  e : Bytes
  /// COSE algorithm (-257, -258, -259, -37, -38, -39)
  alg : Int32
}

///|
/// Create a new RSA public key.
pub fn RSAPublicKey::new(n : Bytes, e : Bytes, alg : Int32) -> RSAPublicKey {
  { n, e, alg, }
}

///|
/// Unified COSE public key representation for WebAuthn verification.
#derive(Debug, Eq)
pub(all) enum COSEPublicKey {
  EC2(EC2PublicKey)
  OKP(OKPPublicKey)
  RSA(RSAPublicKey)
}

///|
/// Return the COSE algorithm identifier for a parsed public key.
pub fn COSEPublicKey::algorithm(self : COSEPublicKey) -> Int32 {
  match self {
    EC2(k) => k.alg
    OKP(k) => k.alg
    RSA(k) => k.alg
  }
}

///|
fn cbor_key_as_int64(key : @cbor.CborValue) -> Int64? {
  match key {
    VInt(v) => Some(v)
    VUInt(v) => Some(v.reinterpret_as_int64())
    _ => None
  }
}

///|
fn cbor_val_as_int64(value : @cbor.CborValue) -> Int64? {
  match value {
    VInt(v) => Some(v)
    VUInt(v) => Some(v.reinterpret_as_int64())
    _ => None
  }
}

///|
/// Parse any supported COSE-encoded public key (EC2, OKP, RSA).
pub fn parse_cose_public_key(
  cose_key : Bytes,
) -> COSEPublicKey raise ECDSAError {
  let cbor_value = @cbor.decode(cose_key) catch {
    CborError(msg) => raise InvalidPublicKey("CBOR decode failed: \{msg}")
  }
  let map = match cbor_value {
    VMap(entries) => entries
    _ => raise InvalidPublicKey("Expected CBOR map")
  }
  let mut kty : Int64? = None
  let mut alg : Int64? = None
  let mut crv : Int64? = None
  let mut neg1_bytes : Bytes? = None
  let mut neg2_bytes : Bytes? = None
  let mut neg3_bytes : Bytes? = None

  for entry in map {
    let (key, value) = entry
    match cbor_key_as_int64(key) {
      Some(1L) => kty = cbor_val_as_int64(value)
      Some(3L) => alg = cbor_val_as_int64(value)
      Some(-1L) =>
        match value {
          VBytes(b) => neg1_bytes = Some(b)
          _ => crv = cbor_val_as_int64(value)
        }
      Some(-2L) =>
        match value {
          VBytes(b) => neg2_bytes = Some(b)
          _ => ()
        }
      Some(-3L) =>
        match value {
          VBytes(b) => neg3_bytes = Some(b)
          _ => ()
        }
      _ => ()
    }
  }

  match kty {
    Some(2L) => {
      // EC2 (P-256 / P-384 / P-521)
      let algorithm : Int32 = match alg {
        Some(-7L) => -7
        Some(-35L) => -35
        Some(-36L) => -36
        Some(other) => raise UnsupportedAlgorithm(other.to_int())
        None => -7
      }
      let (expected_crv, coord_len) = match algorithm {
        -7 => (1L, 32)
        -35 => (2L, 48)
        -36 => (3L, 66)
        _ => raise UnsupportedAlgorithm(algorithm)
      }
      match crv {
        Some(c) if c == expected_crv => ()
        Some(other) =>
          raise InvalidPublicKey(
            "Expected crv=\{expected_crv} for alg=\{algorithm}, got \{other}",
          )
        None => ()
      }
      let x = match neg2_bytes {
        Some(b) => b
        None => raise InvalidPublicKey("Missing x coordinate")
      }
      let y = match neg3_bytes {
        Some(b) => b
        None => raise InvalidPublicKey("Missing y coordinate")
      }
      if x.length() != coord_len {
        raise InvalidPublicKey(
          "x coordinate must be \{coord_len} bytes, got \{x.length()}",
        )
      }
      if y.length() != coord_len {
        raise InvalidPublicKey(
          "y coordinate must be \{coord_len} bytes, got \{y.length()}",
        )
      }
      EC2(EC2PublicKey::new(x, y, algorithm))
    }
    Some(1L) => {
      // OKP (EdDSA / Ed25519)
      let algorithm : Int32 = match alg {
        Some(-8L) => -8
        Some(other) => raise UnsupportedAlgorithm(other.to_int())
        None => -8
      }
      let curve : Int32 = match crv {
        Some(6L) => 6
        Some(other) =>
          raise InvalidPublicKey("Expected crv=6 (Ed25519), got \{other}")
        None => 6
      }
      let x = match neg2_bytes {
        Some(b) => b
        None => raise InvalidPublicKey("Missing x public key bytes for OKP")
      }
      if x.length() != 32 {
        raise InvalidPublicKey(
          "Ed25519 public key must be 32 bytes, got \{x.length()}",
        )
      }
      OKP(OKPPublicKey::new(x, algorithm, curve))
    }
    Some(3L) => {
      // RSA (RS256/RS384/RS512/PS256/PS384/PS512)
      let algorithm : Int32 = match alg {
        Some(-257L) => -257
        Some(-258L) => -258
        Some(-259L) => -259
        Some(-37L) => -37
        Some(-38L) => -38
        Some(-39L) => -39
        Some(other) => raise UnsupportedAlgorithm(other.to_int())
        None => -257
      }
      let n = match neg1_bytes {
        Some(b) if b.length() > 0 => b
        _ => raise InvalidPublicKey("Missing RSA modulus n (-1)")
      }
      let e = match neg2_bytes {
        Some(b) if b.length() > 0 => b
        _ => raise InvalidPublicKey("Missing RSA exponent e (-2)")
      }
      RSA(RSAPublicKey::new(n, e, algorithm))
    }
    Some(other) => raise InvalidPublicKey("Unsupported COSE kty: \{other}")
    None => raise InvalidPublicKey("Missing kty field")
  }
}

///|
/// Parse ASN.1 DER length field at offset, returning (length, next_offset).
fn read_der_length(
  der : Bytes,
  offset : Int32,
) -> (Int32, Int32) raise ECDSAError {
  if offset >= der.length() {
    raise InvalidSignature("Truncated DER length")
  }
  let first = der[offset].to_int()
  if first < 0x80 {
    (first, offset + 1)
  } else if first == 0x81 {
    if offset + 1 >= der.length() {
      raise InvalidSignature("Truncated DER 1-byte length")
    }
    (der[offset + 1].to_int(), offset + 2)
  } else if first == 0x82 {
    if offset + 2 >= der.length() {
      raise InvalidSignature("Truncated DER 2-byte length")
    }
    let len = (der[offset + 1].to_int() << 8) | der[offset + 2].to_int()
    (len, offset + 3)
  } else {
    raise InvalidSignature("Unsupported DER length encoding")
  }
}

///|
/// Normalize an ECDSA signature (DER or raw IEEE P1363) to raw r||s of 2 * coord_len bytes.
pub fn normalize_ecdsa_signature(
  sig : Bytes,
  coord_len : Int32,
) -> Bytes raise ECDSAError {
  let raw_len = coord_len * 2
  if sig.length() == raw_len {
    return sig
  }
  if sig.length() < 8 || sig[0] != b'\x30' {
    raise InvalidSignature(
      "Invalid ECDSA signature length: \{sig.length()} (expected \{raw_len} or DER-encoded)",
    )
  }
  let (_seq_len, seq_start) = read_der_length(sig, 1)
  let mut offset = seq_start
  if offset >= sig.length() || sig[offset] != b'\x02' {
    raise InvalidSignature("Invalid DER integer tag for r")
  }
  offset = offset + 1
  let (r_len, r_start) = read_der_length(sig, offset)
  let r_bytes = @helpers.bytes_slice(sig, r_start, r_len) catch {
    _ => raise InvalidSignature("Failed to extract r")
  }
  offset = r_start + r_len
  if offset >= sig.length() || sig[offset] != b'\x02' {
    raise InvalidSignature("Invalid DER integer tag for s")
  }
  offset = offset + 1
  let (s_len, s_start) = read_der_length(sig, offset)
  let s_bytes = @helpers.bytes_slice(sig, s_start, s_len) catch {
    _ => raise InvalidSignature("Failed to extract s")
  }
  let r_norm = normalize_integer(r_bytes, coord_len)
  let s_norm = normalize_integer(s_bytes, coord_len)
  @helpers.bytes_concat([r_norm, s_norm])
}

///|
fn ec2_coord_len(alg : Int32) -> Int32 {
  match alg {
    -7 => 32
    -35 => 48
    -36 => 66
    _ => 32
  }
}

///|
fn ec2_curve_name(alg : Int32) -> String {
  match alg {
    -7 => "P-256"
    -35 => "P-384"
    -36 => "P-521"
    _ => "P-256"
  }
}

///|
fn ec2_hash_name(alg : Int32) -> String {
  match alg {
    -7 => "SHA-256"
    -35 => "SHA-384"
    -36 => "SHA-512"
    _ => "SHA-256"
  }
}

///|
fn rsa_hash_name(alg : Int32) -> String {
  match alg {
    -257 | -37 => "SHA-256"
    -258 | -38 => "SHA-384"
    -259 | -39 => "SHA-512"
    _ => "SHA-256"
  }
}

///|
fn rsa_is_pss(alg : Int32) -> Bool {
  alg == -37 || alg == -38 || alg == -39
}

///|
fn rsa_salt_len(alg : Int32) -> Int32 {
  match alg {
    -37 => 32
    -38 => 48
    -39 => 64
    _ => 32
  }
}

///|
extern "js" fn ffi_verify_ec_sync(
  crv : String,
  hash_name : String,
  x_b64u : String,
  y_b64u : String,
  sig_orig_b64u : String,
  sig_raw_b64u : String,
  data_b64u : String,
) -> Bool =
  #| (crv, hashName, xB64u, yB64u, sigOrigB64u, sigRawB64u, dataB64u) => {
  #|   try {
  #|     const nodeCrypto = require("crypto");
  #|     const b64uToBuf = (s) => {
  #|       const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  #|       const pad = (4 - (b64.length % 4)) % 4;
  #|       return Buffer.from(b64 + "=".repeat(pad), "base64");
  #|     };
  #|     const nodeHash = hashName.toLowerCase().replace("-", "");
  #|     const data = b64uToBuf(dataB64u);
  #|     const sigOrig = b64uToBuf(sigOrigB64u);
  #|     const sigRaw = b64uToBuf(sigRawB64u);
  #|     const keyObject = nodeCrypto.createPublicKey({
  #|       key: { kty: "EC", crv, x: xB64u, y: yB64u },
  #|       format: "jwk",
  #|     });
  #|     if (nodeCrypto.verify(nodeHash, data, { key: keyObject, dsaEncoding: "ieee-p1363" }, sigRaw)) return true;
  #|     if (nodeCrypto.verify(nodeHash, data, { key: keyObject, dsaEncoding: "ieee-p1363" }, sigOrig)) return true;
  #|     if (nodeCrypto.verify(nodeHash, data, keyObject, sigOrig)) return true;
  #|     return nodeCrypto.verify(nodeHash, data, keyObject, sigRaw);
  #|   } catch (_e) {
  #|     return false;
  #|   }
  #| }

///|
extern "js" fn ffi_verify_ed25519_sync(
  x_b64u : String,
  sig_b64u : String,
  data_b64u : String,
) -> Bool =
  #| (xB64u, sigB64u, dataB64u) => {
  #|   try {
  #|     const nodeCrypto = require("crypto");
  #|     const b64uToBuf = (s) => {
  #|       const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  #|       const pad = (4 - (b64.length % 4)) % 4;
  #|       return Buffer.from(b64 + "=".repeat(pad), "base64");
  #|     };
  #|     const data = b64uToBuf(dataB64u);
  #|     const sig = b64uToBuf(sigB64u);
  #|     const keyObject = nodeCrypto.createPublicKey({
  #|       key: { kty: "OKP", crv: "Ed25519", x: xB64u },
  #|       format: "jwk",
  #|     });
  #|     return nodeCrypto.verify(null, data, keyObject, sig);
  #|   } catch (_e) {
  #|     return false;
  #|   }
  #| }

///|
extern "js" fn ffi_verify_rsa_sync(
  hash_name : String,
  is_pss : Bool,
  salt_len : Int32,
  n_b64u : String,
  e_b64u : String,
  sig_b64u : String,
  data_b64u : String,
) -> Bool =
  #| (hashName, isPss, saltLen, nB64u, eB64u, sigB64u, dataB64u) => {
  #|   try {
  #|     const nodeCrypto = require("crypto");
  #|     const b64uToBuf = (s) => {
  #|       const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  #|       const pad = (4 - (b64.length % 4)) % 4;
  #|       return Buffer.from(b64 + "=".repeat(pad), "base64");
  #|     };
  #|     const nodeHash = hashName.toLowerCase().replace("-", "");
  #|     const data = b64uToBuf(dataB64u);
  #|     const sig = b64uToBuf(sigB64u);
  #|     const keyObject = nodeCrypto.createPublicKey({
  #|       key: { kty: "RSA", n: nB64u, e: eB64u },
  #|       format: "jwk",
  #|     });
  #|     if (isPss) {
  #|       return nodeCrypto.verify(
  #|         nodeHash,
  #|         data,
  #|         {
  #|           key: keyObject,
  #|           padding: nodeCrypto.constants.RSA_PKCS1_PSS_PADDING,
  #|           saltLength: saltLen,
  #|         },
  #|         sig,
  #|       );
  #|     }
  #|     return nodeCrypto.verify(
  #|       nodeHash,
  #|       data,
  #|       {
  #|         key: keyObject,
  #|         padding: nodeCrypto.constants.RSA_PKCS1_PADDING,
  #|       },
  #|       sig,
  #|     );
  #|   } catch (_e) {
  #|     return false;
  #|   }
  #| }

///|
/// Verify a COSE public key signature synchronously (Node.js runtime).
pub fn verify_cose_signature_sync(
  public_key : COSEPublicKey,
  signature : Bytes,
  data : Bytes,
) -> Bool {
  match public_key {
    EC2(k) => {
      let coord_len = ec2_coord_len(k.alg)
      let normalized = normalize_ecdsa_signature(signature, coord_len) catch {
        _ => signature
      }
      ffi_verify_ec_sync(
        ec2_curve_name(k.alg),
        ec2_hash_name(k.alg),
        @helpers.base64url_encode(k.x),
        @helpers.base64url_encode(k.y),
        @helpers.base64url_encode(signature),
        @helpers.base64url_encode(normalized),
        @helpers.base64url_encode(data),
      )
    }
    OKP(k) =>
      if k.alg != -8 || k.crv != 6 {
        false
      } else {
        ffi_verify_ed25519_sync(
          @helpers.base64url_encode(k.x),
          @helpers.base64url_encode(signature),
          @helpers.base64url_encode(data),
        )
      }
    RSA(k) =>
      ffi_verify_rsa_sync(
        rsa_hash_name(k.alg),
        rsa_is_pss(k.alg),
        rsa_salt_len(k.alg),
        @helpers.base64url_encode(k.n),
        @helpers.base64url_encode(k.e),
        @helpers.base64url_encode(signature),
        @helpers.base64url_encode(data),
      )
  }
}

///|
extern "js" fn ffi_verify_ec_async(
  crv : String,
  hash_name : String,
  x_b64u : String,
  y_b64u : String,
  sig_raw_b64u : String,
  data_b64u : String,
) -> @js.Promise[Bool] =
  #| async (crv, hashName, xB64u, yB64u, sigRawB64u, dataB64u) => {
  #|   const b64uDecode = (s) => {
  #|     const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  #|     const pad = (4 - (b64.length % 4)) % 4;
  #|     const binary = atob(b64 + "=".repeat(pad));
  #|     const bytes = new Uint8Array(binary.length);
  #|     for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  #|     return bytes;
  #|   };
  #|   try {
  #|     const key = await globalThis.crypto.subtle.importKey(
  #|       "jwk",
  #|       { kty: "EC", crv, x: xB64u, y: yB64u },
  #|       { name: "ECDSA", namedCurve: crv },
  #|       false,
  #|       ["verify"],
  #|     );
  #|     return await globalThis.crypto.subtle.verify(
  #|       { name: "ECDSA", hash: hashName },
  #|       key,
  #|       b64uDecode(sigRawB64u),
  #|       b64uDecode(dataB64u),
  #|     );
  #|   } catch (_e) {
  #|     return false;
  #|   }
  #| }

///|
extern "js" fn ffi_verify_ed25519_async(
  x_b64u : String,
  sig_b64u : String,
  data_b64u : String,
) -> @js.Promise[Bool] =
  #| async (xB64u, sigB64u, dataB64u) => {
  #|   const b64uDecode = (s) => {
  #|     const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  #|     const pad = (4 - (b64.length % 4)) % 4;
  #|     const binary = atob(b64 + "=".repeat(pad));
  #|     const bytes = new Uint8Array(binary.length);
  #|     for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  #|     return bytes;
  #|   };
  #|   try {
  #|     const key = await globalThis.crypto.subtle.importKey(
  #|       "jwk",
  #|       { kty: "OKP", crv: "Ed25519", x: xB64u },
  #|       { name: "Ed25519" },
  #|       false,
  #|       ["verify"],
  #|     );
  #|     return await globalThis.crypto.subtle.verify(
  #|       { name: "Ed25519" },
  #|       key,
  #|       b64uDecode(sigB64u),
  #|       b64uDecode(dataB64u),
  #|     );
  #|   } catch (_e) {
  #|     return false;
  #|   }
  #| }

///|
extern "js" fn ffi_verify_rsa_async(
  hash_name : String,
  is_pss : Bool,
  salt_len : Int32,
  n_b64u : String,
  e_b64u : String,
  sig_b64u : String,
  data_b64u : String,
) -> @js.Promise[Bool] =
  #| async (hashName, isPss, saltLen, nB64u, eB64u, sigB64u, dataB64u) => {
  #|   const b64uDecode = (s) => {
  #|     const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  #|     const pad = (4 - (b64.length % 4)) % 4;
  #|     const binary = atob(b64 + "=".repeat(pad));
  #|     const bytes = new Uint8Array(binary.length);
  #|     for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  #|     return bytes;
  #|   };
  #|   try {
  #|     const algName = isPss ? "RSA-PSS" : "RSASSA-PKCS1-v1_5";
  #|     const key = await globalThis.crypto.subtle.importKey(
  #|       "jwk",
  #|       { kty: "RSA", n: nB64u, e: eB64u },
  #|       { name: algName, hash: hashName },
  #|       false,
  #|       ["verify"],
  #|     );
  #|     const verifyParams = isPss
  #|       ? { name: "RSA-PSS", saltLength: saltLen }
  #|       : { name: "RSASSA-PKCS1-v1_5" };
  #|     return await globalThis.crypto.subtle.verify(
  #|       verifyParams,
  #|       key,
  #|       b64uDecode(sigB64u),
  #|       b64uDecode(dataB64u),
  #|     );
  #|   } catch (_e) {
  #|     return false;
  #|   }
  #| }

///|
/// Verify a COSE public key signature asynchronously using WebCrypto API.
pub async fn verify_cose_signature_async(
  public_key : COSEPublicKey,
  signature : Bytes,
  data : Bytes,
) -> Bool {
  ffi_ensure_crypto()
  match public_key {
    EC2(k) => {
      let coord_len = ec2_coord_len(k.alg)
      let raw_sig = normalize_ecdsa_signature(signature, coord_len) catch {
        _ => return false
      }
      ffi_verify_ec_async(
        ec2_curve_name(k.alg),
        ec2_hash_name(k.alg),
        @helpers.base64url_encode(k.x),
        @helpers.base64url_encode(k.y),
        @helpers.base64url_encode(raw_sig),
        @helpers.base64url_encode(data),
      ).wait() catch {
        _ => false
      }
    }
    OKP(k) =>
      if k.alg != -8 || k.crv != 6 {
        false
      } else {
        ffi_verify_ed25519_async(
          @helpers.base64url_encode(k.x),
          @helpers.base64url_encode(signature),
          @helpers.base64url_encode(data),
        ).wait() catch {
          _ => false
        }
      }
    RSA(k) =>
      ffi_verify_rsa_async(
        rsa_hash_name(k.alg),
        rsa_is_pss(k.alg),
        rsa_salt_len(k.alg),
        @helpers.base64url_encode(k.n),
        @helpers.base64url_encode(k.e),
        @helpers.base64url_encode(signature),
        @helpers.base64url_encode(data),
      ).wait() catch {
        _ => false
      }
  }
}

///|
extern "js" fn ffi_random_bytes_b64u(length : Int32) -> String =
  #| (length) => {
  #|   const n = Math.max(0, length | 0);
  #|   const bytes = new Uint8Array(n);
  #|   if (n > 0) {
  #|     if (typeof globalThis.crypto !== "undefined" && typeof globalThis.crypto.getRandomValues === "function") {
  #|       globalThis.crypto.getRandomValues(bytes);
  #|     } else {
  #|       const nodeCrypto = require("crypto");
  #|       const buf = nodeCrypto.randomBytes(n);
  #|       bytes.set(buf);
  #|     }
  #|   }
  #|   let base64;
  #|   if (typeof Buffer !== "undefined") {
  #|     base64 = Buffer.from(bytes).toString("base64");
  #|   } else {
  #|     let str = "";
  #|     for (const b of bytes) str += String.fromCharCode(b);
  #|     base64 = btoa(str);
  #|   }
  #|   return base64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
  #| }

///|
/// Generate cryptographically secure random bytes via WebCrypto or Node.js crypto.
pub fn random_bytes(length : Int32) -> Bytes {
  if length <= 0 {
    return Bytes::make(0, b'\x00')
  }
  let b64u = ffi_random_bytes_b64u(length)
  @helpers.base64url_decode(b64u) catch {
    _ => Bytes::make(length, b'\x00')
  }
}
