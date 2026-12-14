///|
/// Public key credential information for verification.
#derive(Debug, Eq)
pub struct WebAuthnCredential {
  id : Base64URLString
  public_key : Bytes
  counter : UInt32
  transports : Array[AuthenticatorTransport]?
}

///|
/// Relying Party entity information.
#derive(Debug, Eq, ToJson, FromJson)
pub struct RelyingParty {
  id : String?
  name : String
}

///|
/// Create a new RelyingParty.
pub fn RelyingParty::new(name : String, id~ : String? = None) -> RelyingParty {
  { id, name, }
}

///|
/// User entity information for credential creation.
#derive(Debug, Eq)
pub struct PublicKeyCredentialUserEntity {
  id : String
  name : String
  display_name : String
}

///|
/// Create a new PublicKeyCredentialUserEntity.
pub fn PublicKeyCredentialUserEntity::new(
  id : String,
  name : String,
  display_name : String,
) -> PublicKeyCredentialUserEntity {
  { id, name, display_name, }
}

///|
pub impl ToJson for PublicKeyCredentialUserEntity with fn to_json(self) {
  let obj : Map[String, Json] = Map([])
  obj["id"] = ToJson::to_json(self.id)
  obj["name"] = ToJson::to_json(self.name)
  obj["displayName"] = ToJson::to_json(self.display_name)
  Json::object(obj)
}

///|
pub impl FromJson for PublicKeyCredentialUserEntity with fn from_json(
  json,
  path,
) {
  guard json is Object(obj) else {
    raise JsonDecodeError((path, "Expected object"))
  }
  let id : String = FromJson::from_json(obj["id"], path)
  let name : String = FromJson::from_json(obj["name"], path)
  let display_name : String = FromJson::from_json(obj["displayName"], path)
  { id, name, display_name, }
}

///|
/// Public key credential parameters.
#derive(Debug, Eq)
pub struct PublicKeyCredentialParameters {
  type_ : PublicKeyCredentialType
  alg : COSEAlgorithm
}

///|
/// Create a new PublicKeyCredentialParameters.
pub fn PublicKeyCredentialParameters::new(
  alg : COSEAlgorithm,
) -> PublicKeyCredentialParameters {
  { type_: PublicKeyCredentialType::PublicKey, alg, }
}

///|
pub impl ToJson for PublicKeyCredentialParameters with fn to_json(self) {
  let obj : Map[String, Json] = Map([])
  obj["type"] = ToJson::to_json(self.type_)
  obj["alg"] = ToJson::to_json(self.alg)
  Json::object(obj)
}

///|
pub impl FromJson for PublicKeyCredentialParameters with fn from_json(
  json,
  path,
) {
  guard json is Object(obj) else {
    raise JsonDecodeError((path, "Expected object"))
  }
  let type_ : PublicKeyCredentialType = FromJson::from_json(obj["type"], path)
  let alg : COSEAlgorithm = FromJson::from_json(obj["alg"], path)
  { type_, alg, }
}

///|
/// Descriptor for an existing credential.
#derive(Debug, Eq)
pub struct PublicKeyCredentialDescriptor {
  id : Base64URLString
  type_ : PublicKeyCredentialType
  transports : Array[AuthenticatorTransport]?
}

///|
/// Create a new PublicKeyCredentialDescriptor.
pub fn PublicKeyCredentialDescriptor::new(
  id : Base64URLString,
  transports~ : Array[AuthenticatorTransport]? = None,
) -> PublicKeyCredentialDescriptor {
  { id, type_: PublicKeyCredentialType::PublicKey, transports, }
}

///|
pub impl ToJson for PublicKeyCredentialDescriptor with fn to_json(self) {
  let obj : Map[String, Json] = Map([])
  obj["id"] = ToJson::to_json(self.id)
  obj["type"] = ToJson::to_json(self.type_)
  match self.transports {
    Some(t) => obj["transports"] = ToJson::to_json(t)
    None => ()
  }
  Json::object(obj)
}

///|
pub impl FromJson for PublicKeyCredentialDescriptor with fn from_json(
  json,
  path,
) {
  guard json is Object(obj) else {
    raise JsonDecodeError((path, "Expected object"))
  }
  let id : Base64URLString = FromJson::from_json(obj["id"], path)
  let type_ : PublicKeyCredentialType = FromJson::from_json(obj["type"], path)
  let transports : Array[AuthenticatorTransport]? = match
    obj.get("transports") {
    Some(t) => Some(FromJson::from_json(t, path))
    None => None
  }
  { id, type_, transports, }
}

///|
/// Authenticator selection criteria.
#derive(Debug, Eq)
pub struct AuthenticatorSelectionCriteria {
  authenticator_attachment : AuthenticatorAttachment?
  resident_key : ResidentKey?
  require_resident_key : Bool?
  user_verification : UserVerification?
}

///|
pub impl ToJson for AuthenticatorSelectionCriteria with fn to_json(self) {
  let obj : Map[String, Json] = Map([])
  match self.authenticator_attachment {
    Some(a) => obj["authenticatorAttachment"] = ToJson::to_json(a)
    None => ()
  }
  match self.resident_key {
    Some(r) => obj["residentKey"] = ToJson::to_json(r)
    None => ()
  }
  match self.require_resident_key {
    Some(r) => obj["requireResidentKey"] = ToJson::to_json(r)
    None => ()
  }
  match self.user_verification {
    Some(u) => obj["userVerification"] = ToJson::to_json(u)
    None => ()
  }
  Json::object(obj)
}

///|
pub impl FromJson for AuthenticatorSelectionCriteria with fn from_json(
  json,
  path,
) {
  guard json is Object(obj) else {
    raise JsonDecodeError((path, "Expected object"))
  }
  let authenticator_attachment : AuthenticatorAttachment? = match
    obj.get("authenticatorAttachment") {
    Some(a) => Some(FromJson::from_json(a, path))
    None => None
  }
  let resident_key : ResidentKey? = match obj.get("residentKey") {
    Some(r) => Some(FromJson::from_json(r, path))
    None => None
  }
  let require_resident_key : Bool? = match obj.get("requireResidentKey") {
    Some(r) => Some(FromJson::from_json(r, path))
    None => None
  }
  let user_verification : UserVerification? = match
    obj.get("userVerification") {
    Some(u) => Some(FromJson::from_json(u, path))
    None => None
  }
  {
    authenticator_attachment,
    resident_key,
    require_resident_key,
    user_verification,
  }
}
