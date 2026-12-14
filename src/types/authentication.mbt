///|
/// Options for authenticating with an existing credential.
/// Sent from server to browser.
#derive(Debug, Eq)
pub struct PublicKeyCredentialRequestOptionsJSON {
  /// Challenge (Base64URL-encoded)
  challenge : Base64URLString
  /// Timeout in milliseconds
  timeout : Int32?
  /// Relying party ID (domain)
  rp_id : String?
  /// Allowed credentials (if empty, allows any discoverable credential)
  allow_credentials : Array[PublicKeyCredentialDescriptor]?
  /// User verification requirement
  user_verification : UserVerification?
  /// UI hints for the browser
  hints : Array[PublicKeyCredentialHint]?
  /// Client extensions
  extensions : Json?
}

///|
/// Create a new PublicKeyCredentialRequestOptionsJSON.
pub fn PublicKeyCredentialRequestOptionsJSON::new(
  challenge : Base64URLString,
  timeout~ : Int32? = None,
  rp_id~ : String? = None,
  allow_credentials~ : Array[PublicKeyCredentialDescriptor]? = None,
  user_verification~ : UserVerification? = None,
  hints~ : Array[PublicKeyCredentialHint]? = None,
  extensions~ : Json? = None,
) -> PublicKeyCredentialRequestOptionsJSON {
  {
    challenge,
    timeout,
    rp_id,
    allow_credentials,
    user_verification,
    hints,
    extensions,
  }
}

///|
pub impl ToJson for PublicKeyCredentialRequestOptionsJSON with fn to_json(self) {
  let obj : Map[String, Json] = Map([])
  obj["challenge"] = ToJson::to_json(self.challenge)
  match self.timeout {
    Some(t) => obj["timeout"] = ToJson::to_json(t)
    None => ()
  }
  match self.rp_id {
    Some(id) => obj["rpId"] = ToJson::to_json(id)
    None => ()
  }
  match self.allow_credentials {
    Some(ac) => obj["allowCredentials"] = ToJson::to_json(ac)
    None => ()
  }
  match self.user_verification {
    Some(uv) => obj["userVerification"] = ToJson::to_json(uv)
    None => ()
  }
  match self.hints {
    Some(h) => obj["hints"] = ToJson::to_json(h)
    None => ()
  }
  match self.extensions {
    Some(e) => obj["extensions"] = e
    None => ()
  }
  Json::object(obj)
}

///|
pub impl FromJson for PublicKeyCredentialRequestOptionsJSON with fn from_json(
  json,
  path,
) {
  guard json is Object(obj) else {
    raise JsonDecodeError(
      (path, "Expected object for PublicKeyCredentialRequestOptionsJSON"),
    )
  }
  let challenge : Base64URLString = FromJson::from_json(obj["challenge"], path)
  let timeout : Int32? = match obj.get("timeout") {
    Some(t) => Some(FromJson::from_json(t, path))
    None => None
  }
  let rp_id : String? = match obj.get("rpId") {
    Some(id) => Some(FromJson::from_json(id, path))
    None => None
  }
  let allow_credentials : Array[PublicKeyCredentialDescriptor]? = match
    obj.get("allowCredentials") {
    Some(ac) => Some(FromJson::from_json(ac, path))
    None => None
  }
  let user_verification : UserVerification? = match
    obj.get("userVerification") {
    Some(uv) => Some(FromJson::from_json(uv, path))
    None => None
  }
  let hints : Array[PublicKeyCredentialHint]? = match obj.get("hints") {
    Some(h) => Some(FromJson::from_json(h, path))
    None => None
  }
  let extensions : Json? = obj.get("extensions")
  {
    challenge,
    timeout,
    rp_id,
    allow_credentials,
    user_verification,
    hints,
    extensions,
  }
}

///|
/// Authenticator assertion response from the browser (authentication).
#derive(Debug, Eq)
pub struct AuthenticatorAssertionResponseJSON {
  /// Base64URL-encoded client data JSON
  client_data_json : Base64URLString
  /// Base64URL-encoded authenticator data
  authenticator_data : Base64URLString
  /// Base64URL-encoded signature
  signature : Base64URLString
  /// Base64URL-encoded user handle (if present)
  user_handle : Base64URLString?
}

///|
pub impl ToJson for AuthenticatorAssertionResponseJSON with fn to_json(self) {
  let obj : Map[String, Json] = Map([])
  obj["clientDataJSON"] = ToJson::to_json(self.client_data_json)
  obj["authenticatorData"] = ToJson::to_json(self.authenticator_data)
  obj["signature"] = ToJson::to_json(self.signature)
  match self.user_handle {
    Some(uh) => obj["userHandle"] = ToJson::to_json(uh)
    None => ()
  }
  Json::object(obj)
}

///|
pub impl FromJson for AuthenticatorAssertionResponseJSON with fn from_json(
  json,
  path,
) {
  guard json is Object(obj) else {
    raise JsonDecodeError(
      (path, "Expected object for AuthenticatorAssertionResponseJSON"),
    )
  }
  let client_data_json : Base64URLString = FromJson::from_json(
    obj["clientDataJSON"],
    path,
  )
  let authenticator_data : Base64URLString = FromJson::from_json(
    obj["authenticatorData"],
    path,
  )
  let signature : Base64URLString = FromJson::from_json(obj["signature"], path)
  let user_handle : Base64URLString? = match obj.get("userHandle") {
    Some(uh) if uh is Null => None
    Some(uh) => Some(FromJson::from_json(uh, path))
    None => None
  }
  { client_data_json, authenticator_data, signature, user_handle, }
}

///|
/// Authentication response from the browser.
#derive(Debug, Eq)
pub struct AuthenticationResponseJSON {
  /// Base64URL-encoded credential ID
  id : Base64URLString
  /// Base64URL-encoded raw credential ID
  raw_id : Base64URLString
  /// Assertion response
  response : AuthenticatorAssertionResponseJSON
  /// Authenticator attachment used
  authenticator_attachment : AuthenticatorAttachment?
  /// Client extension results
  client_extension_results : Json
  /// Credential type (always "public-key")
  type_ : PublicKeyCredentialType
}

///|
pub impl ToJson for AuthenticationResponseJSON with fn to_json(self) {
  let obj : Map[String, Json] = Map([])
  obj["id"] = ToJson::to_json(self.id)
  obj["rawId"] = ToJson::to_json(self.raw_id)
  obj["response"] = ToJson::to_json(self.response)
  match self.authenticator_attachment {
    Some(a) => obj["authenticatorAttachment"] = ToJson::to_json(a)
    None => ()
  }
  obj["clientExtensionResults"] = self.client_extension_results
  obj["type"] = ToJson::to_json(self.type_)
  Json::object(obj)
}

///|
pub impl FromJson for AuthenticationResponseJSON with fn from_json(json, path) {
  guard json is Object(obj) else {
    raise JsonDecodeError(
      (path, "Expected object for AuthenticationResponseJSON"),
    )
  }
  let id : Base64URLString = FromJson::from_json(obj["id"], path)
  let raw_id : Base64URLString = FromJson::from_json(obj["rawId"], path)
  let response : AuthenticatorAssertionResponseJSON = FromJson::from_json(
    obj["response"],
    path,
  )
  let authenticator_attachment : AuthenticatorAttachment? = match
    obj.get("authenticatorAttachment") {
    Some(a) => Some(FromJson::from_json(a, path))
    None => None
  }
  let client_extension_results : Json = match
    obj.get("clientExtensionResults") {
    Some(r) => r
    None => Json::object({})
  }
  let type_ : PublicKeyCredentialType = FromJson::from_json(obj["type"], path)
  {
    id,
    raw_id,
    response,
    authenticator_attachment,
    client_extension_results,
    type_,
  }
}
