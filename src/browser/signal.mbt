///|
/// WebAuthn Signal API support (SimpleWebAuthn v14 `sendSignal()`).
///
/// Allows relying parties to notify authenticators / password managers about:
/// - Unknown/deleted credentials (`signalUnknownCredential`)
/// - Accepted credential IDs for a user (`signalAllAcceptedCredentials`)
/// - Updated username / displayName (`signalCurrentUserDetails`)

///|
/// Signal payload variants for `send_signal()`.
#derive(Debug, Eq)
pub(all) enum SignalRequest {
  /// Notify the browser that a credential ID is no longer recognized by the RP.
  UnknownCredential(rp_id~ : String, credential_id~ : @types.Base64URLString)
  /// Notify the browser of the complete list of accepted credential IDs for a user.
  AllAcceptedCredentials(
    rp_id~ : String,
    user_id~ : @types.Base64URLString,
    all_accepted_credential_ids~ : Array[@types.Base64URLString],
  )
  /// Notify the browser of updated username and display name for a user.
  CurrentUserDetails(
    rp_id~ : String,
    user_id~ : @types.Base64URLString,
    name~ : String,
    display_name~ : String,
  )
}

///|
extern "js" fn ffi_send_signal(
  kind : String,
  payload_json : String,
) -> @js.Promise[String] =
  #| async (kind, payload_json) => {
  #|   const ok = () => JSON.stringify({ ok: true, value: null });
  #|   const err = (code, message) => JSON.stringify({ ok: false, code, message });
  #|
  #|   const credential = typeof globalThis !== "undefined"
  #|     ? globalThis.PublicKeyCredential
  #|     : undefined;
  #|   if (typeof credential !== "function") {
  #|     return err("not_supported", "WebAuthn is not supported in this browser");
  #|   }
  #|
  #|   const methodMap = {
  #|     unknown_credential: "signalUnknownCredential",
  #|     all_accepted_credentials: "signalAllAcceptedCredentials",
  #|     current_user_details: "signalCurrentUserDetails",
  #|   };
  #|   const methodName = methodMap[kind];
  #|   if (!methodName || typeof credential[methodName] !== "function") {
  #|     return err("not_supported", `Browser does not support PublicKeyCredential.${methodName || kind}`);
  #|   }
  #|
  #|   try {
  #|     const payload = JSON.parse(payload_json);
  #|     await credential[methodName](payload);
  #|     return ok();
  #|   } catch (error) {
  #|     const name = error && error.name ? String(error.name) : "Error";
  #|     const message = error && error.message ? String(error.message) : "Unknown error";
  #|     if (name === "NotSupportedError" || name === "SecurityError") {
  #|       return err("not_supported", message);
  #|     }
  #|     return err("dom_error", `${name}: ${message}`);
  #|   }
  #| };

///|
/// Send a WebAuthn Signal API notification to the browser's authenticator manager.
pub async fn send_signal(signal : SignalRequest) -> Result[Unit, BrowserError] {
  let (kind, payload) = match signal {
    UnknownCredential(rp_id~, credential_id~) => {
      let obj : Map[String, Json] = Map([])
      obj["rpId"] = ToJson::to_json(rp_id)
      obj["credentialId"] = ToJson::to_json(credential_id)
      ("unknown_credential", Json::object(obj).stringify())
    }
    AllAcceptedCredentials(rp_id~, user_id~, all_accepted_credential_ids~) => {
      let obj : Map[String, Json] = Map([])
      obj["rpId"] = ToJson::to_json(rp_id)
      obj["userId"] = ToJson::to_json(user_id)
      obj["allAcceptedCredentialIds"] = ToJson::to_json(
        all_accepted_credential_ids,
      )
      ("all_accepted_credentials", Json::object(obj).stringify())
    }
    CurrentUserDetails(rp_id~, user_id~, name~, display_name~) => {
      let obj : Map[String, Json] = Map([])
      obj["rpId"] = ToJson::to_json(rp_id)
      obj["userId"] = ToJson::to_json(user_id)
      obj["name"] = ToJson::to_json(name)
      obj["displayName"] = ToJson::to_json(display_name)
      ("current_user_details", Json::object(obj).stringify())
    }
  }
  let raw_result = ffi_send_signal(kind, payload).wait() catch {
    _ => return Err(Unknown("Browser signal bridge failed"))
  }
  match parse_browser_result(raw_result) {
    Ok(_) => Ok(())
    Err(error) => Err(error)
  }
}
