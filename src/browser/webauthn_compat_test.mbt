///|
/// Tests for WebAuthn Signal API (send_signal), options overrides, and free-form transports.

///|
extern "js" fn ffi_test_install_signal_mock_for(
  key : String,
  reject_name : String,
) -> Unit =
  #| (key, rejectName) => {
  #|   globalThis[key] = [];
  #|   function PublicKeyCredentialMock() {}
  #|   const makeHandler = (method) => async (payload) => {
  #|     globalThis[key].push({ method, payload });
  #|     if (rejectName) {
  #|       const err = new Error("mock failure");
  #|       err.name = rejectName;
  #|       throw err;
  #|     }
  #|   };
  #|   PublicKeyCredentialMock.signalUnknownCredential = makeHandler("signalUnknownCredential");
  #|   PublicKeyCredentialMock.signalAllAcceptedCredentials = makeHandler("signalAllAcceptedCredentials");
  #|   PublicKeyCredentialMock.signalCurrentUserDetails = makeHandler("signalCurrentUserDetails");
  #|   globalThis.PublicKeyCredential = PublicKeyCredentialMock;
  #| }

///|
extern "js" fn ffi_test_clear_public_key_credential() -> Unit =
  #| () => {
  #|   delete globalThis.PublicKeyCredential;
  #| }

///|
extern "js" fn ffi_test_get_json_key(key : String) -> String =
  #| (key) => JSON.stringify(globalThis[key] || null)

///|
extern "js" fn ffi_test_install_override_create_mock(key : String) -> Unit =
  #| (key) => {
  #|   const encoder = new TextEncoder();
  #|   function PublicKeyCredentialMock() {}
  #|   globalThis.PublicKeyCredential = PublicKeyCredentialMock;
  #|   if (!globalThis.navigator) {
  #|     globalThis.navigator = {};
  #|   }
  #|   if (!globalThis.navigator.credentials) {
  #|     globalThis.navigator.credentials = {};
  #|   }
  #|   globalThis.navigator.credentials.create = async (opts) => {
  #|     globalThis[key] = {
  #|       mediation: opts.mediation,
  #|       timeout: opts.publicKey?.timeout,
  #|     };
  #|     return {
  #|       id: "cred-override",
  #|       rawId: encoder.encode("raw-override").buffer,
  #|       type: "public-key",
  #|       response: {
  #|         clientDataJSON: encoder.encode('{"type":"webauthn.create"}').buffer,
  #|         attestationObject: encoder.encode("att").buffer,
  #|         getTransports: () => ["internal", "custom-future-transport"],
  #|       },
  #|       getClientExtensionResults: () => ({}),
  #|     };
  #|   };
  #| }

///|
extern "js" fn ffi_test_install_override_get_mock(key : String) -> Unit =
  #| (key) => {
  #|   const encoder = new TextEncoder();
  #|   function PublicKeyCredentialMock() {}
  #|   globalThis.PublicKeyCredential = PublicKeyCredentialMock;
  #|   if (!globalThis.navigator) {
  #|     globalThis.navigator = {};
  #|   }
  #|   if (!globalThis.navigator.credentials) {
  #|     globalThis.navigator.credentials = {};
  #|   }
  #|   globalThis.navigator.credentials.get = async (opts) => {
  #|     globalThis[key] = {
  #|       mediation: opts.mediation,
  #|       timeout: opts.publicKey?.timeout,
  #|     };
  #|     return {
  #|       id: "cred-override",
  #|       rawId: encoder.encode("raw-override").buffer,
  #|       type: "public-key",
  #|       response: {
  #|         clientDataJSON: encoder.encode('{"type":"webauthn.get"}').buffer,
  #|         authenticatorData: encoder.encode("auth").buffer,
  #|         signature: encoder.encode("sig").buffer,
  #|       },
  #|       getClientExtensionResults: () => ({}),
  #|     };
  #|   };
  #| }

///|
async test "send_signal_not_supported" {
  ffi_test_clear_public_key_credential()
  let unsupported = @browser.send_signal(
    @browser.SignalRequest::UnknownCredential(
      rp_id="example.com",
      credential_id=@types.Base64URLString::new("cred-1"),
    ),
  )
  assert_true(unsupported is Err(@browser.BrowserError::NotSupported(_)))
}

///|
async test "send_signal_unknown_credential" {
  let key = "__sig_unknown"
  ffi_test_install_signal_mock_for(key, "")
  let res = @browser.send_signal(
    @browser.SignalRequest::UnknownCredential(
      rp_id="example.com",
      credential_id=@types.Base64URLString::new("cred-unknown"),
    ),
  )
  assert_true(res is Ok(_))
  let calls = @json.parse(ffi_test_get_json_key(key))
  match calls {
    Array(items) => {
      assert_eq(items.length(), 1)
      match items[0] {
        Object(m) =>
          assert_eq(m["method"], Json::string("signalUnknownCredential"))
        _ => panic()
      }
    }
    _ => panic()
  }
}

///|
async test "send_signal_all_accepted_credentials" {
  let key = "__sig_accepted"
  ffi_test_install_signal_mock_for(key, "")
  let res = @browser.send_signal(
    @browser.SignalRequest::AllAcceptedCredentials(
      rp_id="example.com",
      user_id=@types.Base64URLString::new("user-1"),
      all_accepted_credential_ids=[
        @types.Base64URLString::new("cred-a"),
        @types.Base64URLString::new("cred-b"),
      ],
    ),
  )
  assert_true(res is Ok(_))
  let calls = @json.parse(ffi_test_get_json_key(key))
  match calls {
    Array(items) => {
      assert_eq(items.length(), 1)
      match items[0] {
        Object(m) =>
          assert_eq(m["method"], Json::string("signalAllAcceptedCredentials"))
        _ => panic()
      }
    }
    _ => panic()
  }
}

///|
async test "send_signal_current_user_details" {
  let key = "__sig_user"
  ffi_test_install_signal_mock_for(key, "")
  let res = @browser.send_signal(
    @browser.SignalRequest::CurrentUserDetails(
      rp_id="example.com",
      user_id=@types.Base64URLString::new("user-1"),
      name="alice@example.com",
      display_name="Alice",
    ),
  )
  assert_true(res is Ok(_))
  let calls = @json.parse(ffi_test_get_json_key(key))
  match calls {
    Array(items) => {
      assert_eq(items.length(), 1)
      match items[0] {
        Object(m) =>
          assert_eq(m["method"], Json::string("signalCurrentUserDetails"))
        _ => panic()
      }
    }
    _ => panic()
  }
}

///|
async test "send_signal_dom_error" {
  let key = "__sig_err"
  ffi_test_install_signal_mock_for(key, "UnknownError")
  let dom_err = @browser.send_signal(
    @browser.SignalRequest::UnknownCredential(
      rp_id="example.com",
      credential_id=@types.Base64URLString::new("cred-1"),
    ),
  )
  assert_true(dom_err is Err(@browser.BrowserError::DomError(_)))
}

///|
async test "start_registration_override_options_and_freeform_transport" {
  let key = "__override_create"
  ffi_test_install_override_create_mock(key)
  let reg_opts = @types.PublicKeyCredentialCreationOptionsJSON::new(
    @types.RelyingParty::new("Test RP", id=Some("example.com")),
    @types.PublicKeyCredentialUserEntity::new("dXNlcg", "alice", "Alice"),
    @types.Base64URLString::new("Y2hhbGxlbmdl"),
    [@types.PublicKeyCredentialParameters::new(@types.COSEAlgorithm::ES256)],
  )
  let create_override = @json.parse(
    "{\"mediation\":\"immediate\",\"publicKey\":{\"timeout\":15000}}",
  )
  let reg_input = @browser.StartRegistrationInput::new(
    reg_opts,
    override_create_options=Some(create_override),
  )
  let reg_res = @browser.start_registration(reg_input)
  guard reg_res is Ok(reg_val) else { panic() }
  assert_eq(
    reg_val.response.transports,
    Some([
      @types.AuthenticatorTransport::Internal,
      @types.AuthenticatorTransport::Other("custom-future-transport"),
    ]),
  )
  let captured_create = @json.parse(ffi_test_get_json_key(key))
  match captured_create {
    Object(m) => {
      assert_eq(m["mediation"], Json::string("immediate"))
      assert_eq(m["timeout"], Json::number(15000.0))
    }
    _ => panic()
  }
}

///|
async test "start_authentication_override_options" {
  let key = "__override_get"
  ffi_test_install_override_get_mock(key)
  let auth_opts = @types.PublicKeyCredentialRequestOptionsJSON::new(
    @types.Base64URLString::new("Y2hhbGxlbmdl"),
    rp_id=Some("example.com"),
  )
  let get_override = @json.parse(
    "{\"mediation\":\"immediate\",\"publicKey\":{\"timeout\":20000}}",
  )
  let auth_input = @browser.StartAuthenticationInput::new(
    auth_opts,
    override_get_options=Some(get_override),
  )
  let auth_res = @browser.start_authentication(auth_input)
  assert_true(auth_res is Ok(_))
  let captured_get = @json.parse(ffi_test_get_json_key(key))
  match captured_get {
    Object(m) => {
      assert_eq(m["mediation"], Json::string("immediate"))
      assert_eq(m["timeout"], Json::number(20000.0))
    }
    _ => panic()
  }
}
