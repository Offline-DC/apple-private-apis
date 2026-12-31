use std::{collections::HashMap, str::FromStr, sync::Arc, time::{Duration, SystemTime}};

// use crate::anisette::AnisetteData;
use crate::{anisette::AnisetteData, Error};
use aes::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use omnisette::{AnisetteClient, AnisetteProvider, ArcAnisetteClient, LoginClientInfo};
use plist::{Data, Dictionary, Value};
use reqwest::{
    header::{HeaderMap, HeaderName, HeaderValue}, Certificate, Client, ClientBuilder, Proxy, Response
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::json;
use sha2::{Digest, Sha256};
use srp::{
    client::{SrpClient, SrpClientVerifier},
    groups::G_2048,
};
use log::{debug, error, info, warn};
use tokio::sync::Mutex;
use uuid::Uuid;

const GSA_ENDPOINT: &str = "https://gsa.apple.com/grandslam/GsService2";
const APPLE_ROOT: &[u8] = include_bytes!("./apple_root.der");

#[derive(Debug, Serialize, Deserialize)]
pub struct InitRequestBody {
    #[serde(rename = "A2k")]
    a_pub: plist::Value,
    cpd: plist::Dictionary,
    #[serde(rename = "o")]
    operation: String,
    ps: Vec<String>,
    #[serde(rename = "u")]
    username: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct RequestHeader {
    #[serde(rename = "Version")]
    version: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct InitRequest {
    #[serde(rename = "Header")]
    header: RequestHeader,
    #[serde(rename = "Request")]
    request: InitRequestBody,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ChallengeRequestBody {
    #[serde(rename = "M1")]
    m: plist::Value,
    cpd: plist::Dictionary,
    c: String,
    #[serde(rename = "o")]
    operation: String,
    #[serde(rename = "u")]
    username: String,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct ChallengeRequest {
    #[serde(rename = "Header")]
    header: RequestHeader,
    #[serde(rename = "Request")]
    request: ChallengeRequestBody,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuthTokenRequestBody {
    app: Vec<String>,
    c: plist::Value,
    cpd: plist::Dictionary,
    #[serde(rename = "o")]
    operation: String,
    t: String,
    u: String,
    checksum: plist::Value,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuthTokenRequest {
    #[serde(rename = "Header")]
    header: RequestHeader,
    #[serde(rename = "Request")]
    request: AuthTokenRequestBody,
}

pub fn bin_deserialize_opt_vec<'de, D>(d: D) -> Result<Option<Vec<u8>>, D::Error>
where
    D: Deserializer<'de>,
{
    let s: Option<Data> = Deserialize::deserialize(d)?;
    Ok(s.map(|i| i.into()))
}

pub fn bin_serialize_opt_vec<S>(x: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    x.clone().map(|i| Data::new(i)).serialize(s)
}

pub fn bin_serialize<S>(x: &[u8], s: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    s.serialize_bytes(x)
}

pub fn bin_deserialize<'de, D>(d: D) -> Result<Vec<u8>, D::Error>
where
    D: Deserializer<'de>,
{
    let s: Data = Deserialize::deserialize(d)?;
    Ok(s.into())
}

#[derive(Serialize, Deserialize, Default)]
pub struct PersistAccountData {
    pub username: String,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    
    #[serde(serialize_with = "bin_serialize_opt_vec", deserialize_with = "bin_deserialize_opt_vec", default)]
    pub hashed_password: Option<Vec<u8>>,
    pub continuation_key: Option<String>,
    pub password_reset_key: Option<String>,
    pub postdata_done: Option<bool>,
    
    pub tokens: HashMap<String, FetchedToken>,
    pub adsid: String,
    pub dsid: u64,
    pub acname: String,
}

impl PersistAccountData {
    fn parse_pet_header(&mut self, data: &str) {
        let decoded = String::from_utf8(base64::decode(data).unwrap()).unwrap();
        self.tokens.insert("com.apple.gs.idms.pet".to_string(), FetchedToken { token: decoded.split(":").nth(1).unwrap().to_string(), expiration: SystemTime::now() + Duration::from_secs(decoded.split(":").nth(2).map(|a| a.parse::<u64>().expect("Bad pet format")).unwrap_or(300)) });
    }

    fn parse_hb_header(&mut self, data: &str) {
        let decoded = String::from_utf8(base64::decode(data).unwrap()).unwrap();
        self.tokens.insert("com.apple.gs.idms.hb".to_string(), FetchedToken { token: decoded.split(":").nth(1).unwrap().to_string(), expiration: SystemTime::now() + Duration::from_millis(decoded.split(":").nth(2).map(|a| a.parse::<u64>().expect("Bad hb format")).unwrap_or(300000)) });
    }

    fn parse_ck_header(&mut self, data: &str) {
        let decoded = String::from_utf8(base64::decode(data).unwrap()).unwrap();
        self.continuation_key = Some(decoded.split(":").next().unwrap().to_string());
    }

    fn parse_prk_header(&mut self, data: &str) {
        let decoded = String::from_utf8(base64::decode(data).unwrap()).unwrap();
        self.password_reset_key = Some(decoded.split(":").next().unwrap().to_string());
    }
}

#[derive(Serialize, Deserialize)]
pub struct FetchedToken {
    token: String,
    expiration: SystemTime,
}

pub struct AppleAccount<T: AnisetteProvider> {
    //TODO: move this to omnisette
    pub anisette: ArcAnisetteClient<T>,
    pub client_info: LoginClientInfo,
    // pub spd:  Option<plist::Dictionary>,
    //mutable spd
    spd: Option<plist::Dictionary>,
    client: Client,
    pub persisted: Option<PersistAccountData>,
    pub update_persist: Box<dyn FnMut(&PersistAccountData) + Send + Sync>,
}

#[derive(Serialize)]
pub struct CircleSendMessage {
    pub atxid: String,
    pub circlestep: u32,
    pub idmsdata: Option<String>,
    pub pakedata: Option<String>,
    pub ptkn: String,
    pub ec: Option<i32>,
}

#[derive(Clone)]
pub struct AppToken {
    pub app_tokens: plist::Dictionary,
    pub auth_token: String,
    pub app: String,
}
//Just make it return a custom enum, with LoggedIn(account: AppleAccount) or Needs2FA(FinishLoginDel: fn(i32) -> TFAResponse)
#[repr(C)]
#[derive(Debug)]
pub enum LoginState {
    LoggedIn,
    // NeedsSMS2FASent(Send2FAToDevices),
    NeedsDevice2FA,
    Needs2FAVerification,
    NeedsSMS2FA,
    NeedsSMS2FAVerification(VerifyBody),
    
    NeedsFSAVerification(AuthenticationFSAChallenge),

    NeedsExtraStep(String),
    NeedsLogin,
}

#[derive(Serialize, Debug, Clone)]
struct VerifyCode {
    code: String,
}

#[derive(Serialize, Debug, Clone)]
#[repr(C)]
struct PhoneNumber {
    id: u32
}

#[derive(Serialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
#[repr(C)]
pub struct VerifyBody {
    phone_number: PhoneNumber,
    mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    security_code: Option<VerifyCode>
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum GenerateVerificationTokenRequest {
    Passkey {
        client_data_hash: String,
    }
}

#[derive(Deserialize)]
pub struct CircleResponse {
    pub sid: Option<String>,
}

#[repr(C)]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedPhoneNumber {
    pub number_with_dial_code: String,
    pub last_two_digits: String,
    pub push_mode: String,
    pub id: u32
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticationFSAChallenge {
    pub challenge: String,
    pub key_handles: Vec<String>,
    pub rp_id: String,
    pub allowed_credentials: String,
}

#[derive(Serialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticationFSAResponse {
    pub challenge: String,
    pub client_data: String,
    pub signature_data: String,
    pub authenticator_data: String,
    #[serde(rename = "credentialID")]
    pub credential_id: String,
    pub user_handle: String, // ALWAYS EMPTY STRING
    pub rp_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticationExtras {
    #[serde(default)]
    pub trusted_phone_numbers: Vec<TrustedPhoneNumber>,
    pub recovery_url: Option<String>,
    pub cant_use_phone_number_url: Option<String>,
    pub dont_have_access_url: Option<String>,
    pub recovery_web_url: Option<String>,
    pub repair_phone_number_url: Option<String>,
    pub repair_phone_number_web_url: Option<String>,
    #[serde(skip)]
    pub new_state: Option<LoginState>,
    
    // FSA 
    pub account_name: Option<String>,
    #[serde(default)]
    pub key_names: Vec<String>,
    pub fsa_challenge: Option<AuthenticationFSAChallenge>,
}

pub struct CompanionDeviceInfo {
    pub machine_id: String,
    pub routing_info: String,
    pub otp: String,
    pub client_info: String,
    pub device_id: String,
    pub prk: String,
}

impl CompanionDeviceInfo {
    fn headers(&self, headers: &mut HeaderMap) {
        headers.insert("X-Apple-I-Companion-MD-RINFO", HeaderValue::from_str(&self.routing_info).unwrap());
        headers.insert("X-Apple-I-Companion-MD-M", HeaderValue::from_str(&self.machine_id).unwrap());
        headers.insert("X-Apple-I-Companion-MD", HeaderValue::from_str(&self.otp).unwrap());
        headers.insert("X-MMe-Companion-Client-Info", HeaderValue::from_str(&self.client_info).unwrap());
    }
    
    pub fn companion_body(&self) -> Vec<(&'static str, &str)> {
        vec![
            ("X-Apple-I-Companion-MD-RINFO", &self.routing_info),
            ("X-Apple-I-Companion-MD-M", &self.machine_id),
            ("X-Apple-I-Companion-MD", &self.otp),
            ("X-Mme-Companion-Device-Id", &self.device_id),
            ("X-Apple-I-PRK", &self.prk),
        ]
    }
}

// impl Send2FAToDevices {
//     pub fn send_2fa_to_devices(&self) -> LoginResponse {
//         self.account.send_2fa_to_devices().unwrap()
//     }
// }

// impl Verify2FA {
//     pub fn verify_2fa(&self, tfa_code: &str) -> LoginResponse {
//         self.account.verify_2fa(&tfa_code).unwrap()
//     }
// }

async fn parse_response(res: Result<Response, reqwest::Error>) -> Result<plist::Dictionary, crate::Error> {
    let res = res?;
    let status = res.status().as_u16();
    let body = res.text().await?;
    parse_gsa_body(status, &body)
}

/// Parses a GrandSlam (`GsService2`) reply body into its `Response` dictionary.
///
/// Apple (or a network in front of it) sometimes answers sign-in with an HTML page
/// instead of a plist. Before this check the serde error was all that reached the
/// phone (`Failed to parse a plist Serde("invalid type: string \"<html>\" ...")`),
/// so the logs could never say whether it was throttling or something else.
/// We now name the HTTP status and the page title. The message keeps the
/// "Failed to parse a plist" and "<html" wording the app matches on
/// (Offline-DC/matrix-app#55).
fn parse_gsa_body(status: u16, body: &str) -> Result<plist::Dictionary, crate::Error> {
    if looks_like_html(body) {
        let page = html_page_summary(body);
        // The full visible text goes to the log only, so a smart txt export shows what the
        // page said; the error (and the on-screen card) carries just the status and title.
        log::warn!(
            "GSA returned HTTP {status} with an HTML page instead of a plist: title=\"{page}\" text=\"{}\"",
            html_page_text(body)
        );
        return Err(crate::Error::HtmlInsteadOfPlist { status, page });
    }
    let res: plist::Dictionary = plist::from_bytes(body.as_bytes())?;
    // A plist without "Response" used to panic here; report it as a parse failure instead.
    let res: plist::Value = res.get("Response").ok_or(crate::Error::Parse)?.to_owned();
    match res {
        plist::Value::Dictionary(dict) => Ok(dict),
        _ => Err(crate::Error::Parse),
    }
}

fn looks_like_html(body: &str) -> bool {
    let head: String = body.trim_start().chars().take(256).collect::<String>().to_ascii_lowercase();
    if !head.starts_with('<') || head.starts_with("<plist") || head.contains("<!doctype plist") {
        return false;
    }
    head.starts_with("<html") || head.starts_with("<!doctype html") || head.contains("<html")
}

/// The page's `<title>` (one line, quotes and control characters removed, at most 80 chars),
/// or "(no title)". Never the raw body: a page without a title could carry scripts or tokens,
/// and this text goes to the log and to the sign-in error on the phone.
fn html_page_summary(body: &str) -> String {
    let lower = body.to_ascii_lowercase();
    let title = match (lower.find("<title>"), lower.find("</title>")) {
        (Some(a), Some(b)) if b > a + 7 => &body[a + 7..b],
        _ => return "(no title)".to_string(),
    };
    let clean: String = title.chars().filter(|c| !c.is_control() && *c != '"').collect();
    let one_line = clean.split_whitespace().collect::<Vec<_>>().join(" ");
    if one_line.is_empty() { return "(no title)".to_string(); }
    one_line.chars().take(80).collect()
}

/// The visible words of an HTML page, for the log only (never the on-screen error):
/// `<script>`/`<style>` contents and all tags removed, common entities decoded,
/// whitespace collapsed, capped at 400 chars. Lets a smart txt export show what
/// Apple's page actually said (e.g. "500 Internal Server Error") without copying
/// scripts or tokens into customer logs (Offline-DC/matrix-app#55).
fn html_page_text(body: &str) -> String {
    const MAX: usize = 400;
    // ASCII lower-casing keeps byte offsets identical to `body`.
    let lower = body.to_ascii_lowercase();
    let mut out = String::new();
    let mut i = 0;
    while i < body.len() {
        let rest = &lower[i..];
        if rest.starts_with("<script") || rest.starts_with("<style") {
            let close = if rest.starts_with("<script") { "</script" } else { "</style" };
            match rest.find(close) {
                Some(end) => {
                    let after = i + end;
                    i = match lower[after..].find('>') { Some(gt) => after + gt + 1, None => body.len() };
                }
                None => break, // unclosed: drop everything after it
            }
            out.push(' ');
        } else if rest.starts_with('<') {
            i = match rest.find('>') { Some(gt) => i + gt + 1, None => body.len() };
            out.push(' ');
        } else {
            let next = rest.find('<').map(|n| i + n).unwrap_or(body.len());
            out.push_str(&body[i..next]);
            i = next;
        }
    }
    let decoded = out
        .replace("&nbsp;", " ").replace("&lt;", "<").replace("&gt;", ">")
        .replace("&quot;", "\"").replace("&#39;", "'").replace("&amp;", "&");
    let one_line = decoded.split_whitespace().collect::<Vec<_>>().join(" ");
    if one_line.chars().count() <= MAX {
        one_line
    } else {
        let mut cut: String = one_line.chars().take(MAX - 1).collect();
        cut.push('…');
        cut
    }
}

#[cfg(test)]
mod gsa_body_tests {
    use super::parse_gsa_body;

    const OK_PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Response</key><dict><key>Status</key><dict><key>ec</key><integer>0</integer></dict></dict></dict></plist>"#;

    const HTML_503: &str = "<html>\n<head><title>503 Service Temporarily Unavailable</title></head>\n<body><center><h1>503 Service Temporarily Unavailable</h1></center></body>\n</html>\n";

    #[test]
    fn plist_reply_still_parses() {
        let dict = parse_gsa_body(200, OK_PLIST).expect("plist reply should parse");
        assert!(dict.contains_key("Status"));
    }

    #[test]
    fn html_reply_names_http_status_and_page_title() {
        let err = parse_gsa_body(503, HTML_503).expect_err("an html page is not a plist");
        let msg = err.to_string();
        assert!(msg.contains("HTTP 503"), "status missing: {msg}");
        assert!(msg.contains("503 Service Temporarily Unavailable"), "page title missing: {msg}");
    }

    #[test]
    fn html_reply_message_still_matches_the_app_mapping() {
        // matrix-app RustPushBridge.humanizeLoginError (matrix-app#55 / PR #56) maps a
        // message containing both of these, lower-cased, to plain advice for the customer.
        let msg = parse_gsa_body(429, "<!DOCTYPE html><html><body>Too many</body></html>")
            .expect_err("html").to_string().to_lowercase();
        assert!(msg.contains("failed to parse a plist"), "{msg}");
        assert!(msg.contains("<html"), "{msg}");
        assert!(msg.contains("http 429"), "{msg}");
    }

    #[test]
    fn page_without_title_does_not_copy_the_body() {
        let err = parse_gsa_body(403, "<html><head><script>var csrf='abc123SECRET'</script></head></html>")
            .expect_err("html").to_string();
        assert!(err.contains("(no title)"), "{err}");
        assert!(!err.contains("SECRET") && !err.contains("<script"), "body leaked: {err}");
    }

    #[test]
    fn multibyte_title_is_handled_and_status_fits_the_card() {
        let err = parse_gsa_body(503, "<!DOCTYPE html><html><head><title>Ошибка \"日本\"</title></head></html>")
            .expect_err("html").to_string();
        assert!(err.contains("Ошибка 日本"), "{err}");
        // The phone shows the first 120 chars of `login_email_pass: {e}`.
        let card: String = format!("login_email_pass: {err}").chars().take(120).collect();
        assert!(card.contains("HTTP 503") && card.to_lowercase().contains("<html"), "{card}");
    }

    #[test]
    fn plist_without_response_is_an_error_not_a_panic() {
        let body = r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Other</key><string>x</string></dict></plist>"#;
        assert!(matches!(parse_gsa_body(200, body), Err(crate::Error::Parse)));
    }

    #[test]
    fn page_text_keeps_visible_words_and_drops_scripts_and_styles() {
        let page = "<html><head><title>Oops</title><style>body{color:red}</style>\
            <script>var token='abc123SECRET';</script></head>\
            <body><h1>500 Internal Server Error</h1><p>Please try again &amp; later.</p></body></html>";
        let text = super::html_page_text(page);
        assert_eq!(text, "Oops 500 Internal Server Error Please try again & later.");
        assert!(!text.contains("SECRET") && !text.contains("color:red"), "{text}");
    }

    #[test]
    fn page_text_is_capped_for_the_log() {
        let page = format!("<html><body>{}</body></html>", "word ".repeat(500));
        let text = super::html_page_text(&page);
        assert!(text.chars().count() <= 400, "{}", text.chars().count());
        assert!(text.ends_with('…'), "{text}");
    }

    #[test]
    fn page_text_of_an_unclosed_script_drops_the_rest() {
        let text = super::html_page_text("<html><body>Hello<script>var t='SECRET'");
        assert_eq!(text, "Hello");
    }

    #[test]
    fn non_html_garbage_is_still_a_plain_plist_error() {
        let err = parse_gsa_body(200, "not a plist").expect_err("garbage");
        assert!(matches!(err, crate::Error::PlistError(_)), "{err:?}");
    }
}

impl<T: AnisetteProvider> AppleAccount<T> {

    pub fn new_with_anisette(client_info: LoginClientInfo, anisette:  ArcAnisetteClient<T>, persisted: Option<PersistAccountData>, update_persist: Box<dyn FnMut(&PersistAccountData) + Send + Sync>) -> Result<Self, crate::Error> {
        let client = ClientBuilder::new()
            .cookie_store(true)
            .add_root_certificate(Certificate::from_der(APPLE_ROOT)?)
            // Bound the GrandSlam (login_email_pass) HTTP calls. Without this a
            // connected-but-unresponsive Apple/anisette endpoint hangs the whole
            // sign-in forever (connect_timeout alone can't catch a stalled read).
            .connect_timeout(std::time::Duration::from_secs(15))
            .timeout(std::time::Duration::from_secs(30))
            // .proxy(Proxy::https("https://10.128.23.68:8080").unwrap())
            // .danger_accept_invalid_certs(true)
            .http1_title_case_headers()
            .connection_verbose(true)
            .build()?;

        Ok(AppleAccount {
            client,
            anisette,
            client_info,
            spd: None,
            persisted,
            update_persist
        })
    }

    pub async fn login(
        appleid_closure: impl Fn() -> (String, Vec<u8>),
        tfa_closure: impl Fn() -> String,
        client_info: LoginClientInfo,
        anisette: ArcAnisetteClient<T>
    ) -> Result<AppleAccount<T>, Error> {
        AppleAccount::login_with_anisette(appleid_closure, tfa_closure, client_info, anisette).await
    }

    pub async fn get_anisette(&self) -> Result<AnisetteData, crate::Error> {
        let mut locked = self.anisette.lock().await;
        Ok(AnisetteData::new(&mut *locked, self.client_info.clone()).await?)
    }

    fn create_checksum(session_key: &Vec<u8>, dsid: &str, app_name: &str) -> Vec<u8> {
        Hmac::<Sha256>::new_from_slice(&session_key)
            .unwrap()
            .chain_update("apptokens".as_bytes())
            .chain_update(dsid.as_bytes())
            .chain_update(app_name.as_bytes())
            .finalize()
            .into_bytes()
            .to_vec()
    }

    /// # Arguments
    ///
    /// * `appleid_closure` - A closure that takes no arguments and returns a tuple of the Apple ID and password
    /// * `tfa_closure` - A closure that takes no arguments and returns the 2FA code
    /// * `anisette` - AnisetteData
    /// # Examples
    ///
    /// ```
    /// use icloud_auth::AppleAccount;
    /// use omnisette::AnisetteData;
    ///
    /// let anisette = AnisetteData::new();
    /// let account = AppleAccount::login(
    ///   || ("test@waffle.me", "password")
    ///   || "123123",
    ///  anisette
    /// );
    /// ```
    /// Note: You would not provide the 2FA code like this, you would have to actually ask input for it.
    //TODO: add login_with_anisette and login, where login autodetcts anisette
    pub async fn login_with_anisette<F: Fn() -> (String, Vec<u8>), G: Fn() -> String>(
        appleid_closure: F,
        tfa_closure: G,
        client_info: LoginClientInfo,
        anisette: ArcAnisetteClient<T>
    ) -> Result<AppleAccount<T>, Error> {
        let mut _self = AppleAccount::new_with_anisette(client_info, anisette, None, Box::new(|_| {}))?;
        let (username, password) = appleid_closure();

        let mut response = _self.login_email_pass(&username, &password).await?;
        loop {
            match response {
                // LoginState::NeedsDevice2FA => response = _self.send_2fa_to_devices().await?,
                LoginState::Needs2FAVerification => {
                    response = _self.verify_2fa(tfa_closure()).await?
                }
                LoginState::NeedsFSAVerification(_) => {}
                // Device 2FA: push the code to the trusted Apple devices and
                // prompt for it. Do NOT also force an SMS — for accounts whose
                // SMS slot #1 send fails that aborts the whole login with a bare
                // AuthSrp *before* the device code can be entered.
                LoginState::NeedsDevice2FA => {
                    response = _self.send_2fa_to_devices().await?
                }
                LoginState::NeedsSMS2FA => {
                    response = _self.send_sms_2fa_to_devices(1).await?
                }
                LoginState::NeedsSMS2FAVerification(body) => {
                    response = _self.verify_sms_2fa(tfa_closure(), body).await?
                }
                LoginState::NeedsLogin => {
                    response = _self.login_email_pass(&username, &password).await?
                }
                LoginState::LoggedIn => return Ok(_self),
                LoginState::NeedsExtraStep(step) => {
                    if _self.get_pet().is_some() {
                        return Ok(_self)
                    } else {
                        return Err(Error::ExtraStep(step))
                    }
                }
            }
        }
    }

    pub fn get_pet(&self) -> Option<String> {
        self.persisted.as_ref()?.tokens.get("com.apple.gs.idms.pet").map(|t| &t.token).cloned()
    }

    pub fn get_name(&self) -> (String, String) {
        (
            self.persisted.as_ref().unwrap().first_name.clone().unwrap(),
            self.persisted.as_ref().unwrap().last_name.clone().unwrap(),
        )
    }

    pub async fn relog(&mut self) -> Result<LoginState, Error> {
        let Some(persisted) = self.persisted.as_ref() else { panic!("No saved state!") };
        // we've elapsed, get new tokens...
        let username = persisted.username.clone();
        let (is_ck, hashed_password) = if let Some(ck) = &persisted.continuation_key {
            let mut password_hasher = sha2::Sha256::new();
            password_hasher.update(&ck.as_bytes());
            let hashed_password = password_hasher.finalize();
            (true, hashed_password.to_vec())
        } else {
            (false, persisted.hashed_password.clone().expect("You need to re-log."))
        };
        self.login_email_pass_inner(&username, &hashed_password, is_ck, None).await
    }

    pub async fn get_token(&mut self, token: &str) -> Option<String> {
        let persisted = self.persisted.as_ref()?;
        let has_valid_token = if !persisted.tokens.is_empty() {
            let data = persisted.tokens.get(token)?; // if it's not here, we don't have one
            
            data.expiration.elapsed().is_err()
        } else {
            false
        };
        if !has_valid_token {
            match self.relog().await {
                Ok(LoginState::LoggedIn) => {},
                _err => {
                    error!("Failed to refresh tokens, state {_err:?}");
                    return None
                }
            }
        }
        let persisted = self.persisted.as_ref()?;

        Some(persisted.tokens.get(token)?.token.to_string())
    }

    pub async fn generate_verification_token(&mut self, request: GenerateVerificationTokenRequest) -> Result<String, Error> {
        let valid_anisette = self.get_anisette().await?;

        let mut gsa_headers = HeaderMap::new();

        gsa_headers.insert("Accept", HeaderValue::from_str("*/*").unwrap());
        gsa_headers.extend(valid_anisette.get_generate_headers().into_iter().map(|(a, b)| (HeaderName::from_str(&a).unwrap(), HeaderValue::from_str(&b).unwrap())));
        
        let token = self.get_token("com.apple.gs.idms.hb").await.ok_or(Error::HappyBirthdayError)?;
        gsa_headers.insert("X-Apple-HB-Token", HeaderValue::from_str(&base64::encode(format!("{}:{}", self.persisted.as_ref().unwrap().adsid, token))).unwrap());
        gsa_headers.insert("X-Apple-I-UrlSwitch-Info", HeaderValue::from_str(&base64::encode(format!("{}:generateVerificationToken", self.persisted.as_ref().unwrap().adsid))).unwrap());
        

        // println!("{:?}", gsa_headers.clone());
        // println!("{:?}", buffer);

        let res = self
            .client
            .post("https://gsa.apple.com/grandslam/ws/common/generateVerificationToken")
            .headers(gsa_headers.clone())
            .json(&json!({
                "apd": request
            }))
            .send().await?;

        if !res.status().is_success() {
            let status = res.status();
            let body = res.text().await.unwrap_or_default();
            error!("generate_verification_token failed: HTTP {} — body: {}", status, body);
            return Err(Error::AuthSrp)
        }

        let header = res.headers().get("X-Apple-I-GS-Token").expect("No GS Token!");

        let decoded = String::from_utf8(base64::decode(&header.as_bytes()).expect("Not base64!")).expect("Decoded not utf8!");

        Ok(decoded)
    }

    pub async fn circle(
        &mut self,
        message: &CircleSendMessage,
        is_twofa: bool,
    ) -> Result<CircleResponse, Error> {

        let valid_anisette = self.get_anisette().await?;

        let mut gsa_headers = HeaderMap::new();
        gsa_headers.insert(
            "Content-Type",
            HeaderValue::from_str("text/x-xml-plist").unwrap(),
        );

        gsa_headers.insert("Accept", HeaderValue::from_str("*/*").unwrap());
        gsa_headers.extend(valid_anisette.get_circle_headers().into_iter().map(|(a, b)| (HeaderName::from_str(&a).unwrap(), HeaderValue::from_str(&b).unwrap())));
        
        if is_twofa {
            let spd = self.spd.as_ref().unwrap();
            let dsid = spd.get("adsid").unwrap().as_string().unwrap();
            let token = spd.get("GsIdmsToken").unwrap().as_string().unwrap();

            let identity_token = base64::encode(format!("{}:{}", dsid, token));
            gsa_headers.insert("X-Apple-Identity-Token", HeaderValue::from_str(&identity_token).unwrap());
        } else {
            let token = self.get_token("com.apple.gs.idms.hb").await.ok_or(Error::HappyBirthdayError)?;
            gsa_headers.insert("X-Apple-HB-Token", HeaderValue::from_str(&base64::encode(format!("{}:{}", self.persisted.as_ref().unwrap().adsid, token))).unwrap());
        }
        
        let data = plist::to_value(&message)?;

        let packet = Dictionary::from_iter([
            ("Header", Value::Dictionary(Default::default())),
            ("Request", data)
        ]);

        // ptkn


        let mut buffer = Vec::new();
        plist::to_writer_xml(&mut buffer, &packet)?;
        let buffer = String::from_utf8(buffer).unwrap();

        // println!("{:?}", gsa_headers.clone());
        // println!("{:?}", buffer);

        let res = self
            .client
            .post(format!("{GSA_ENDPOINT}/circle"))
            .headers(gsa_headers.clone())
            .body(buffer)
            .send().await?;

        let status = res.status();
        let response = res.bytes().await?;
        if !status.is_success() {
            error!("circle failed: HTTP {} — body: {}", status, String::from_utf8_lossy(&response));
            return Err(Error::AuthSrp)
        }

        Ok(plist::from_bytes(&response)?)
    }

    pub async fn logout_all(&mut self, device_name: &str) -> Result<(), Error> {
        let mut services = vec!["icloud", "imessage", "facetime"];

        while services.len() > 0 {
            let service = services.remove(0);
            self.update_postdata(device_name, Some(service), &services).await?;
        }

        self.update_postdata(device_name, Some("all"), &services).await?;

        Ok(())
    }

    pub async fn update_postdata(
        &mut self,
        device_name: &str,
        logout: Option<&'static str>,
        services: &[&'static str],
    ) -> Result<LoginState, Error> {

        let valid_anisette = self.get_anisette().await?;

        let mut gsa_headers = HeaderMap::new();
        gsa_headers.insert(
            "Content-Type",
            HeaderValue::from_str("text/x-xml-plist").unwrap(),
        );

        let token = self.get_token("com.apple.gs.idms.hb").await.ok_or(Error::HappyBirthdayError)?;

        gsa_headers.insert("Accept", HeaderValue::from_str("*/*").unwrap());
        gsa_headers.extend(valid_anisette.get_postdata_headers().into_iter().map(|(a, b)| (HeaderName::from_str(&a).unwrap(), HeaderValue::from_str(&b).unwrap())));
        gsa_headers.insert("X-Apple-I-UrlSwitch-Info", HeaderValue::from_str(&base64::encode(format!("{}:postdata", self.persisted.as_ref().unwrap().adsid))).unwrap());
        gsa_headers.insert("X-Apple-HB-Token", HeaderValue::from_str(&base64::encode(format!("{}:{}", self.persisted.as_ref().unwrap().adsid, token))).unwrap());

        let data = if let Some(logout) = logout {
            gsa_headers.remove("X-Apple-I-Service-Type");
            gsa_headers.remove("X-Apple-AK-DataRecoveryService-Status");
            gsa_headers.remove("X-Apple-I-CDP-Status");
            gsa_headers.remove("X-Apple-I-OT-Status");
            gsa_headers.insert("X-Apple-I-CDP-Status", HeaderValue::from_str("false").unwrap());
            gsa_headers.insert("X-Apple-I-OT-Status", HeaderValue::from_str("false").unwrap());
            Dictionary::from_iter([
                ("cdpStatus", Value::Boolean(false)),
                ("circleStatus", Value::Boolean(false)),
                ("dn", Value::String(device_name.to_string())),
                ("event", Value::String(format!("signout-{logout}"))),
                ("loc", Value::String("en_US".to_string())),
                ("otStatus", Value::Boolean(false)),
                ("prkgen", Value::Boolean(true)),
                ("rep", Value::Integer(1.into())),
                ("services", Value::Array(services.iter().map(|s| Value::String(s.to_string())).collect())),
                ("ut", Value::Integer(1.into())),
            ])
        } else {
            let mut data = Dictionary::from_iter([
                ("cdpStatus", Value::Boolean(true)),
                ("cfuids", Value::Array(vec![])),
                ("circleStatus", Value::Boolean(true)),
                ("denyICloudWebAccess", Value::Boolean(true)),
                ("dn", Value::String(device_name.to_string())),
                ("event", Value::String("liveness".to_string())),
                ("icloudMailEnabled", Value::Boolean(false)),
                ("icscStatus", Value::Boolean(true)),
                ("isLegacyContactAssignee", Value::Integer(1.into())),
                ("isRecoveryContactAssignee", Value::Integer(1.into())),
                ("loc", Value::String("en_US".to_string())),
                ("otStatus", Value::Boolean(true)),
                ("pkc", Value::String("1".to_string())),
                ("prkgen", Value::Boolean(true)),
                ("reason", Value::Integer(5.into())),
                ("rep", Value::Integer(1.into())),
                ("services", Value::Array(services.iter().map(|s| Value::String(s.to_string())).collect())),
                ("signinPartition", Value::Integer(1.into())),
                ("stingrayDisabledIndicator", Value::Boolean(false)),
                ("usrt", Value::Integer(4.into())),
                ("ut", Value::Integer(1.into())),
            ]);
    
            if let Some(ptkn) = &self.client_info.push_token {
                data.insert("ptkn".to_string(), Value::String(ptkn.clone()));
            }
            data
        };

        let packet = Dictionary::from_iter([
            ("Header", Value::Dictionary(Default::default())),
            ("Request", Value::Dictionary(data))
        ]);

        // ptkn


        let mut buffer = Vec::new();
        plist::to_writer_xml(&mut buffer, &packet)?;
        let buffer = String::from_utf8(buffer).unwrap();

        // println!("{:?}", gsa_headers.clone());
        // println!("{:?}", buffer);

        // note the S
        let res = self
            .client
            .post("https://gsas.apple.com/grandslam/GsService2/postdata")
            .headers(gsa_headers.clone())
            .body(buffer)
            .send().await?;

        if !res.status().is_success() {
            let status = res.status();
            let body = res.text().await.unwrap_or_default();
            error!("update_postdata failed: HTTP {} — body: {}", status, body);
            return Err(Error::AuthSrp)
        }

        let persisted = self.persisted.as_mut().unwrap();
        persisted.postdata_done = Some(true);
        (self.update_persist)(persisted);

        Ok(LoginState::LoggedIn)
    }


    pub async fn teardown(
        &mut self,
        action: &str,
        cmd: u32,
        txnid: &str,
    ) -> Result<LoginState, Error> {

        let valid_anisette = self.get_anisette().await?;

        let mut gsa_headers = HeaderMap::new();
        gsa_headers.insert(
            "Content-Type",
            HeaderValue::from_str("text/x-xml-plist").unwrap(),
        );

        let token = self.get_token("com.apple.gs.idms.hb").await.ok_or(Error::HappyBirthdayError)?;

        gsa_headers.insert("Accept", HeaderValue::from_str("*/*").unwrap());
        gsa_headers.extend(valid_anisette.get_takedown_headers().into_iter().map(|(a, b)| (HeaderName::from_str(&a).unwrap(), HeaderValue::from_str(&b).unwrap())));
        gsa_headers.insert("X-Apple-I-UrlSwitch-Info", HeaderValue::from_str(&base64::encode(format!("{}:teardown", self.persisted.as_ref().unwrap().adsid))).unwrap());
        gsa_headers.insert("X-Apple-HB-Token", HeaderValue::from_str(&base64::encode(format!("{}:{}", self.persisted.as_ref().unwrap().adsid, token))).unwrap());

        let mut data = Dictionary::from_iter([
            ("action", Value::String(action.to_string())),
            ("cmd", Value::Integer(cmd.into())),
            ("prkgen", Value::Boolean(false)),
            ("txnid", Value::String(txnid.to_string())),
        ]);

        let packet = Dictionary::from_iter([
            ("Header", Value::Dictionary(Default::default())),
            ("Request", Value::Dictionary(data))
        ]);

        // ptkn


        let mut buffer = Vec::new();
        plist::to_writer_xml(&mut buffer, &packet)?;
        let buffer = String::from_utf8(buffer).unwrap();

        // println!("{:?}", gsa_headers.clone());
        // println!("{:?}", buffer);

        let res = self
            .client
            .post("https://gsas.apple.com/grandslam/GsService2/teardown")
            .headers(gsa_headers.clone())
            .body(buffer)
            .send().await?;

        if !res.status().is_success() {
            let status = res.status();
            let body = res.text().await.unwrap_or_default();
            error!("teardown failed: HTTP {} — body: {}", status, body);
            return Err(Error::AuthSrp)
        }

        Ok(LoginState::LoggedIn)
    }

    pub async fn login_email_pass(
        &mut self,
        username: &str,
        hashed_password: &[u8],
    ) -> Result<LoginState, Error> {
        self.login_email_pass_inner(username, hashed_password, false, None).await
    }

    pub async fn login_email_pass_inner(
        &mut self,
        username: &str,
        hashed_password: &[u8],
        is_continuation: bool,
        companion: Option<CompanionDeviceInfo>,
    ) -> Result<LoginState, Error> {
        let srp_client = SrpClient::<Sha256>::new(&G_2048);
        let a: Vec<u8> = (0..32).map(|_| rand::random::<u8>()).collect();
        let a_pub = srp_client.compute_public_ephemeral(&a);

        let valid_anisette = self.get_anisette().await?;

        let mut gsa_headers = HeaderMap::new();
        gsa_headers.insert(
            "Content-Type",
            HeaderValue::from_str("text/x-xml-plist").unwrap(),
        );
        gsa_headers.insert("Accept", HeaderValue::from_str("*/*").unwrap());
        gsa_headers.extend(valid_anisette.get_gsservice_headers().into_iter().map(|(a, b)| (HeaderName::from_str(&a).unwrap(), HeaderValue::from_str(&b).unwrap())));
        if let Some(companion) = &companion {
            companion.headers(&mut gsa_headers);
        }

        let request_id = Uuid::new_v4().to_string().to_uppercase();

        let header = RequestHeader {
            version: "1.0.1".to_string(),
        };
        let body = InitRequestBody {
            a_pub: plist::Value::Data(a_pub),
            cpd: valid_anisette.get_cpd_data(&request_id, is_continuation, &companion),
            operation: "init".to_string(),
            ps: vec!["s2k".to_string(), "s2k_fo".to_string()],
            username: username.to_string(),
        };

        let packet = InitRequest {
            header: header.clone(),
            request: body,
        };

        let mut buffer = Vec::new();
        plist::to_writer_xml(&mut buffer, &packet)?;
        let buffer = String::from_utf8(buffer).unwrap();

        // println!("{:?}", gsa_headers.clone());
        // println!("{:?}", buffer);

        let res = self
            .client
            .post(GSA_ENDPOINT)
            .headers(gsa_headers.clone())
            .body(buffer)
            .send().await;

        let res = parse_response(res).await?;
        let err_check = Self::check_error(&res);
        if err_check.is_err() {
            return Err(err_check.err().unwrap());
        }
        // println!("{:?}", res);
        let salt = res.get("s").unwrap().as_data().unwrap();
        let b_pub = res.get("B").unwrap().as_data().unwrap(); // got this
        let iters = res.get("i").unwrap().as_signed_integer().unwrap();
        let c = res.get("c").unwrap().as_string().unwrap();

        // Check which SRP protocol the server selected
        let selected_protocol = res.get("sp").and_then(|v| v.as_string()).unwrap_or("s2k");

        let password_for_srp: Vec<u8> = if selected_protocol == "s2k_fo" {
            // s2k_fo: hex-encode the already-SHA256'd password bytes.
            // hashed_password is already SHA256(raw_password), so just hex-encode it.
            hashed_password.iter().map(|b| format!("{:02x}", b)).collect::<String>().into_bytes()
        } else {
            // s2k: use the SHA256-hashed password bytes directly
            hashed_password.to_vec()
        };
        
        let mut password_buf = [0u8; 32];
        pbkdf2::pbkdf2::<hmac::Hmac<Sha256>>(
            &password_for_srp,
            salt,
            iters as u32,
            &mut password_buf,
        );

        let verifier: SrpClientVerifier<Sha256> = srp_client
            .process_reply(&a, &username.as_bytes(), &password_buf, salt, b_pub, true, false)
            .unwrap();

        let m = verifier.proof();

        let body = ChallengeRequestBody {
            m: plist::Value::Data(m.to_vec()),
            c: c.to_string(),
            cpd: valid_anisette.get_cpd_data(&request_id, is_continuation, &companion),
            operation: "complete".to_string(),
            username: username.to_string(),
        };

        let packet = ChallengeRequest {
            header,
            request: body,
        };

        let mut buffer = Vec::new();
        plist::to_writer_xml(&mut buffer, &packet)?;
        let buffer = String::from_utf8(buffer).unwrap();

        let res = self
            .client
            .post(GSA_ENDPOINT)
            .headers(gsa_headers.clone())
            .body(buffer)
            .send().await;

        let res = parse_response(res).await?;
        let err_check = Self::check_error(&res);
        if err_check.is_err() {
            return Err(err_check.err().unwrap());
        }
        // println!("{:?}", res);
        let m2 = res.get("M2").unwrap().as_data().unwrap();
        verifier.verify_server(&m2).unwrap();

        let spd = res.get("spd").unwrap().as_data().unwrap();
        let decrypted_spd = Self::decrypt_cbc(&verifier, spd);
        let decoded_spd: plist::Dictionary = plist::from_bytes(&decrypted_spd).unwrap();

        let current_persist = self.persisted.get_or_insert_default();
        if current_persist.username != username {
            *current_persist = Default::default();
            warn!("Resetting for changed username, was {} now is {}", current_persist.username, username);
        }
        current_persist.username = username.to_string();

        let status = res.get("Status").unwrap().as_dictionary().unwrap();

        if let Some(Value::Dictionary(dict)) = decoded_spd.get("t") {
            let keys: HashMap<String, FetchedToken> = dict.iter().filter_map(|(service, value)| {
                Some((service.clone(), FetchedToken {
                    token: value.as_dictionary()?.get("token")?.as_string()?.to_string(),
                    expiration: if let Some(expiry) = value.as_dictionary()?.get("expiry") {
                        SystemTime::UNIX_EPOCH + Duration::from_millis(expiry.as_unsigned_integer()?)
                    } else {
                        SystemTime::now() + Duration::from_secs(value.as_dictionary()?.get("duration")?.as_unsigned_integer()?)
                    },
                }))
            }).collect();
            current_persist.tokens = keys;
        }
        debug!("spd {:?}", decoded_spd);

        current_persist.username = decoded_spd.get("acname").expect("No account name?").as_string().unwrap().to_string();
        current_persist.dsid = decoded_spd.get("DsPrsId").ok_or(Error::BadSpd("No dsid!".to_string()))?.as_unsigned_integer().unwrap();
        current_persist.adsid = decoded_spd.get("adsid").ok_or(Error::BadSpd("No adsid!".to_string()))?.as_string().unwrap().to_string();
        current_persist.continuation_key = decoded_spd.get("ck").and_then(|i| i.as_string()).map(|i| i.to_string());
        current_persist.password_reset_key = decoded_spd.get("prk").and_then(|i| i.as_string()).map(|i| i.to_string());
        current_persist.hashed_password = None;
        current_persist.first_name = decoded_spd.get("fn").and_then(|i| i.as_string()).map(|i| i.to_string());
        current_persist.last_name = decoded_spd.get("ln").and_then(|i| i.as_string()).map(|i| i.to_string());
        (self.update_persist)(&current_persist);
        self.spd = Some(decoded_spd);
        debug!("Got spd {:?}", spd);

        if let Some(plist::Value::String(s)) = status.get("au") {
            return match s.as_str() {
                "trustedDeviceSecondaryAuth" => Ok(LoginState::NeedsDevice2FA),
                "secondaryAuth" => Ok(LoginState::NeedsSMS2FA),
                _unk => Ok(LoginState::NeedsExtraStep(_unk.to_string()))
            }
        }

        Ok(LoginState::LoggedIn)
    }

    fn create_session_key(usr: &SrpClientVerifier<Sha256>, name: &str) -> Vec<u8> {
        Hmac::<Sha256>::new_from_slice(&usr.key())
            .unwrap()
            .chain_update(name.as_bytes())
            .finalize()
            .into_bytes()
            .to_vec()
    }

    fn decrypt_cbc(usr: &SrpClientVerifier<Sha256>, data: &[u8]) -> Vec<u8> {
        let extra_data_key = Self::create_session_key(usr, "extra data key:");
        let extra_data_iv = Self::create_session_key(usr, "extra data iv:");
        let extra_data_iv = &extra_data_iv[..16];

        cbc::Decryptor::<aes::Aes256>::new_from_slices(&extra_data_key, extra_data_iv)
            .unwrap()
            .decrypt_padded_vec_mut::<Pkcs7>(&data)
            .unwrap()
    }

    pub async fn send_2fa_to_devices(&self) -> Result<LoginState, crate::Error> {
        let headers = self.build_2fa_headers(false);

        let res = self
            .client
            .get("https://gsa.apple.com/auth/verify/trusteddevice")
            .headers(headers.await?)
            .send().await?;

        if !res.status().is_success() {
            let status = res.status();
            let body = res.text().await.unwrap_or_default();
            error!("send_2fa_to_devices failed: HTTP {} — body: {}", status, body);
            return Err(Error::AuthSrp);
        }

        return Ok(LoginState::Needs2FAVerification);
    }

    pub async fn send_sms_2fa_to_devices(&self, phone_id: u32) -> Result<LoginState, crate::Error> {
        let headers = self.build_2fa_headers(true);


        let body = VerifyBody {
            phone_number: PhoneNumber {
                id: phone_id
            },
            mode: "sms".to_string(),
            security_code: None
        };

        let res = self
            .client
            .put("https://gsa.apple.com/auth/verify/phone")
            .headers(headers.await?)
            .header("Accept", "application/json")
            .json(&body)
            .send().await?;

        if !res.status().is_success() {
            let status = res.status();
            let response_body = res.text().await.unwrap_or_default();
            error!("send_sms_2fa_to_devices failed: HTTP {} — body: {}", status, response_body);
            return Err(Error::AuthSrp);
        }

        return Ok(LoginState::NeedsSMS2FAVerification(body));
    }

    pub async fn get_auth_extras(&self) -> Result<AuthenticationExtras, Error> {
        let headers = self.build_2fa_headers(true);

        let req = self.client
            .get("https://gsa.apple.com/auth")
            .headers(headers.await?)
            .header("Accept", "application/json")
            .send().await?;
        let status = req.status().as_u16();
        if status == 403 {
            let body = req.bytes().await?;
            warn!("Got auth response {}", base64::encode(&body));
            return Err(Error::FailedGetting2FAConfig);
        }
        let resp = req.bytes().await?;
        info!("Got gsa auth extras {:?}", str::from_utf8(&resp).unwrap());
        let mut new_state: AuthenticationExtras = serde_json::from_slice(&resp)?;
        if let Some(fsa) = new_state.fsa_challenge.take() {
            new_state.new_state = Some(LoginState::NeedsFSAVerification(fsa));
        } else if status == 201 {
            new_state.new_state = Some(LoginState::NeedsSMS2FAVerification(VerifyBody {
                phone_number: PhoneNumber {
                    id: new_state.trusted_phone_numbers.first().unwrap().id
                },
                mode: "sms".to_string(),
                security_code: None
            }));
        }

        Ok(new_state)
    }

    pub async fn request_update_account(&self) -> Result<String, Error> {
        let mut map = HashMap::new();
        let adsid = self.persisted.as_ref().unwrap().adsid.to_string();
        let base_headers = self.anisette.lock().await.get_headers().await?.clone();
        map.extend(base_headers);
        let account = self.persisted.as_ref().unwrap();

        map.extend([
            ("Authorization", format!("Basic {}", base64::encode(format!("{}:{}", account.username.trim(), self.get_pet().expect("No pet?"))))),
            ("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko)".to_string()),
            ("X-Apple-ADSID", adsid.clone()),
            ("X-Apple-GS-Token", base64::encode(format!("{}:{}", adsid, account.tokens["com.apple.gs.icloud.family.auth"].token))),
            ("X-Apple-I-Current-Application", "com.apple.systempreferences.AppleIDSettings".to_string()),
            ("X-Apple-I-Current-Application-Version", "1".to_string()),
            ("X-MMe-Client-Info", self.client_info.update_account_bundle_id.clone()),
            ("X-MMe-Country", "US".to_string()),
            ("X-MMe-Language", "en,en-US".to_string()),
            ("x-apple-i-device-type", "1".to_string()),
        ].into_iter().map(|(a, b)| (a.to_string(), b)));

        let header_map = HeaderMap::from_iter(map.into_iter().map(|(a, b)| (HeaderName::from_str(&a).unwrap(), b.parse().unwrap())));

        let mut buffer = Vec::new();
        plist::to_writer_xml(&mut buffer, &Dictionary::new())?;

        let text = self.client.post("https://setup.icloud.com/setup/update_account_ui")
            .header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
            .header("Accept-Encoding", "gzip, deflate, br")
            .header("Accept-Language", "en-US,en")
            .header("Content-Type", "text/plist")
            .header("Origin", "null")
            .header("Sec-Fetch-Dest", "document")
            .header("Sec-Fetch-Mode", "navigate")
            .header("Sec-Fetch-Site", "cross-site")
            .headers(header_map)
            .body(buffer)
            .send().await?
            .text().await?;

        Ok(text)
    }

    pub async fn verify_2fa(&mut self, code: String) -> Result<LoginState, Error> {
        let headers = self.build_2fa_headers(false);
        // println!("Recieved code: {}", code);
        let res = self
            .client
            .get("https://gsa.apple.com/grandslam/GsService2/validate")
            .headers(headers.await?)
            .header(
                HeaderName::from_str("security-code").unwrap(),
                HeaderValue::from_str(&code).unwrap(),
            )
            .send().await?;

        let headers = res.headers().clone();

        let res: plist::Dictionary =
            plist::from_bytes(res.text().await?.as_bytes())?;

        Self::check_error(&res)?;

        let account = self.persisted.as_mut().unwrap();

        // this endpoint is stupid
        // in the SMS 2fa endpoint, all tokens have format ID:TOKEN:DURATION:EXP (MS SINCE EPOCH)

        // here, well, the PE token has no duration OR expiration (ID:TOKEN)
        // the HB token has format ID:TOKEN:EXP
        // and the GS tokens (I have checked, god knows there's one that has a different format to mess with me) have format ID:TOKEN:DURATION
        // conclusion

        // so what to do? Don't trust apple at all. For PET, assume 300s if no duration. For everything else, guess whether the token is epoch time or duration
        // by seeing if the number is greater than 40 years in milliseconds. No token should reasonably have a duration longer than that (besides otherwise its in secs)

        account.tokens = headers.get_all("X-Apple-GS-Token").iter().chain(headers.get_all("X-Apple-HB-Token").iter()).map(|header| {
            let decoded = String::from_utf8(base64::decode(&header.as_bytes()).expect("Not base64!")).expect("Decoded not utf8!");
            let parts = decoded.split(":").collect::<Vec<&str>>();
            let exp = parts.get(2).map(|i| i.parse().expect("Bad expiration format?")).unwrap_or(31536000);

            let time = if exp > 40 * 365 * 24 * 60 * 60 * 1000 {
                // ms since epoch
                SystemTime::UNIX_EPOCH + Duration::from_millis(exp)
            } else {
                SystemTime::now() + Duration::from_secs(exp)
            };

            (parts[0].to_string(), FetchedToken {
                token: parts[1].to_string(),
                expiration: time,
            })
        }).collect();

        if let Some(hb) = headers.get("X-Apple-HB-Token") {
            account.parse_hb_header(hb.to_str().unwrap());
        }

        if let Some(pet) = headers.get("X-Apple-I-CK") {
            account.parse_ck_header(pet.to_str().unwrap());
        }

        if let Some(pet) = headers.get("X-Apple-I-PRK") {
            account.parse_prk_header(pet.to_str().unwrap());
        }

        if let Some(pet) = headers.get("X-Apple-PE-Token") {
            account.parse_pet_header(pet.to_str().unwrap());
            (self.update_persist)(account);
            return Ok(LoginState::LoggedIn);
        }

        (self.update_persist)(account);

        Ok(LoginState::NeedsLogin)
    }

    pub async fn verify_sms_2fa(&mut self, code: String, mut body: VerifyBody) -> Result<LoginState, Error> {
        let headers = self.build_2fa_headers(true).await?;
        // println!("Recieved code: {}", code);

        body.security_code = Some(VerifyCode { code });

        let res = self
            .client
            .post("https://gsa.apple.com/auth/verify/phone/securitycode")
            .headers(headers)
            .header("accept", "application/json")
            .json(&body)
            .send().await?;

        if res.status() != 200 {
            error!("Security code failed, response: {}", res.text().await?);
            return Err(Error::Bad2faCode);
        }

        let account = self.persisted.as_mut().unwrap();

        account.tokens = res.headers().get_all("X-Apple-GS-Token").iter().chain(res.headers().get_all("X-Apple-HB-Token").iter()).map(|header| {
            let decoded = String::from_utf8(base64::decode(&header.as_bytes()).expect("Not base64!")).expect("Decoded not utf8!");
            let parts = decoded.split(":").collect::<Vec<&str>>();

            // default one year; this won't bite me in the back at all...
            let exp = parts.get(3).or(parts.get(2)).map(|i| i.parse().expect("Bad expiration format?")).unwrap_or(31536000);
            let time = if exp > 40 * 365 * 24 * 60 * 60 * 1000 {
                // ms since epoch
                SystemTime::UNIX_EPOCH + Duration::from_millis(exp)
            } else {
                SystemTime::now() + Duration::from_secs(exp)
            };
            
            (parts[0].to_string(), FetchedToken {
                token: parts[1].to_string(),
                expiration: time,
            })
        }).collect();

        if let Some(hb) = res.headers().get("X-Apple-HB-Token") {
            account.parse_hb_header(hb.to_str().unwrap());
        }
        if let Some(pet) = res.headers().get("X-Apple-I-CK") {
            account.parse_ck_header(pet.to_str().unwrap());
        }
        if let Some(pet) = res.headers().get("X-Apple-I-PRK") {
            account.parse_prk_header(pet.to_str().unwrap());
        }
        if let Some(pet) = res.headers().get("X-Apple-PE-Token") {
            account.parse_pet_header(pet.to_str().unwrap());
            (self.update_persist)(account);
            return Ok(LoginState::LoggedIn);
        }
        (self.update_persist)(account);

        Ok(LoginState::NeedsLogin)
    }

    pub async fn verify_security_key(&mut self, body: AuthenticationFSAResponse) -> Result<LoginState, Error> {
        let headers = self.build_2fa_headers(true).await?;

        let res = self
            .client
            .post("https://gsa.apple.com/auth/verify/security/key")
            .headers(headers)
            .header("accept", "application/json")
            .json(&body)
            .send().await?;

        if res.status() != 200 {
            error!("Security code failed, response: {}", res.text().await?);
            return Err(Error::Bad2faCode);
        }

        // Same token handling as the SMS/trusted-device 2FA verify above, so a
        // security-key sign-in persists exactly what a code sign-in does —
        // including the continuation key that later relogs use instead of a password.
        let account = self.persisted.as_mut().unwrap();

        account.tokens = res.headers().get_all("X-Apple-GS-Token").iter().chain(res.headers().get_all("X-Apple-HB-Token").iter()).map(|header| {
            let decoded = String::from_utf8(base64::decode(&header.as_bytes()).expect("Not base64!")).expect("Decoded not utf8!");
            let parts = decoded.split(":").collect::<Vec<&str>>();

            // default one year; this won't bite me in the back at all...
            let exp = parts.get(3).or(parts.get(2)).map(|i| i.parse().expect("Bad expiration format?")).unwrap_or(31536000);
            let time = if exp > 40 * 365 * 24 * 60 * 60 * 1000 {
                // ms since epoch
                SystemTime::UNIX_EPOCH + Duration::from_millis(exp)
            } else {
                SystemTime::now() + Duration::from_secs(exp)
            };

            (parts[0].to_string(), FetchedToken {
                token: parts[1].to_string(),
                expiration: time,
            })
        }).collect();

        if let Some(hb) = res.headers().get("X-Apple-HB-Token") {
            account.parse_hb_header(hb.to_str().unwrap());
        }
        if let Some(ck) = res.headers().get("X-Apple-I-CK") {
            account.parse_ck_header(ck.to_str().unwrap());
        }
        if let Some(prk) = res.headers().get("X-Apple-I-PRK") {
            account.parse_prk_header(prk.to_str().unwrap());
        }
        if let Some(pet) = res.headers().get("X-Apple-PE-Token") {
            account.parse_pet_header(pet.to_str().unwrap());
            (self.update_persist)(account);
            return Ok(LoginState::LoggedIn);
        }
        (self.update_persist)(account);

        Ok(LoginState::NeedsLogin)
    }

    fn check_error(res: &plist::Dictionary) -> Result<(), Error> {
        let res = match res.get("Status") {
            Some(plist::Value::Dictionary(d)) => d,
            _ => &res,
        };

        if res.get("ec").unwrap().as_signed_integer().unwrap() != 0 {
            return Err(Error::AuthSrpWithMessage(
                res.get("ec").unwrap().as_signed_integer().unwrap(),
                res.get("em").unwrap().as_string().unwrap().to_owned(),
            ));
        }

        Ok(())
    }

    // pub async 

    pub async fn build_2fa_headers(&self, sms: bool) -> Result<HeaderMap, crate::Error> {
        let spd = self.spd.as_ref().unwrap();
        let dsid = spd.get("adsid").unwrap().as_string().unwrap();
        let token = spd.get("GsIdmsToken").unwrap().as_string().unwrap();

        let identity_token = base64::encode(format!("{}:{}", dsid, token));

        let valid_anisette = self.get_anisette().await?;

        let mut headers = HeaderMap::new();
        valid_anisette
            .get_extra_headers()
            .iter()
            .for_each(|(k, v)| {
                headers.append(
                    HeaderName::from_bytes(k.as_bytes()).unwrap(),
                    HeaderValue::from_str(v).unwrap(),
                );
            });

        if !sms {
            headers.insert(
                "Content-Type",
                HeaderValue::from_str("text/x-xml-plist").unwrap(),
            );
            headers.insert("Accept", HeaderValue::from_str("text/x-xml-plist").unwrap());
        }
        // headers.insert("User-Agent", HeaderValue::from_str("Xcode").unwrap());
        headers.append(
            "X-Apple-Identity-Token",
            HeaderValue::from_str(&identity_token).unwrap(),
        );


        Ok(headers)
    }
}
