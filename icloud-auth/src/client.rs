use std::{collections::HashMap, str::FromStr, sync::Arc, time::{Duration, SystemTime}};

// use crate::anisette::AnisetteData;
use crate::{anisette::AnisetteData, Error};
use aes::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use omnisette::{AnisetteClient, AnisetteProvider, ArcAnisetteClient, LoginClientInfo};
use plist::{Dictionary, Value};
use reqwest::{
    header::{HeaderMap, HeaderName, HeaderValue}, Certificate, Client, ClientBuilder, Proxy, Response
};
use serde::{Deserialize, Serialize};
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
    pub spd: Option<plist::Dictionary>,
    pub username: Option<String>,
    client: Client,
    pub tokens: HashMap<String, FetchedToken>,
    pub hashed_password: Option<Vec<u8>>,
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

/// The SRP values in GrandSlam's reply to the sign-in `init` step.
struct InitReply<'a> {
    salt: &'a [u8],
    b_pub: &'a [u8],
    iters: i64,
    c: &'a str,
}

/// Reads the SRP values out of GSA's `init` reply.
///
/// These were bare `unwrap()`s. A customer's phone (launcher v7.21.0) panicked on the
/// first one, `res.get("s")`, because Apple answered `init` with `ec` 0 and no SRP salt.
/// The panic surfaced on the phone as "Couldn't reach the activation server ... try
/// again", which sent the customer round in circles and told us nothing. Now a missing
/// or mistyped field is an error that names the missing fields. The reply's keys and the
/// Status `au`/`em` text (the extra step Apple asks for) are logged, so the next export
/// shows why; the error message itself carries only the missing field names, never values.
/// Offline-DC/rustpush-internal, log-triage FIX#20261225-gsa-init-no-salt.
fn parse_init_reply(res: &plist::Dictionary) -> Result<InitReply<'_>, crate::Error> {
    // Empty `s`/`B` would panic later in `process_reply`, and an `i` outside a sane
    // range turns into billions of PBKDF2 rounds (`as u32`), so treat both as missing.
    let salt = res.get("s").and_then(|v| v.as_data()).filter(|d| !d.is_empty());
    let b_pub = res.get("B").and_then(|v| v.as_data()).filter(|d| !d.is_empty());
    let iters = res.get("i").and_then(|v| v.as_signed_integer()).filter(|i| (1..=10_000_000).contains(i));
    let c = res.get("c").and_then(|v| v.as_string());
    match (salt, b_pub, iters, c) {
        (Some(salt), Some(b_pub), Some(iters), Some(c)) => Ok(InitReply { salt, b_pub, iters, c }),
        _ => {
            let status = match res.get("Status") {
                Some(plist::Value::Dictionary(d)) => Some(d),
                _ => None,
            };
            let text = |k: &str| {
                status
                    .and_then(|d| d.get(k))
                    .and_then(|v| v.as_string())
                    .filter(|s| !s.is_empty())
                    .map(|s| format!(" {k}={s}"))
                    .unwrap_or_default()
            };
            let mut missing = Vec::new();
            if salt.is_none() { missing.push("s"); }
            if b_pub.is_none() { missing.push("B"); }
            if iters.is_none() { missing.push("i"); }
            if c.is_none() { missing.push("c"); }
            // Key names come from Apple: keep only [A-Za-z0-9_] so nothing odd reaches the card.
            let mut keys: Vec<String> = res
                .keys()
                .map(|k| k.chars().filter(|ch| ch.is_ascii_alphanumeric() || *ch == '_').take(24).collect::<String>())
                .filter(|k| !k.is_empty())
                .collect();
            keys.sort_unstable();
            // The card shows only the first ~120 characters and the app picks its wording by
            // matching words such as "locked" or "provision" in this text. Key names are
            // Apple's choice (a future `AccountLocked` key would flip the card to the wrong
            // copy), so the card gets only the missing field names. The reply's keys and
            // Apple's free text (`au`, the extra step it asks for, and `em`) go to the log
            // only; smart txt exports include the log, so triage still sees them.
            let detail = format!("missing={}", missing.join(","));
            error!(
                "GSA init reply has no usable SRP values: {detail} keys=[{}]{}{}",
                keys.join(","),
                text("au"),
                text("em")
            );
            Err(crate::Error::UnexpectedInitReply(detail))
        }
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
    fn init_reply_without_salt_is_an_error_not_a_panic() {
        // A customer's phone (launcher v7.21.0) panicked at client.rs:920 on
        // `res.get("s").unwrap()`: GSA answered `init` with ec=0 but no SRP salt.
        // Offline-DC/rustpush-internal (log-triage, FIX#20261225-gsa-init-no-salt).
        let body = r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Response</key><dict><key>Status</key><dict><key>ec</key><integer>0</integer><key>em</key><string></string><key>au</key><string>someNewStep</string></dict><key>sp</key><string>s2k</string></dict></dict></plist>"#;
        let dict = parse_gsa_body(200, body).expect("plist");
        let res = std::panic::catch_unwind(|| super::parse_init_reply(&dict).err().map(|e| e.to_string()));
        let msg = res.expect("must not panic").expect("missing salt must be an error");
        assert!(msg.contains("missing=s,B,i,c"), "the missing fields should be named: {msg}");
        assert!(!msg.contains("keys="), "Apple's key names stay out of the card (they could trip the app's wording): {msg}");
        assert!(!msg.contains("someNewStep"), "Apple's free text stays out of the card: {msg}");
    }

    #[test]
    fn init_reply_with_empty_salt_or_bad_iterations_is_an_error() {
        let empty_salt = r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Response</key><dict><key>Status</key><dict><key>ec</key><integer>0</integer></dict><key>s</key><data></data><key>B</key><data>AwQF</data><key>i</key><integer>20000</integer><key>c</key><string>d</string></dict></dict></plist>"#;
        let zero_iters = r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Response</key><dict><key>Status</key><dict><key>ec</key><integer>0</integer></dict><key>s</key><data>AAEC</data><key>B</key><data>AwQF</data><key>i</key><integer>0</integer><key>c</key><string>d</string></dict></dict></plist>"#;
        for body in [empty_salt, zero_iters] {
            let dict = parse_gsa_body(200, body).expect("plist");
            assert!(matches!(super::parse_init_reply(&dict), Err(crate::Error::UnexpectedInitReply(_))));
        }
    }

    #[test]
    fn init_reply_names_each_missing_or_bad_field() {
        let reply = |inner: &str| format!(r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Response</key><dict><key>Status</key><dict><key>ec</key><integer>0</integer></dict>{inner}</dict></dict></plist>"#);
        let s = "<key>s</key><data>AAEC</data>";
        let b = "<key>B</key><data>AwQF</data>";
        let i = "<key>i</key><integer>20000</integer>";
        let c = "<key>c</key><string>d</string>";
        let cases = [
            (format!("{s}{i}{c}"), "missing=B"),
            (format!("{s}{b}{i}"), "missing=c"),
            (format!("{s}{b}<key>i</key><string>20000</string>{c}"), "missing=i"),
            (format!("{s}{b}<key>i</key><integer>10000001</integer>{c}"), "missing=i"),
        ];
        for (inner, want) in cases {
            let dict = parse_gsa_body(200, &reply(&inner)).expect("plist");
            match super::parse_init_reply(&dict) {
                Err(crate::Error::UnexpectedInitReply(d)) => assert_eq!(d, want, "exactly the bad field is named"),
                Err(e) => panic!("wrong error {e}"),
                Ok(_) => panic!("{want} should be rejected"),
            }
        }
        // The upper bound itself is still accepted.
        let dict = parse_gsa_body(200, &reply(&format!("{s}{b}<key>i</key><integer>10000000</integer>{c}"))).expect("plist");
        assert!(super::parse_init_reply(&dict).is_ok());
    }

    #[test]
    fn init_reply_with_srp_fields_still_parses() {
        let body = r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Response</key><dict><key>Status</key><dict><key>ec</key><integer>0</integer></dict><key>s</key><data>AAEC</data><key>B</key><data>AwQF</data><key>i</key><integer>20000</integer><key>c</key><string>d-123</string><key>sp</key><string>s2k</string></dict></dict></plist>"#;
        let dict = parse_gsa_body(200, body).expect("plist");
        let r = super::parse_init_reply(&dict).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(r.salt, &[0u8, 1, 2][..]);
        assert_eq!(r.b_pub, &[3u8, 4, 5][..]);
        assert_eq!(r.iters, 20000);
        assert_eq!(r.c, "d-123");
    }

    #[test]
    fn non_html_garbage_is_still_a_plain_plist_error() {
        let err = parse_gsa_body(200, "not a plist").expect_err("garbage");
        assert!(matches!(err, crate::Error::PlistError(_)), "{err:?}");
    }
}

impl<T: AnisetteProvider> AppleAccount<T> {

    pub fn new_with_anisette(client_info: LoginClientInfo, anisette:  ArcAnisetteClient<T>) -> Result<Self, crate::Error> {
        let client = ClientBuilder::new()
            .cookie_store(true)
            .add_root_certificate(Certificate::from_der(APPLE_ROOT)?)
            // Bound the GrandSlam (login_email_pass) HTTP calls. Without this a
            // connected-but-unresponsive Apple/anisette endpoint hangs the whole
            // sign-in forever (connect_timeout alone can't catch a stalled read).
            .connect_timeout(std::time::Duration::from_secs(15))
            .timeout(std::time::Duration::from_secs(30))
            // .proxy(Proxy::https("https://192.168.99.71:8080").unwrap())
            // .danger_accept_invalid_certs(true)
            .http1_title_case_headers()
            .connection_verbose(true)
            .build()?;

        Ok(AppleAccount {
            client,
            anisette,
            client_info,
            spd: None,
            username: None,
            tokens: HashMap::new(),
            hashed_password: None,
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
        let mut _self = AppleAccount::new_with_anisette(client_info, anisette)?;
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
        self.tokens.get("com.apple.gs.idms.pet").map(|t| &t.token).cloned()
    }

    pub fn get_name(&self) -> (String, String) {
        (
            self.spd.as_ref().unwrap().get("fn").unwrap().as_string().unwrap().to_string(),
            self.spd.as_ref().unwrap().get("ln").unwrap().as_string().unwrap().to_string()
        )
    }

    pub async fn get_token(&mut self, token: &str) -> Option<String> {
        let has_valid_token = if !self.tokens.is_empty() {
            let data = self.tokens.get(token)?; // if it's not here, we don't have one
            
            data.expiration.elapsed().is_err()
        } else {
            false
        };
        if !has_valid_token {
            // we've elapsed, get new tokens...
            let username = self.username.clone()?;
            let hashed_password = self.hashed_password.clone()?;
            match self.login_email_pass(&username, &hashed_password).await {
                Ok(LoginState::LoggedIn) => {},
                _err => {
                    error!("Failed to refresh tokens, state {_err:?}");
                    return None
                }
            }
        }

        Some(self.tokens.get(token)?.token.to_string())
    }

    pub async fn generate_verification_token(&mut self, request: GenerateVerificationTokenRequest) -> Result<String, Error> {
        let valid_anisette = self.get_anisette().await?;

        let mut gsa_headers = HeaderMap::new();

        gsa_headers.insert("Accept", HeaderValue::from_str("*/*").unwrap());
        gsa_headers.extend(valid_anisette.get_generate_headers().into_iter().map(|(a, b)| (HeaderName::from_str(&a).unwrap(), HeaderValue::from_str(&b).unwrap())));
        
        let token = self.get_token("com.apple.gs.idms.hb").await.ok_or(Error::HappyBirthdayError)?;
        gsa_headers.insert("X-Apple-HB-Token", HeaderValue::from_str(&base64::encode(format!("{}:{}", self.spd.as_ref().unwrap().get("adsid").expect("no adsid!!").as_string().unwrap(), token))).unwrap());
        gsa_headers.insert("X-Apple-I-UrlSwitch-Info", HeaderValue::from_str(&base64::encode(format!("{}:generateVerificationToken", self.spd.as_ref().unwrap().get("adsid").expect("no adsid!!").as_string().unwrap()))).unwrap());
        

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
            gsa_headers.insert("X-Apple-HB-Token", HeaderValue::from_str(&base64::encode(format!("{}:{}", self.spd.as_ref().unwrap().get("adsid").expect("no adsid!!").as_string().unwrap(), token))).unwrap());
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

        if !res.status().is_success() {
            return Err(Error::AuthSrp)
        }

        let response = res.bytes().await?;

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
        gsa_headers.insert("X-Apple-I-UrlSwitch-Info", HeaderValue::from_str(&base64::encode(format!("{}:postdata", self.spd.as_ref().unwrap().get("adsid").expect("no adsid!!").as_string().unwrap()))).unwrap());
        gsa_headers.insert("X-Apple-HB-Token", HeaderValue::from_str(&base64::encode(format!("{}:{}", self.spd.as_ref().unwrap().get("adsid").expect("no adsid!!").as_string().unwrap(), token))).unwrap());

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
            return Err(Error::AuthSrp)
        }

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
        gsa_headers.insert("X-Apple-I-UrlSwitch-Info", HeaderValue::from_str(&base64::encode(format!("{}:teardown", self.spd.as_ref().unwrap().get("adsid").expect("no adsid!!").as_string().unwrap()))).unwrap());
        gsa_headers.insert("X-Apple-HB-Token", HeaderValue::from_str(&base64::encode(format!("{}:{}", self.spd.as_ref().unwrap().get("adsid").expect("no adsid!!").as_string().unwrap(), token))).unwrap());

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
            return Err(Error::AuthSrp)
        }

        Ok(LoginState::LoggedIn)
    }

    pub async fn login_email_pass(
        &mut self,
        username: &str,
        hashed_password: &[u8],
    ) -> Result<LoginState, Error> {
        let srp_client = SrpClient::<Sha256>::new(&G_2048);
        let a: Vec<u8> = (0..32).map(|_| rand::random::<u8>()).collect();
        let a_pub = srp_client.compute_public_ephemeral(&a);

        self.username = Some(username.to_string());

        let valid_anisette = self.get_anisette().await?;

        let mut gsa_headers = HeaderMap::new();
        gsa_headers.insert(
            "Content-Type",
            HeaderValue::from_str("text/x-xml-plist").unwrap(),
        );
        gsa_headers.insert("Accept", HeaderValue::from_str("*/*").unwrap());
        gsa_headers.extend(valid_anisette.get_gsservice_headers().into_iter().map(|(a, b)| (HeaderName::from_str(&a).unwrap(), HeaderValue::from_str(&b).unwrap())));

        let request_id = Uuid::new_v4().to_string().to_uppercase();

        let header = RequestHeader {
            version: "1.0.1".to_string(),
        };
        let body = InitRequestBody {
            a_pub: plist::Value::Data(a_pub),
            cpd: valid_anisette.get_cpd_data(&request_id),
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
        let InitReply { salt, b_pub, iters, c } = parse_init_reply(&res)?;

        self.hashed_password = Some(hashed_password.to_vec());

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
            .process_reply(&a, &username.as_bytes(), &password_buf, salt, b_pub, true)
            .unwrap();

        let m = verifier.proof();

        let body = ChallengeRequestBody {
            m: plist::Value::Data(m.to_vec()),
            c: c.to_string(),
            cpd: valid_anisette.get_cpd_data(&request_id),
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
            self.tokens = keys;
        }
        debug!("spd {:?}", decoded_spd);

        self.username = Some(decoded_spd.get("acname").expect("No account name?").as_string().unwrap().to_string());
        self.spd = Some(decoded_spd);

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
        let adsid = self.spd.as_ref().unwrap()["adsid"].as_string().unwrap().to_string();
        let base_headers = self.anisette.lock().await.get_headers().await?.clone();
        map.extend(base_headers);

        map.extend([
            ("Authorization", format!("Basic {}", base64::encode(format!("{}:{}", self.username.as_ref().unwrap().trim(), self.get_pet().expect("No pet?"))))),
            ("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko)".to_string()),
            ("X-Apple-ADSID", adsid.clone()),
            ("X-Apple-GS-Token", base64::encode(format!("{}:{}", adsid, self.tokens["com.apple.gs.icloud.family.auth"].token))),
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

        // this endpoint is stupid
        // in the SMS 2fa endpoint, all tokens have format ID:TOKEN:DURATION:EXP (MS SINCE EPOCH)

        // here, well, the PE token has no duration OR expiration (ID:TOKEN)
        // the HB token has format ID:TOKEN:EXP
        // and the GS tokens (I have checked, god knows there's one that has a different format to mess with me) have format ID:TOKEN:DURATION
        // conclusion

        // so what to do? Don't trust apple at all. For PET, assume 300s if no duration. For everything else, guess whether the token is epoch time or duration
        // by seeing if the number is greater than 40 years in milliseconds. No token should reasonably have a duration longer than that (besides otherwise its in secs)

        self.tokens = headers.get_all("X-Apple-GS-Token").iter().chain(headers.get_all("X-Apple-HB-Token").iter()).map(|header| {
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

        if let Some(pet) = headers.get("X-Apple-PE-Token") {
            self.parse_pet_header(pet.to_str().unwrap());
            return Ok(LoginState::LoggedIn);
        }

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

        self.tokens = res.headers().get_all("X-Apple-GS-Token").iter().chain(res.headers().get_all("X-Apple-HB-Token").iter()).map(|header| {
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

        if let Some(pet) = res.headers().get("X-Apple-PE-Token") {
            self.parse_pet_header(pet.to_str().unwrap());
            return Ok(LoginState::LoggedIn);
        }

        Ok(LoginState::NeedsLogin)
    }

    pub async fn verify_security_key(&mut self, body: AuthenticationFSAResponse) -> Result<LoginState, Error> {
        let headers = self.build_2fa_headers(true).await?;
        // println!("Recieved code: {}", code);

        // body.security_code = Some(VerifyCode { code });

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

        // same as SMS 2FA
        self.tokens = res.headers().get_all("X-Apple-GS-Token").iter().chain(res.headers().get_all("X-Apple-HB-Token").iter()).map(|header| {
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

        if let Some(pet) = res.headers().get("X-Apple-PE-Token") {
            self.parse_pet_header(pet.to_str().unwrap());
            return Ok(LoginState::LoggedIn);
        }

        Ok(LoginState::NeedsLogin)
    }

    fn parse_pet_header(&mut self, data: &str) {
        let decoded = String::from_utf8(base64::decode(data).unwrap()).unwrap();
        self.tokens.insert("com.apple.gs.idms.pet".to_string(), FetchedToken { token: decoded.split(":").nth(1).unwrap().to_string(), expiration: SystemTime::now() + Duration::from_secs(decoded.split(":").nth(2).map(|a| a.parse::<u64>().expect("Bad pet format")).unwrap_or(300)) });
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
