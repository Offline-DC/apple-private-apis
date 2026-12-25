pub mod anisette;
mod client;
use std::fmt::Display;

pub use client::{AppleAccount, LoginState, TrustedPhoneNumber, AuthenticationExtras, VerifyBody, CircleSendMessage, GenerateVerificationTokenRequest, AuthenticationFSAResponse, AuthenticationFSAChallenge};
pub use omnisette::{LoginClientInfo, default_provider, ArcAnisetteClient, DefaultAnisetteProvider};



use thiserror::Error;
#[derive(Debug, Error)]
pub enum Error {
    #[error("Failed to parse the response")]
    Parse,
    #[error("Failed to authenticate.")]
    AuthSrp,
    #[error("Failed to have a happy birthday!.")]
    HappyBirthdayError,
    #[error("Bad 2fa code.")]
    Bad2faCode,
    #[error("{1} ({0})")]
    AuthSrpWithMessage(i64, String),
    #[error("Please login to appleid.apple.com to fix this account")]
    ExtraStep(String),
    #[error("Failed to parse a plist {0}")]
    PlistError(#[from] plist::Error),
    /// Apple's sign-in server (or the network in front of it) sent a web page, not a plist.
    /// Keep "Failed to parse a plist" and "<html": matrix-app matches on them (matrix-app#55).
    #[error("Failed to parse a plist: Apple's sign-in server answered HTTP {status} with a web page (<html> \"{page}\") instead of a plist")]
    HtmlInsteadOfPlist { status: u16, page: String },
    #[error("Request failed {0}")]
    ReqwestError(#[from] reqwest::Error),
    #[error("Failed getting anisette data {0}")]
    ErrorGettingAnisette(#[from] omnisette::AnisetteError),
    #[error("Disable Advanced Data Protection")]
    FailedGetting2FAConfig,
    #[error("Serde Error")]
    SerdeError(#[from] serde_json::Error),
    /// GSA answered the sign-in `init` step without usable SRP values (salt, B, i, c).
    /// The detail names the missing fields and lists the reply's keys.
    #[error("GSA init reply missing SRP fields ({0})")]
    UnexpectedInitReply(String),
    #[error("Disable hardware authentication keys and try again!")]
    HardwareKeyError,
}