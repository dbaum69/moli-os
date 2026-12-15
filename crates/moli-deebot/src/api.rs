//! Ecovacs cloud API: account login, device verification and enumeration.
//!
//! Protocol observed from the maintained `deebot-client` 18.9.0 and the older
//! `ecovacs-deebot.js` (no code copied). The login is a signed `GET` to the
//! private API `gl-<cc>-api.ecovacs.com`; a device id never seen before is met
//! with code `1013`, which means the account must verify this device with a
//! one-time code e-mailed to it (see [`Ecovacs::request_device_verification_code`]
//! and [`Ecovacs::verify_device`]). After login (or verification) a signed `GET`
//! to the OpenAPI host yields an auth code, and a portal `POST` exchanges it for
//! a user token; the device list is another portal `POST`.

use std::fmt::Write as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, bail};
use base64::Engine as _;
use md5::{Digest, Md5};
use rsa::Pkcs1v15Encrypt;
use rsa::pkcs8::DecodePublicKey;
use serde_json::{Value, json};

const AUTH_DOMAIN: &str = "ecovacs.com";
const AUTH_DOMAIN_YD: &str = "yeedi.com";
const APP_CODE: &str = "global_e";
const APP_CODE_YD: &str = "yd_global_e";
// Ecovacs rejects stale app versions with code 1013; keep this current with
// the maintained deebot-client library (18.9.0 → 3.14.0).
const APP_VERSION: &str = "3.14.0";
const APP_VERSION_YD: &str = "1.3.0";
const CHANNEL: &str = "google_play";
const DEVICE_TYPE: &str = "1";
const LANG: &str = "EN";
const REALM: &str = "ecouser.net";

const USERLOGIN_APPKEY: &str = "1520391301804";
const USERLOGIN_SECRET: &str = "6c319b2a5cd3e66e39159c2e28f2fce9";
const USERLOGIN_APPKEY_YD: &str = "1581917520081";
const USERLOGIN_SECRET_YD: &str = "ed5b3dd9a0253de7d90305d077eb5fee";
const GETAUTH_APPKEY: &str = "1520391491841";
const GETAUTH_SECRET: &str = "77ef58ce3afbe337da74aa8c5ab963a9";
const GETAUTH_APPKEY_YD: &str = "1581923437995";
const GETAUTH_SECRET_YD: &str = "304a71592690995b2bb304e66b5ddee6";

const BIZ_TYPE: &str = "ECOVACS_IOT";
const ANDROID_MODEL: &str = "Pixel 7";
const ANDROID_SYSTEM: &str = "Android 14";
const PUBLIC_KEY_CONFIG: &str = "PUBLIC.KEY.CONFIG";

const HTTP_LIMIT: Duration = Duration::from_secs(15);
const MAX_BODY: usize = 1 << 20;

/// What a `login` attempt resolved to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginOutcome {
    /// Fully logged in; a user token is held.
    Complete,
    /// Ecovacs needs this device verified with an e-mailed code first. Call
    /// [`Ecovacs::request_device_verification_code`] then [`Ecovacs::verify_device`].
    NeedsDeviceVerification,
}

/// The result of a signed private-API call.
enum PrivateOutcome {
    Data(Value),
    VerificationRequired,
}

fn md5_hex(text: &str) -> String {
    let mut hasher = Md5::new();
    hasher.update(text.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(32);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

/// Percent-encode a query value as `encodeURIComponent` does (keep the
/// unreserved set, escape everything else). Values are signed in their raw
/// form, so only the URL copy is encoded.
fn enc(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for &byte in value.as_bytes() {
        let c = byte as char;
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '!' | '~' | '*' | '\'' | '(' | ')') {
            out.push(c);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// A logged-in Ecovacs cloud session.
pub struct Ecovacs {
    yeedi: bool,
    country: String,
    continent: String,
    device_id: String,
    resource: String,
    account: String,
    password_hash: String,
    uid: String,
    access_token: String,
    user_token: String,
    public_key: Option<rsa::RsaPublicKey>,
}

impl Ecovacs {
    /// A fresh session for a client `device_id` (a stable 32-hex id; its first
    /// 8 chars are the OCF-style resource).
    #[must_use]
    pub fn new(country: &str, continent: &str, device_id: &str, yeedi: bool) -> Self {
        Self {
            yeedi,
            country: country.to_uppercase(),
            continent: continent.to_lowercase(),
            device_id: device_id.to_owned(),
            resource: device_id.chars().take(8).collect(),
            account: String::new(),
            password_hash: String::new(),
            uid: String::new(),
            access_token: String::new(),
            user_token: String::new(),
            public_key: None,
        }
    }

    fn domain(&self) -> &'static str {
        if self.yeedi { AUTH_DOMAIN_YD } else { AUTH_DOMAIN }
    }
    fn app_code(&self) -> &'static str {
        if self.yeedi { APP_CODE_YD } else { APP_CODE }
    }
    fn app_version(&self) -> &'static str {
        if self.yeedi { APP_VERSION_YD } else { APP_VERSION }
    }

    /// The meta fields that go in the private URL path and in the sign text.
    /// `deebot-client` lower-cases the country here, in both the path and the
    /// signature, so we do too.
    fn meta(&self) -> Vec<(String, String)> {
        vec![
            ("country".into(), self.country.to_lowercase()),
            ("lang".into(), LANG.into()),
            ("deviceId".into(), self.device_id.clone()),
            ("appCode".into(), self.app_code().into()),
            ("appVersion".into(), self.app_version().into()),
            ("channel".into(), CHANNEL.into()),
            ("deviceType".into(), DEVICE_TYPE.into()),
        ]
    }

    /// `md5(appkey + sorted("k=v"…) + secret)` over the given params.
    fn sign(appkey: &str, params: &[(String, String)], secret: &str) -> String {
        let mut sorted: Vec<&(String, String)> = params.iter().collect();
        sorted.sort_by(|a, b| a.0.cmp(&b.0));
        let mut text = String::from(appkey);
        for (k, v) in sorted {
            text.push_str(k);
            text.push('=');
            text.push_str(v);
        }
        text.push_str(secret);
        md5_hex(&text)
    }

    /// Request metadata shared by every private call.
    fn request_meta(&self) -> Vec<(String, String)> {
        vec![
            ("requestId".to_owned(), md5_hex(&now_ms().to_string())),
            ("authTimespan".to_owned(), now_ms().to_string()),
            ("authTimeZone".to_owned(), "GMT-8".to_owned()),
        ]
    }

    /// Start a login with the account id and its (plaintext) password. The
    /// password is hashed before it leaves this process. Returns whether the
    /// login completed or the device must be verified first.
    pub async fn login(
        &mut self,
        account: &str,
        password: &str,
    ) -> anyhow::Result<LoginOutcome> {
        self.account = account.to_owned();
        self.password_hash = md5_hex(password);
        let params = vec![
            ("account".to_owned(), self.account.clone()),
            ("password".to_owned(), self.password_hash.clone()),
        ];
        match self.private_get("user/login", params).await.context("user/login")? {
            PrivateOutcome::Data(data) => {
                self.finish_login(&data).await?;
                Ok(LoginOutcome::Complete)
            }
            PrivateOutcome::VerificationRequired => Ok(LoginOutcome::NeedsDeviceVerification),
        }
    }

    /// Ask Ecovacs to e-mail a one-time code that authorizes this device id.
    /// Call after [`login`](Self::login) returns `NeedsDeviceVerification`.
    pub async fn request_device_verification_code(&mut self) -> anyhow::Result<()> {
        let encrypted = self.encrypt_account().await?;
        let params = vec![
            ("encryptEmail".to_owned(), encrypted),
            ("verifyType".to_owned(), "EMAIL_VERIFY_DEVICE".to_owned()),
            ("supportChar".to_owned(), "N".to_owned()),
            ("isForce".to_owned(), "N".to_owned()),
        ];
        match self
            .private_get("user/sendEmailVerifyCode", params)
            .await
            .context("sendEmailVerifyCode")?
        {
            PrivateOutcome::Data(_) => Ok(()),
            PrivateOutcome::VerificationRequired => {
                bail!("sendEmailVerifyCode a encore renvoyé 1013")
            }
        }
    }

    /// Verify this device with the one-time code e-mailed to the account, then
    /// finish the login.
    pub async fn verify_device(&mut self, verification_code: &str) -> anyhow::Result<()> {
        let encrypted = self.encrypt_account().await?;
        let params = vec![
            ("encryptAccount".to_owned(), encrypted),
            ("backUpEmail".to_owned(), String::new()),
            ("verifyCode".to_owned(), verification_code.trim().to_owned()),
            ("model".to_owned(), ANDROID_MODEL.to_owned()),
            ("system".to_owned(), ANDROID_SYSTEM.to_owned()),
        ];
        match self.private_get("user/verifyDevice", params).await.context("verifyDevice")? {
            PrivateOutcome::Data(data) => self.finish_login(&data).await,
            PrivateOutcome::VerificationRequired => bail!("code de vérification refusé"),
        }
    }

    /// The account's devices (raw portal entries: `did`, `class`, `name`…).
    pub async fn devices(&self) -> anyhow::Result<Vec<Value>> {
        let body = json!({
            "todo": "GetDeviceList", "userid": self.uid,
            "auth": {
                "with": "users", "userid": self.uid, "realm": REALM,
                "token": self.user_token, "resource": self.resource,
            },
        });
        let resp = self.portal(&body).await.context("GetDeviceList")?;
        Ok(resp["devices"].as_array().cloned().unwrap_or_default())
    }

    /// From a login/verify `data` object (uid + accessToken), mint the user
    /// token via getAuthCode + loginByItToken.
    async fn finish_login(&mut self, data: &Value) -> anyhow::Result<()> {
        self.uid = data["uid"].as_str().context("login: no uid")?.to_owned();
        self.access_token = data["accessToken"]
            .as_str()
            .context("login: no accessToken")?
            .to_owned();

        // getAuthCode (OpenAPI host, params only in the sign text).
        let (auth_key, auth_secret) = if self.yeedi {
            (GETAUTH_APPKEY_YD, GETAUTH_SECRET_YD)
        } else {
            (GETAUTH_APPKEY, GETAUTH_SECRET)
        };
        let mut ap = vec![
            ("uid".to_owned(), self.uid.clone()),
            ("accessToken".to_owned(), self.access_token.clone()),
            ("bizType".to_owned(), BIZ_TYPE.to_owned()),
            ("deviceId".to_owned(), self.device_id.clone()),
            ("authTimespan".to_owned(), now_ms().to_string()),
            ("openId".to_owned(), "global".to_owned()),
        ];
        let sign = Self::sign(auth_key, &ap, auth_secret);
        ap.push(("authAppkey".to_owned(), auth_key.to_owned()));
        ap.push(("authSign".to_owned(), sign));
        let auth_url = format!(
            "https://gl-{cc}-openapi.{dom}/v1/global/auth/getAuthCode",
            cc = self.country.to_lowercase(),
            dom = self.domain(),
        );
        let adata = self.get_json(&auth_url, &ap).await.context("getAuthCode")?;
        let auth_code = adata["authCode"].as_str().context("no authCode")?.to_owned();

        // loginByItToken (portal POST) → user token.
        let org = if self.yeedi { "ECOYDWW" } else { "ECOWW" };
        let body = json!({
            "todo": "loginByItToken", "edition": "ECOGLOBLE", "userId": self.uid,
            "token": auth_code, "realm": REALM, "resource": self.resource,
            "org": org, "last": "", "country": self.country,
        });
        let resp = self.portal(&body).await.context("loginByItToken")?;
        self.user_token = resp["token"].as_str().context("no user token")?.to_owned();
        if let Some(uid) = resp["userId"].as_str() {
            self.uid = uid.to_owned();
        }
        Ok(())
    }

    /// A signed private-API `GET` to `gl-<cc>-api`. Adds the request metadata,
    /// signs with the login key, and maps the Ecovacs status code: `0000` →
    /// data, `1013` → device verification, `1005`/`1010` → bad credentials.
    async fn private_get(
        &self,
        endpoint: &str,
        mut params: Vec<(String, String)>,
    ) -> anyhow::Result<PrivateOutcome> {
        let (login_key, login_secret) = if self.yeedi {
            (USERLOGIN_APPKEY_YD, USERLOGIN_SECRET_YD)
        } else {
            (USERLOGIN_APPKEY, USERLOGIN_SECRET)
        };
        params.extend(self.request_meta());
        let mut sign_params = self.meta();
        sign_params.extend(params.iter().cloned());
        let sign = Self::sign(login_key, &sign_params, login_secret);
        params.push(("authAppkey".to_owned(), login_key.to_owned()));
        params.push(("authSign".to_owned(), sign));

        let url = format!(
            "https://gl-{cc}-api.{dom}/v1/private/{cc}/{LANG}/{dev}/{app}/{ver}/{CHANNEL}/{DEVICE_TYPE}/{endpoint}",
            cc = self.country.to_lowercase(),
            dom = self.domain(),
            dev = self.device_id,
            app = self.app_code(),
            ver = self.app_version(),
        );
        let value = self.get_json(&url, &params).await?;
        let code = value["code"].as_str().unwrap_or_default();
        let msg = value["msg"].as_str().unwrap_or_default();
        match code {
            "0000" => Ok(PrivateOutcome::Data(value["data"].clone())),
            "1013" => Ok(PrivateOutcome::VerificationRequired),
            "1005" | "1010" => bail!("identifiants Ecovacs refusés (code {code}: {msg})"),
            _ => bail!("Ecovacs a refusé (code {code}: {msg})"),
        }
    }

    /// The account's RSA-encrypted id (base64), using Ecovacs' current public
    /// key. Both `encryptEmail` and `encryptAccount` are this value.
    async fn encrypt_account(&mut self) -> anyhow::Result<String> {
        let key = self.public_key().await?;
        let mut rng = rand::thread_rng();
        let cipher = key
            .encrypt(&mut rng, Pkcs1v15Encrypt, self.account.as_bytes())
            .context("RSA encrypt account")?;
        Ok(base64::engine::general_purpose::STANDARD.encode(cipher))
    }

    /// Ecovacs' account-encryption public key, fetched once via `getConfig`.
    async fn public_key(&mut self) -> anyhow::Result<rsa::RsaPublicKey> {
        if let Some(key) = &self.public_key {
            return Ok(key.clone());
        }
        let params = vec![("keys".to_owned(), PUBLIC_KEY_CONFIG.to_owned())];
        let PrivateOutcome::Data(data) = self
            .private_get("common/getConfig", params)
            .await
            .context("getConfig")?
        else {
            bail!("getConfig a renvoyé 1013");
        };
        let entries = data.as_array().context("getConfig: pas une liste")?;
        let raw = entries
            .iter()
            .find(|e| e["key"].as_str() == Some(PUBLIC_KEY_CONFIG))
            .and_then(|e| e["value"].as_str())
            .context("getConfig: clé publique absente")?;
        let encoded = serde_json::from_str::<Value>(raw)
            .ok()
            .and_then(|v| v["publicKey"].as_str().map(str::to_owned))
            .context("getConfig: publicKey illisible")?;
        let der = base64::engine::general_purpose::STANDARD
            .decode(encoded.trim())
            .context("clé publique base64")?;
        let key = rsa::RsaPublicKey::from_public_key_der(&der)
            .context("clé publique DER (RSA attendue)")?;
        self.public_key = Some(key.clone());
        Ok(key)
    }

    /// A signed `GET` to an absolute URL, returning the parsed JSON body.
    async fn get_json(&self, base: &str, params: &[(String, String)]) -> anyhow::Result<Value> {
        let query = params
            .iter()
            .map(|(k, v)| format!("{k}={}", enc(v)))
            .collect::<Vec<_>>()
            .join("&");
        let url = moli_net::WebUrl::parse(&format!("{base}?{query}"))?;
        let request = http::Request::builder()
            .method(http::Method::GET)
            .uri(&url.path);
        let (status, bytes) = moli_net::web(
            &url.host,
            url.port,
            url.tls,
            moli_net::empty(request)?,
            HTTP_LIMIT,
            MAX_BODY,
        )
        .await?;
        serde_json::from_slice(&bytes)
            .with_context(|| format!("{} a répondu {status} (pas du JSON)", url.host))
    }

    /// A portal `POST` (JSON), returning the whole response on success.
    async fn portal(&self, body: &Value) -> anyhow::Result<Value> {
        let url = moli_net::WebUrl::parse(&format!(
            "https://api-app.dc-{}.ww.ecouser.net/api/users/user.do",
            self.continent
        ))?;
        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri(&url.path)
            .header(http::header::CONTENT_TYPE, "application/json");
        let (status, bytes) = moli_net::web(
            &url.host,
            url.port,
            url.tls,
            moli_net::json_body(request, body)?,
            HTTP_LIMIT,
            MAX_BODY,
        )
        .await?;
        let value: Value = serde_json::from_slice(&bytes)
            .with_context(|| format!("{} a répondu {status} (pas du JSON)", url.host))?;
        let ok = value["result"].as_str() == Some("ok")
            || value["ret"].as_str() == Some("ok")
            || value["msg"].as_str() == Some("success");
        if !ok {
            bail!(
                "portal {} a échoué: errno={} error={}",
                body["todo"],
                value["errno"],
                value["error"]
            );
        }
        Ok(value)
    }
}

/// Generate a fresh client device id (32 hex); its first 8 chars are the
/// resource. A driver persists one; this mints a fresh one.
#[must_use]
pub fn new_device_id() -> String {
    md5_hex(&format!("moli-deebot-{}", now_ms()))
}

/// A STABLE client device id derived from a seed (same seed → same id), so a
/// given install keeps one resource and Ecovacs does not re-verify it.
#[must_use]
pub fn new_device_id_for(seed: &str) -> String {
    md5_hex(seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Live login + device enumeration. Skipped unless `DEEBOT_ACCOUNT` and
    /// `DEEBOT_PASSWORD` are set (password never printed). Prints each device's
    /// class/name so M2 can model it.
    #[tokio::test]
    async fn live_login_and_list() {
        let (Ok(account), Ok(password)) =
            (std::env::var("DEEBOT_ACCOUNT"), std::env::var("DEEBOT_PASSWORD"))
        else {
            return;
        };
        let country = std::env::var("DEEBOT_COUNTRY").unwrap_or_else(|_| "FR".to_owned());
        let continent = std::env::var("DEEBOT_CONTINENT").unwrap_or_else(|_| "eu".to_owned());
        // A STABLE device id (its resource is stable across runs, so Ecovacs
        // does not treat each attempt as a new device). Overridable via env.
        let device_id = std::env::var("DEEBOT_DEVICE_ID")
            .unwrap_or_else(|_| new_device_id_for("moli-deebot-test"));
        eprintln!("device_id resource = {}", &device_id[..8]);
        let mut api = Ecovacs::new(&country, &continent, &device_id, false);
        match api.login(&account, &password).await.expect("login") {
            LoginOutcome::Complete => {}
            LoginOutcome::NeedsDeviceVerification => {
                if let Ok(code) = std::env::var("DEEBOT_VERIFY_CODE") {
                    eprintln!("vérification device avec le code email…");
                    api.verify_device(&code).await.expect("verify_device");
                } else {
                    eprintln!(
                        "DEVICE_VERIFICATION_REQUISE: envoi du code email…"
                    );
                    api.request_device_verification_code()
                        .await
                        .expect("request code");
                    eprintln!(
                        "CODE_ENVOYE: relancer avec DEEBOT_VERIFY_CODE=<code reçu par email>"
                    );
                    return;
                }
            }
        }
        let devices = api.devices().await.expect("devices");
        eprintln!("=== {} appareil(s) ===", devices.len());
        for d in &devices {
            eprintln!(
                "  class={} name={} nick={} company={} did={}",
                d["class"], d["name"], d["nick"], d["company"], d["did"]
            );
        }
        assert!(!devices.is_empty(), "aucun appareil");
    }
}
