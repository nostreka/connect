// SPDX-License-Identifier: MPL-2.0
//! Relay sealed notifications to APNs. Connect forwards each box unread.
use crate::{
    directory::Directory,
    error::{Error, Result, ensure},
    now, option,
    store::{PushToken, encoded},
    valid_id,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    fs,
    io::{self, Read},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::{Semaphore, mpsc};

const KINDS: [&str; 7] = [
    "question",
    "approval",
    "failed",
    "finished",
    "tet-message",
    "tet-card",
    "tet-reminder",
];
// Together with the longest conversation ID, the payload stays under the 4 KiB APNs limit.
const MAX_BOX: usize = 3584;
const MAX_CONVERSATION: usize = 128;
// APNs rejects an apns-collapse-id longer than 64 bytes.
const MAX_EVENT: usize = 64;
// APNs rejects provider tokens older than an hour and refreshes more often than every 20 minutes.
const BEARER_TTL_SECS: i64 = 45 * 60;
// An operator's notification bucket (60 units, one per second) refills within this time.
pub const REFILL_SECS: u64 = 60;
const APPLE: [&str; 2] = [
    "https://api.sandbox.push.apple.com",
    "https://api.push.apple.com",
];

pub struct Notice {
    kind: &'static str,
    event: String,
    conversation: String,
    pub recipients: Vec<(String, String)>,
}

pub struct Delivery {
    account: String,
    host: String,
    device: String,
    registration: i64,
    token: String,
    production: bool,
    topic: String,
    event: String,
    payload: Vec<u8>,
}

// Visible ASCII without JSON escapes keeps the payload size exact.
fn label(v: &Value, max: usize) -> Result<String> {
    v.as_str()
        .filter(|s| {
            (1..=max).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
        })
        .map(str::to_owned)
        .ok_or(Error(400))
}

// The event ID is both the collapse header and a payload field for the extension.
fn event_id(v: &Value) -> Result<String> {
    v.as_str()
        .filter(|s| {
            (1..=MAX_EVENT).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
        })
        .map(str::to_owned)
        .ok_or(Error(400))
}

impl Notice {
    pub fn parse(v: &Value, max_recipients: usize) -> Result<Self> {
        let kind = KINDS
            .into_iter()
            .find(|k| v["kind"] == *k)
            .ok_or(Error(400))?;
        let list = v["recipients"].as_array().ok_or(Error(400))?;
        ensure(list.len() <= max_recipients, 400)?;
        let mut seen = HashSet::with_capacity(list.len());
        let mut recipients = Vec::with_capacity(list.len());
        for r in list {
            let device = r["device"]
                .as_str()
                .filter(|d| valid_id(d))
                .ok_or(Error(400))?;
            let sealed = r["box"]
                .as_str()
                .filter(|b| encoded(b, 16, MAX_BOX))
                .ok_or(Error(400))?;
            ensure(seen.insert(device), 400)?;
            recipients.push((device.to_owned(), sealed.to_owned()));
        }
        Ok(Self {
            kind,
            event: event_id(&v["eventId"])?,
            conversation: label(&v["conversation"], MAX_CONVERSATION)?,
            recipients,
        })
    }

    pub fn delivery(
        &self,
        account: &str,
        host: &str,
        device: &str,
        target: PushToken,
        sealed: &str,
    ) -> Delivery {
        Delivery {
            account: account.to_owned(),
            host: host.to_owned(),
            device: device.to_owned(),
            registration: target.id,
            token: target.token,
            production: target.production,
            topic: target.topic,
            event: self.event.clone(),
            payload: payload(self.kind, &self.event, &self.conversation, sealed),
        }
    }
}

// The phone's extension opens the box. Until then the alert shows generic copy.
fn payload(kind: &str, event: &str, conversation: &str, sealed: &str) -> Vec<u8> {
    let title = if kind.starts_with("tet-") {
        "Tet"
    } else {
        "Nostreka"
    };
    serde_json::to_vec(&json!({
        "aps": {
            "alert": {"title": title, "body": "Nowe powiadomienie"},
            "mutable-content": 1,
            "sound": "default",
            "thread-id": conversation,
        },
        "box": sealed,
        "kind": kind,
        "eventId": event,
    }))
    .unwrap()
}

fn origin(production: bool) -> String {
    let origin = APPLE[usize::from(production)].to_owned();
    // Tests point each environment at a local fake APNs.
    #[cfg(test)]
    let origin = option(if production {
        "CONNECT_TEST_APNS_PRODUCTION"
    } else {
        "CONNECT_TEST_APNS_DEVELOPMENT"
    })
    .unwrap_or(origin);
    origin
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn apple_id(name: &str) -> io::Result<String> {
    option(name)
        .filter(|v| {
            v.len() == 10
                && v.bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        })
        .ok_or_else(|| invalid(&format!("Invalid {name}")))
}

pub struct Apns {
    client: reqwest::Client,
    key: EncodingKey,
    header: Header,
    team: String,
    // Issued at, in Unix seconds, and the signed token.
    bearer: Mutex<Option<(i64, String)>>,
}

impl Apns {
    // Notifications stay off unless all three settings are present.
    pub fn from_env() -> io::Result<Option<Self>> {
        let names = [
            "CONNECT_APNS_KEY_FILE",
            "CONNECT_APNS_KEY_ID",
            "CONNECT_APNS_TEAM_ID",
        ];
        match names.iter().filter(|n| option(n).is_some()).count() {
            0 => return Ok(None),
            3 => {}
            _ => {
                return Err(invalid(
                    "Set CONNECT_APNS_KEY_FILE, CONNECT_APNS_KEY_ID and CONNECT_APNS_TEAM_ID together",
                ));
            }
        }
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(apple_id(names[1])?);
        let team = apple_id(names[2])?;
        let mut pem = String::new();
        fs::File::open(option(names[0]).unwrap())
            .and_then(|file| file.take(8192).read_to_string(&mut pem))
            .map_err(|_| invalid("Cannot read CONNECT_APNS_KEY_FILE"))?;
        let body: String = pem
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with("-----"))
            .collect();
        let der = STANDARD
            .decode(body)
            .map_err(|_| invalid("Invalid CONNECT_APNS_KEY_FILE"))?;
        let apns = Self {
            client: reqwest::Client::builder()
                .http2_prior_knowledge()
                .connect_timeout(Duration::from_secs(10))
                .timeout(Duration::from_secs(30))
                .build()
                .map_err(io::Error::other)?,
            key: EncodingKey::from_ec_der(&der),
            header,
            team,
            bearer: Mutex::new(None),
        };
        apns.bearer()
            .map_err(|_| invalid("Invalid CONNECT_APNS_KEY_FILE"))?;
        Ok(Some(apns))
    }

    // APNs compares iat with its own clock, so the age is wall-clock time, also across a suspend.
    fn bearer(&self) -> Result<String> {
        let mut cached = self.bearer.lock().unwrap();
        let time = now() / 1000;
        if let Some((issued, token)) = cached.as_ref()
            && time - issued < BEARER_TTL_SECS
        {
            return Ok(token.clone());
        }
        let claims = json!({"iss": self.team, "iat": time});
        let token =
            jsonwebtoken::encode(&self.header, &claims, &self.key).map_err(|_| Error(500))?;
        *cached = Some((time, token.clone()));
        Ok(token)
    }

    // APNs refused this provider token. Concurrent refusals of it sign one replacement.
    fn forget(&self, used: &str) {
        let mut cached = self.bearer.lock().unwrap();
        if cached.as_ref().is_some_and(|(_, token)| token == used) {
            *cached = None;
        }
    }

    // Each delivery is attempted once. A failure is logged without the token or box.
    async fn send(&self, d: Delivery, dir: &Directory) {
        // Access can end while a delivery waits for a slot. Check it right before sending.
        let registration = d.registration;
        let (account, host, device) = (d.account, d.host, d.device);
        let current = dir
            .wait_call(move |s| s.deliverable(&account, &host, &device, registration))
            .await;
        if !matches!(current, Ok(true)) {
            return;
        }
        let Ok(bearer) = self.bearer() else {
            eprintln!("Cannot sign the APNs provider token");
            return;
        };
        let origin = origin(d.production);
        let response = self
            .client
            .post(format!("{origin}/3/device/{}", d.token))
            .header("authorization", format!("bearer {bearer}"))
            .header("apns-topic", d.topic)
            .header("apns-push-type", "alert")
            .header("apns-priority", "10")
            .header("apns-collapse-id", d.event)
            .body(d.payload)
            .send()
            .await;
        match response {
            Ok(r) if r.status().is_success() => {}
            Ok(r) if r.status() == reqwest::StatusCode::GONE => {
                if dir
                    .wait_call(move |s| s.store.expire_push(registration))
                    .await
                    .is_err()
                {
                    eprintln!("Cannot forget an APNs token that is no longer valid");
                }
            }
            Ok(r) => {
                if r.status() == reqwest::StatusCode::FORBIDDEN {
                    self.forget(&bearer);
                }
                let status = r.status().as_u16();
                let body = r.bytes().await.unwrap_or_default();
                let reason = serde_json::from_slice::<Value>(&body).unwrap_or_default()["reason"]
                    .as_str()
                    .filter(|s| s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
                    .unwrap_or_default()
                    .to_owned();
                eprintln!("APNs rejected a notification: {status} {reason}");
            }
            Err(e) => eprintln!("APNs request failed: {}", e.without_url()),
        }
    }
}

pub async fn run(apns: Apns, mut queue: mpsc::Receiver<Delivery>, dir: Directory) {
    let apns = Arc::new(apns);
    let slots = 64;
    // Tests hold deliveries in line behind a single slot.
    #[cfg(test)]
    let slots = option("CONNECT_TEST_APNS_SLOTS").map_or(slots, |n| n.parse().unwrap());
    let slots = Arc::new(Semaphore::new(slots));
    while let Some(delivery) = queue.recv().await {
        let Ok(slot) = slots.clone().acquire_owned().await else {
            break;
        };
        let (apns, dir) = (apns.clone(), dir.clone());
        tokio::spawn(async move {
            apns.send(delivery, &dir).await;
            drop(slot);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Catches a larger box, event or conversation cap pushing a payload past the 4 KiB APNs limit.
    #[test]
    fn largest_payload_fits_apns() {
        let sealed = "A".repeat(MAX_BOX);
        let event = "e".repeat(MAX_EVENT);
        let conversation = "c".repeat(MAX_CONVERSATION);
        for kind in KINDS {
            assert!(payload(kind, &event, &conversation, &sealed).len() <= 4096);
        }
    }

    // Catches an event ID that APNs would reject as a collapse ID or that is not URL-safe.
    #[test]
    fn event_ids_are_short_and_url_safe() {
        let notice = |event: &str| {
            Notice::parse(
                &json!({"kind": "question", "eventId": event, "conversation": "c", "recipients": []}),
                1,
            )
        };
        assert!(notice(&format!("{}-._~", "e".repeat(MAX_EVENT - 4))).is_ok());
        for bad in [
            "",
            "event 1",
            "event:1",
            "event/1",
            &"e".repeat(MAX_EVENT + 1),
        ] {
            assert_eq!(notice(bad).err().map(|e| e.0), Some(400), "{bad}");
        }
    }
}
