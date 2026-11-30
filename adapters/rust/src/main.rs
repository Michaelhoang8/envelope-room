//! Public-fixture HPKE adapter. Deterministic entropy is ONLY for known-answer tests.
use hpke::{
    aead::{Aead, AesGcm128, ChaCha20Poly1305},
    kdf::HkdfSha256,
    kem::X25519HkdfSha256,
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, PskBundle, Serializable,
};
use rand_core::{Infallible, TryCryptoRng, TryRng};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{Read, Write},
};

type Kem = X25519HkdfSha256;
type Private = <Kem as KemTrait>::PrivateKey;
type Public = <Kem as KemTrait>::PublicKey;
type Encapped = <Kem as KemTrait>::EncappedKey;
const LIMIT: u64 = 1_048_576;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Message {
    data: String,
    aad: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Export {
    context: String,
    length: usize,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: u8,
    operation: String,
    mode: u8,
    aead: u16,
    info: String,
    pk_r: String,
    sk_r: String,
    ikm_e: String,
    enc: String,
    sk_s: String,
    pk_s: String,
    psk: String,
    psk_id: String,
    messages: Vec<Message>,
    exports: Vec<Export>,
}
#[derive(Serialize)]
struct Step {
    position: usize,
    sequence_before: usize,
    sequence_after: usize,
    status: String,
    data: Option<String>,
}
#[derive(Serialize)]
struct Response {
    schema: u8,
    implementation: &'static str,
    status: String,
    enc: String,
    recipient_public: String,
    recipient_private_serialized: String,
    steps: Vec<Step>,
    exports: Vec<String>,
}
impl Response {
    fn empty() -> Self {
        Self {
            schema: 1,
            implementation: "rust-hpke/0.15.2",
            status: "completed".into(),
            enc: String::new(),
            recipient_public: String::new(),
            recipient_private_serialized: String::new(),
            steps: vec![],
            exports: vec![],
        }
    }
}

// This implements the library's RNG interface solely to feed published ikmE.
// There is deliberately no general-purpose key generation or real-data endpoint.
struct FixtureEntropy {
    bytes: Vec<u8>,
    offset: usize,
}
impl TryRng for FixtureEntropy {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        assert!(
            self.offset + out.len() <= self.bytes.len(),
            "fixture entropy exhausted"
        );
        out.copy_from_slice(&self.bytes[self.offset..self.offset + out.len()]);
        self.offset += out.len();
        Ok(())
    }
}
impl TryCryptoRng for FixtureEntropy {}

fn bytes(value: &str, max: usize) -> Result<Vec<u8>, String> {
    if value.len() > max * 2
        || value.len() % 2 != 0
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("expected bounded lowercase hexadecimal".into());
    }
    hex::decode(value).map_err(|_| "invalid hexadecimal".into())
}
fn key(value: &str) -> Result<Vec<u8>, String> {
    let b = bytes(value, 32)?;
    if b.len() != 32 {
        return Err("key/encapsulation must contain exactly 32 bytes".into());
    }
    Ok(b)
}
fn validate(r: &Request) -> Result<(), String> {
    if r.schema != 1
        || r.mode > 3
        || ![1, 3].contains(&r.aead)
        || !["seal", "open"].contains(&r.operation.as_str())
    {
        return Err("unsupported contract/profile".into());
    }
    bytes(&r.info, 1024)?;
    if r.messages.is_empty() || r.messages.len() > 300 || r.exports.len() > 8 {
        return Err("message/export count bound".into());
    }
    for m in &r.messages {
        bytes(&m.data, 4112)?;
        bytes(&m.aad, 1024)?;
    }
    for e in &r.exports {
        bytes(&e.context, 1024)?;
        if e.length > 64 {
            return Err("export length bound".into());
        }
    }
    let psk = bytes(&r.psk, 64)?;
    let id = bytes(&r.psk_id, 1024)?;
    if r.mode % 2 == 1 {
        if psk.len() < 32 || id.is_empty() {
            return Err("PSK modes require at least 32 fixture bytes and a nonempty ID".into());
        }
    } else if !psk.is_empty() || !id.is_empty() {
        return Err("PSK fields forbidden in this mode".into());
    }
    if r.operation == "seal" {
        key(&r.pk_r)?;
        key(&r.ikm_e)?;
        if !r.sk_r.is_empty() || !r.enc.is_empty() || !r.pk_s.is_empty() {
            return Err("receiver-only fields in seal request".into());
        }
        if r.mode >= 2 {
            key(&r.sk_s)?;
        } else if !r.sk_s.is_empty() {
            return Err("authentication key forbidden".into());
        }
    } else {
        key(&r.sk_r)?;
        key(&r.enc)?;
        if !r.pk_r.is_empty() || !r.ikm_e.is_empty() || !r.sk_s.is_empty() {
            return Err("sender-only fields in open request".into());
        }
        if r.mode >= 2 {
            key(&r.pk_s)?;
        } else if !r.pk_s.is_empty() {
            return Err("authentication key forbidden".into());
        }
    }
    Ok(())
}
fn execute<A: Aead>(r: &Request) -> Result<Response, String> {
    let mut out = Response::empty();
    let info = bytes(&r.info, 1024)?;
    let psk = bytes(&r.psk, 64)?;
    let psk_id = bytes(&r.psk_id, 1024)?;
    let bundle = PskBundle::new(&psk, &psk_id).map_err(|_| "invalid PSK bundle")?;
    if r.operation == "seal" {
        let pk = Public::from_bytes(&key(&r.pk_r)?).map_err(|_| "invalid public key")?;
        let auth = if r.mode >= 2 {
            let sk =
                Private::from_bytes(&key(&r.sk_s)?).map_err(|_| "invalid authentication key")?;
            let pk = Kem::sk_to_pk(&sk);
            Some((sk, pk))
        } else {
            None
        };
        let mode = match r.mode {
            0 => OpModeS::Base,
            1 => OpModeS::Psk(bundle),
            2 => OpModeS::Auth(auth.unwrap()),
            _ => OpModeS::AuthPsk(auth.unwrap(), bundle),
        };
        let mut rng = FixtureEntropy {
            bytes: key(&r.ikm_e)?,
            offset: 0,
        };
        let setup = hpke::setup_sender_with_rng::<A, HkdfSha256, Kem>(&mode, &pk, &info, &mut rng);
        let (enc, mut context) = match setup {
            Ok(v) => v,
            Err(_) => {
                out.status = "setup_rejected".into();
                return Ok(out);
            }
        };
        if rng.offset != 32 {
            return Err("unexpected fixture entropy consumption".into());
        }
        out.enc = hex::encode(enc.to_bytes());
        out.recipient_public = hex::encode(pk.to_bytes());
        for (i, m) in r.messages.iter().enumerate() {
            let ct = context
                .seal(&bytes(&m.data, 4112)?, &bytes(&m.aad, 1024)?)
                .map_err(|_| "seal rejected")?;
            out.steps.push(Step {
                position: i,
                sequence_before: i,
                sequence_after: i + 1,
                status: "sealed".into(),
                data: Some(hex::encode(ct)),
            });
        }
        for e in &r.exports {
            let mut value = vec![0; e.length];
            context
                .export(&bytes(&e.context, 1024)?, &mut value)
                .map_err(|_| "export rejected")?;
            out.exports.push(hex::encode(value));
        }
    } else {
        let sk = Private::from_bytes(&key(&r.sk_r)?).map_err(|_| "invalid private key")?;
        let enc = Encapped::from_bytes(&key(&r.enc)?).map_err(|_| "invalid encapsulation")?;
        let auth = if r.mode >= 2 {
            Some(Public::from_bytes(&key(&r.pk_s)?).map_err(|_| "invalid authentication key")?)
        } else {
            None
        };
        let mode = match r.mode {
            0 => OpModeR::Base,
            1 => OpModeR::Psk(bundle),
            2 => OpModeR::Auth(auth.unwrap()),
            _ => OpModeR::AuthPsk(auth.unwrap(), bundle),
        };
        let setup = hpke::setup_receiver::<A, HkdfSha256, Kem>(&mode, &sk, &enc, &info);
        let mut context = match setup {
            Ok(v) => v,
            Err(_) => {
                out.status = "setup_rejected".into();
                return Ok(out);
            }
        };
        out.enc = r.enc.clone();
        out.recipient_public = hex::encode(Kem::sk_to_pk(&sk).to_bytes());
        out.recipient_private_serialized = hex::encode(sk.to_bytes());
        let mut sequence = 0;
        for (i, m) in r.messages.iter().enumerate() {
            let before = sequence;
            let opened = context.open(&bytes(&m.data, 4112)?, &bytes(&m.aad, 1024)?);
            let (status, data) = match opened {
                Ok(pt) => {
                    sequence += 1;
                    ("opened", Some(hex::encode(pt)))
                }
                Err(_) => ("authentication_failed", None),
            };
            out.steps.push(Step {
                position: i,
                sequence_before: before,
                sequence_after: sequence,
                status: status.into(),
                data,
            });
        }
        for e in &r.exports {
            let mut value = vec![0; e.length];
            context
                .export(&bytes(&e.context, 1024)?, &mut value)
                .map_err(|_| "export rejected")?;
            out.exports.push(hex::encode(value));
        }
    }
    Ok(out)
}
fn run() -> Result<Response, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut raw = Vec::new();
    if args.len() == 2 || args.len() == 3 {
        if args[0] != "--request" || (args.len() == 3 && args[2] != "--owned") {
            return Err("usage: --request fixture.json [--owned]".into());
        }
        if args.len() == 3 {
            std::thread::spawn(|| {
                let mut b = [0; 1];
                loop {
                    match std::io::stdin().read(&mut b) {
                        Ok(1) => (),
                        _ => std::process::exit(71),
                    }
                }
            });
        }
        File::open(&args[1])
            .map_err(|_| "request file unavailable")?
            .take(LIMIT + 1)
            .read_to_end(&mut raw)
            .map_err(|_| "request read failed")?;
    } else if args.is_empty() {
        std::io::stdin()
            .take(LIMIT + 1)
            .read_to_end(&mut raw)
            .map_err(|_| "request read failed")?;
    } else {
        return Err("invalid arguments".into());
    }
    if raw.len() > LIMIT as usize {
        return Err("request byte bound".into());
    }
    let r: Request = serde_json::from_slice(&raw).map_err(|_| "invalid strict JSON request")?;
    validate(&r)?;
    match r.aead {
        1 => execute::<AesGcm128>(&r),
        _ => execute::<ChaCha20Poly1305>(&r),
    }
}
fn main() {
    let (value, code) = match run() {
        Ok(v) => (serde_json::to_value(v).unwrap(), 0),
        Err(e) => (
            serde_json::json!({"schema":1,"status":"invalid_request","error":e}),
            2,
        ),
    };
    println!("{}", value);
    let _ = std::io::stdout().flush();
    std::process::exit(code);
}
