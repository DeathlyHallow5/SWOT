//! TLS protocol parameters of every HTTPS web app: which protocol versions the server accepts and
//! which cipher suite it prefers from an ordinary client's offer. Each check is one plain client
//! handshake opening that is dropped after the ServerHello; nothing is sent after it.
//!
//! The handshakes are built by hand because the TLS library Adrenaline uses for requests only speaks
//! TLS 1.2 and 1.3, and a deprecated version can only be observed by offering it.

use super::each;
use crate::model::{AssetKind, Confidence, Finding, Severity};
use crate::module::{Ctx, Impact, Module, ModuleInfo, Phase};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub struct Tls;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Version {
    Tls10,
    Tls11,
    Tls12,
    Tls13,
}

impl Version {
    pub const ALL: [Version; 4] = [
        Version::Tls10,
        Version::Tls11,
        Version::Tls12,
        Version::Tls13,
    ];

    fn wire(self) -> [u8; 2] {
        match self {
            Version::Tls10 => [3, 1],
            Version::Tls11 => [3, 2],
            Version::Tls12 => [3, 3],
            Version::Tls13 => [3, 4],
        }
    }

    fn from_wire(b: [u8; 2]) -> Option<Self> {
        Version::ALL.into_iter().find(|v| v.wire() == b)
    }

    pub fn label(self) -> &'static str {
        match self {
            Version::Tls10 => "1.0",
            Version::Tls11 => "1.1",
            Version::Tls12 => "1.2",
            Version::Tls13 => "1.3",
        }
    }
}

/// Cipher suites offered for TLS 1.2 and below, strongest first. A server that honours its own
/// preference list and picks a CBC or RSA key exchange suite reveals that preference.
const SUITES: &[(u16, &str, bool)] = &[
    (0xC02C, "ECDHE-ECDSA-AES256-GCM-SHA384", false),
    (0xC030, "ECDHE-RSA-AES256-GCM-SHA384", false),
    (0xC02B, "ECDHE-ECDSA-AES128-GCM-SHA256", false),
    (0xC02F, "ECDHE-RSA-AES128-GCM-SHA256", false),
    (0xCCA9, "ECDHE-ECDSA-CHACHA20-POLY1305", false),
    (0xCCA8, "ECDHE-RSA-CHACHA20-POLY1305", false),
    (0xC024, "ECDHE-ECDSA-AES256-CBC-SHA384", true),
    (0xC028, "ECDHE-RSA-AES256-CBC-SHA384", true),
    (0xC023, "ECDHE-ECDSA-AES128-CBC-SHA256", true),
    (0xC027, "ECDHE-RSA-AES128-CBC-SHA256", true),
    (0xC00A, "ECDHE-ECDSA-AES256-CBC-SHA", true),
    (0xC014, "ECDHE-RSA-AES256-CBC-SHA", true),
    (0xC009, "ECDHE-ECDSA-AES128-CBC-SHA", true),
    (0xC013, "ECDHE-RSA-AES128-CBC-SHA", true),
    (0x009D, "RSA-AES256-GCM-SHA384", true),
    (0x009C, "RSA-AES128-GCM-SHA256", true),
    (0x0035, "RSA-AES256-CBC-SHA", true),
    (0x002F, "RSA-AES128-CBC-SHA", true),
    (0x000A, "RSA-3DES-EDE-CBC-SHA", true),
];

const TLS13_SUITES: &[(u16, &str)] = &[
    (0x1302, "TLS_AES_256_GCM_SHA384"),
    (0x1303, "TLS_CHACHA20_POLY1305_SHA256"),
    (0x1301, "TLS_AES_128_GCM_SHA256"),
];

/// Name of a cipher suite and whether it counts as weak (no forward secrecy or CBC/3DES).
pub fn suite(id: u16) -> (String, bool) {
    if let Some((_, name, weak)) = SUITES.iter().find(|(i, _, _)| *i == id) {
        return (name.to_string(), *weak);
    }
    if let Some((_, name)) = TLS13_SUITES.iter().find(|(i, _)| *i == id) {
        return (name.to_string(), false);
    }
    (format!("0x{id:04X}"), false)
}

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn extension(out: &mut Vec<u8>, kind: u16, body: &[u8]) {
    push_u16(out, kind);
    push_u16(out, body.len() as u16);
    out.extend_from_slice(body);
}

fn random(len: usize) -> Vec<u8> {
    // Not a secret: the handshake never completes. A fixed pattern would still work but would
    // make Adrenaline trivially recognisable, so mix in the clock.
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x5eed);
    let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// A ClientHello that offers exactly `version`. For TLS 1.3 the legacy version is 1.2 and the
/// real offer sits in `supported_versions`, as the protocol requires.
pub fn client_hello(host: &str, version: Version) -> Vec<u8> {
    let mut body = Vec::new();
    let legacy = if version == Version::Tls13 {
        Version::Tls12
    } else {
        version
    };
    body.extend_from_slice(&legacy.wire());
    body.extend(random(32));
    body.push(0); // no session id
    let mut suites = Vec::new();
    if version == Version::Tls13 {
        for (id, _) in TLS13_SUITES {
            push_u16(&mut suites, *id);
        }
    } else {
        for (id, _, _) in SUITES {
            push_u16(&mut suites, *id);
        }
    }
    push_u16(&mut body, suites.len() as u16);
    body.extend(suites);
    body.extend_from_slice(&[1, 0]); // null compression only

    let mut ext = Vec::new();
    if host.parse::<IpAddr>().is_err() && host.len() < 250 {
        let mut sni = Vec::new();
        push_u16(&mut sni, host.len() as u16 + 3);
        sni.push(0);
        push_u16(&mut sni, host.len() as u16);
        sni.extend_from_slice(host.as_bytes());
        extension(&mut ext, 0x0000, &sni);
    }
    // supported_groups: x25519, secp256r1, secp384r1
    extension(&mut ext, 0x000A, &[0, 6, 0, 0x1D, 0, 0x17, 0, 0x18]);
    // ec_point_formats: uncompressed
    extension(&mut ext, 0x000B, &[1, 0]);
    if version >= Version::Tls12 {
        // signature_algorithms: ecdsa/rsa-pss/rsa with sha256/384/512
        extension(
            &mut ext,
            0x000D,
            &[
                0, 16, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x08, 0x04, 0x08, 0x05, 0x08, 0x06,
                0x04, 0x01, 0x05, 0x01,
            ],
        );
    }
    if version == Version::Tls13 {
        extension(&mut ext, 0x002B, &[2, 3, 4]);
        let mut share = vec![0, 36, 0, 0x1D, 0, 32];
        share.extend(random(32));
        extension(&mut ext, 0x0033, &share);
        extension(&mut ext, 0x002D, &[1, 1]); // psk_key_exchange_modes: psk_dhe_ke
    }
    push_u16(&mut body, ext.len() as u16);
    body.extend(ext);

    let mut handshake = vec![1, 0, 0, 0];
    let len = body.len() as u32;
    handshake[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
    handshake.extend(body);

    // Record-layer version 3.1 is what every server accepts regardless of the offered version.
    let mut record = vec![22, 3, 1];
    push_u16(&mut record, handshake.len() as u16);
    record.extend(handshake);
    record
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// ServerHello with the negotiated version and cipher suite.
    Accepted { version: Version, cipher: u16 },
    /// A TLS alert, or a ServerHello for a version we did not offer.
    Rejected,
    /// Connection closed or garbage; nothing can be concluded.
    Unknown,
}

/// Interpret the first record a server sent in reply to [`client_hello`].
pub fn parse_answer(bytes: &[u8]) -> Answer {
    if bytes.len() < 5 {
        return Answer::Unknown;
    }
    match bytes[0] {
        21 => return Answer::Rejected,
        22 => {}
        _ => return Answer::Unknown,
    }
    let record_len = u16::from_be_bytes([bytes[3], bytes[4]]) as usize;
    let Some(record) = bytes.get(5..5 + record_len.min(bytes.len() - 5)) else {
        return Answer::Unknown;
    };
    if record.len() < 4 || record[0] != 2 {
        return Answer::Unknown;
    }
    let body = &record[4..];
    if body.len() < 35 {
        return Answer::Unknown;
    }
    let mut version = Version::from_wire([body[0], body[1]]);
    let sid_len = body[34] as usize;
    let mut at = 35 + sid_len;
    let Some(cipher_bytes) = body.get(at..at + 2) else {
        return Answer::Unknown;
    };
    let cipher = u16::from_be_bytes([cipher_bytes[0], cipher_bytes[1]]);
    at += 3; // cipher + compression
    if let Some(ext_len) = body.get(at..at + 2) {
        let ext_len = u16::from_be_bytes([ext_len[0], ext_len[1]]) as usize;
        at += 2;
        let end = (at + ext_len).min(body.len());
        while at + 4 <= end {
            let kind = u16::from_be_bytes([body[at], body[at + 1]]);
            let len = u16::from_be_bytes([body[at + 2], body[at + 3]]) as usize;
            at += 4;
            if kind == 0x002B && len == 2 && at + 2 <= end {
                version = Version::from_wire([body[at], body[at + 1]]);
            }
            at += len;
        }
    }
    match version {
        Some(version) => Answer::Accepted { version, cipher },
        None => Answer::Rejected,
    }
}

/// One handshake opening against `addr` for `host`, offering `version`.
pub async fn probe(addr: SocketAddr, host: &str, version: Version) -> Answer {
    let io = Duration::from_secs(5);
    let Ok(Ok(mut stream)) = tokio::time::timeout(io, TcpStream::connect(addr)).await else {
        return Answer::Unknown;
    };
    if tokio::time::timeout(io, stream.write_all(&client_hello(host, version)))
        .await
        .is_err()
    {
        return Answer::Unknown;
    }
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    loop {
        match tokio::time::timeout(io, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() >= 5 {
                    let need = 5 + u16::from_be_bytes([buf[3], buf[4]]) as usize;
                    if buf[0] != 22 || buf.len() >= need || buf.len() > 16 * 1024 {
                        break;
                    }
                }
            }
            Ok(Err(_)) => break,
        }
    }
    let _ = stream.shutdown().await;
    parse_answer(&buf)
}

/// (severity, title, detail, fix, rule) of one TLS finding.
pub type Issue = (Severity, &'static str, String, &'static str, &'static str);

/// Findings for one origin from the version answers and the preferred TLS 1.2 cipher.
pub fn issues(answers: &[(Version, Answer)]) -> (Vec<&'static str>, Vec<Issue>) {
    let accepted: Vec<Version> = answers
        .iter()
        .filter_map(|(v, a)| match a {
            Answer::Accepted { version, .. } if version == v => Some(*v),
            _ => None,
        })
        .collect();
    let mut out = Vec::new();
    if accepted.contains(&Version::Tls10) {
        out.push((
            Severity::Medium,
            "Deprecated TLS 1.0 accepted",
            "The server completed a TLS 1.0 handshake opening. TLS 1.0 is deprecated (RFC 8996)."
                .to_string(),
            "Disable TLS 1.0 and 1.1; offer TLS 1.2 and 1.3 only.",
            "tls.version.tls10",
        ));
    }
    if accepted.contains(&Version::Tls11) {
        out.push((
            Severity::Low,
            "Deprecated TLS 1.1 accepted",
            "The server completed a TLS 1.1 handshake opening. TLS 1.1 is deprecated (RFC 8996)."
                .to_string(),
            "Disable TLS 1.0 and 1.1; offer TLS 1.2 and 1.3 only.",
            "tls.version.tls11",
        ));
    }
    if accepted.contains(&Version::Tls12) && !accepted.contains(&Version::Tls13) {
        out.push((
            Severity::Info,
            "TLS 1.3 not offered",
            "The server negotiated TLS 1.2 but did not accept a TLS 1.3 offer.".to_string(),
            "Enable TLS 1.3 on the server or load balancer.",
            "tls.version.tls13-missing",
        ));
    }
    if let Some(cipher) = answers.iter().find_map(|(v, a)| match a {
        Answer::Accepted { version, cipher }
            if *v == Version::Tls12 && *version == Version::Tls12 =>
        {
            Some(*cipher)
        }
        _ => None,
    }) {
        let (name, weak) = suite(cipher);
        if weak {
            out.push((
                Severity::Low,
                "Weak cipher suite preferred for TLS 1.2",
                format!("Offered modern AEAD suites first, the server chose {name}."),
                "Prefer ECDHE with AES-GCM or ChaCha20-Poly1305 and drop CBC, 3DES and RSA key exchange.",
                "tls.cipher.weak",
            ));
        }
    }
    (accepted.iter().map(|v| v.label()).collect(), out)
}

#[async_trait::async_trait]
impl Module for Tls {
    fn info(&self) -> ModuleInfo {
        ModuleInfo {
            name: "tls",
            phase: Phase::Analyze,
            description: "Accepted TLS versions and preferred cipher suite of every HTTPS service",
            needs_key: None,
            impact: Impact::Safe,
        }
    }

    async fn run(&self, ctx: &Ctx) -> anyhow::Result<()> {
        let apps: Vec<(String, String, SocketAddr)> = ctx
            .assets(AssetKind::WebApp)
            .into_iter()
            .filter_map(|a| {
                let url = url::Url::parse(&a.key).ok()?;
                if url.scheme() != "https" {
                    return None;
                }
                let ip: IpAddr = a.attrs.get("ip")?.as_str()?.parse().ok()?;
                let host = url.host_str()?.trim_matches(['[', ']']).to_string();
                Some((
                    a.key.clone(),
                    host,
                    SocketAddr::new(ip, url.port().unwrap_or(443)),
                ))
            })
            .collect();
        each(ctx, apps, 4, |(origin, host, addr)| async move {
            let mut answers = Vec::new();
            for version in Version::ALL {
                if ctx.throttle().await.is_err() || !ctx.scope.ip_in_scope(addr.ip()) {
                    return;
                }
                answers.push((version, probe(addr, &host, version).await));
            }
            if answers.iter().all(|(_, a)| matches!(a, Answer::Unknown)) {
                ctx.log(
                    "info",
                    format!("{origin}: no TLS answer, versions not recorded"),
                );
                return;
            }
            let (versions, findings) = issues(&answers);
            let app_id = crate::model::asset_id(AssetKind::WebApp, &origin);
            let preferred = answers.iter().find_map(|(v, a)| match a {
                Answer::Accepted { cipher, .. } if *v == Version::Tls12 => Some(suite(*cipher).0),
                _ => None,
            });
            let mut app = crate::model::Asset::new(AssetKind::WebApp, origin.clone(), "http")
                .attr("tls_versions", versions.clone())
                .attr("tls_checked", true);
            if let Some(p) = preferred {
                app = app.attr("tls_cipher", p);
            }
            ctx.asset(app);
            for (sev, title, detail, fix, rule) in findings {
                ctx.finding(
                    Finding::new("tls", sev, title)
                        .on(app_id.clone())
                        .detail(detail)
                        .evidence(format!("accepted versions: {}", versions.join(", ")))
                        .fix(fix)
                        .rule(rule)
                        .confidence(Confidence::Likely),
                );
            }
        })
        .await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server_hello(version: [u8; 2], cipher: u16, supported: Option<[u8; 2]>) -> Vec<u8> {
        let mut body = version.to_vec();
        body.extend([7u8; 32]);
        body.push(0);
        body.extend(cipher.to_be_bytes());
        body.push(0);
        let mut ext = Vec::new();
        if let Some(v) = supported {
            extension(&mut ext, 0x002B, &v);
        }
        extension(&mut ext, 0xFF01, &[0]);
        push_u16(&mut body, ext.len() as u16);
        body.extend(ext);
        let mut hs = vec![2, 0, 0, body.len() as u8];
        hs.extend(body);
        let mut rec = vec![22, 3, 3];
        push_u16(&mut rec, hs.len() as u16);
        rec.extend(hs);
        rec
    }

    #[test]
    fn client_hello_is_well_formed() {
        for v in Version::ALL {
            let hello = client_hello("example.test", v);
            assert_eq!(hello[0], 22);
            let record_len = u16::from_be_bytes([hello[3], hello[4]]) as usize;
            assert_eq!(hello.len(), 5 + record_len);
            assert_eq!(hello[5], 1);
            let hs_len = u32::from_be_bytes([0, hello[6], hello[7], hello[8]]) as usize;
            assert_eq!(record_len, 4 + hs_len);
            let expected = if v == Version::Tls13 {
                [3, 3]
            } else {
                v.wire()
            };
            assert_eq!(hello[9..11], expected);
            let has_sni = hello.windows(12).any(|w| w == b"example.test");
            assert!(has_sni);
        }
        let ip_hello = client_hello("203.0.113.5", Version::Tls12);
        assert!(
            !ip_hello.windows(11).any(|w| w == b"203.0.113.5"),
            "no SNI for IPs"
        );
    }

    #[test]
    fn answers_are_interpreted() {
        assert_eq!(
            parse_answer(&server_hello([3, 3], 0xC02F, None)),
            Answer::Accepted {
                version: Version::Tls12,
                cipher: 0xC02F
            }
        );
        assert_eq!(
            parse_answer(&server_hello([3, 3], 0x1301, Some([3, 4]))),
            Answer::Accepted {
                version: Version::Tls13,
                cipher: 0x1301
            }
        );
        assert_eq!(
            parse_answer(&server_hello([3, 1], 0x002F, None)),
            Answer::Accepted {
                version: Version::Tls10,
                cipher: 0x002F
            }
        );
        assert_eq!(parse_answer(&[21, 3, 3, 0, 2, 2, 70]), Answer::Rejected);
        assert_eq!(
            parse_answer(b"HTTP/1.1 400 Bad Request\r\n"),
            Answer::Unknown
        );
        assert_eq!(parse_answer(&[22, 3]), Answer::Unknown);
        assert_eq!(suite(0x000A), ("RSA-3DES-EDE-CBC-SHA".into(), true));
        assert!(!suite(0xC02F).1);
        assert_eq!(suite(0xBEEF).0, "0xBEEF");
    }

    #[test]
    fn findings_follow_the_accepted_versions() {
        let answers = vec![
            (
                Version::Tls10,
                Answer::Accepted {
                    version: Version::Tls10,
                    cipher: 0x002F,
                },
            ),
            (Version::Tls11, Answer::Rejected),
            (
                Version::Tls12,
                Answer::Accepted {
                    version: Version::Tls12,
                    cipher: 0x0035,
                },
            ),
            (Version::Tls13, Answer::Rejected),
        ];
        let (versions, findings) = issues(&answers);
        assert_eq!(versions, ["1.0", "1.2"]);
        let rules: Vec<&str> = findings.iter().map(|f| f.4).collect();
        assert_eq!(
            rules,
            [
                "tls.version.tls10",
                "tls.version.tls13-missing",
                "tls.cipher.weak"
            ]
        );
        let modern = vec![
            (Version::Tls10, Answer::Rejected),
            (Version::Tls11, Answer::Rejected),
            (
                Version::Tls12,
                Answer::Accepted {
                    version: Version::Tls12,
                    cipher: 0xC02F,
                },
            ),
            (
                Version::Tls13,
                Answer::Accepted {
                    version: Version::Tls13,
                    cipher: 0x1301,
                },
            ),
        ];
        assert!(issues(&modern).1.is_empty());
        // A server answering a TLS 1.0 offer with 1.2 did not accept 1.0.
        let downgraded = vec![(
            Version::Tls10,
            Answer::Accepted {
                version: Version::Tls12,
                cipher: 0xC02F,
            },
        )];
        assert!(issues(&downgraded).0.is_empty());
    }

    #[tokio::test]
    async fn probe_reads_a_canned_server_hello() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let n = s.read(&mut buf).await.unwrap();
            assert_eq!(buf[0], 22);
            assert!(n > 40);
            s.write_all(&server_hello([3, 3], 0xC030, None))
                .await
                .unwrap();
        });
        assert_eq!(
            probe(addr, "example.test", Version::Tls12).await,
            Answer::Accepted {
                version: Version::Tls12,
                cipher: 0xC030
            }
        );
    }
}
