//! Safe TCP port pipeline: connect scan of common ports on admitted IPs only, through the shared
//! rate limiter, then a short banner read from services that speak first. No raw packets, no
//! payloads beyond what a normal client sends.

use super::each;
use crate::model::{Asset, AssetKind, Finding, Severity, asset_id};
use crate::module::{Ctx, Impact, Module, ModuleInfo, Phase};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

pub struct Ports;

/// (port, service) — the usual suspects on internet-facing hosts.
pub const TOP_PORTS: &[(u16, &str)] = &[
    (21, "ftp"),
    (22, "ssh"),
    (23, "telnet"),
    (25, "smtp"),
    (53, "dns"),
    (80, "http"),
    (110, "pop3"),
    (111, "rpcbind"),
    (135, "msrpc"),
    (139, "netbios"),
    (143, "imap"),
    (389, "ldap"),
    (443, "https"),
    (445, "smb"),
    (465, "smtps"),
    (587, "submission"),
    (636, "ldaps"),
    (873, "rsync"),
    (993, "imaps"),
    (995, "pop3s"),
    (1080, "socks"),
    (1433, "mssql"),
    (1521, "oracle"),
    (1883, "mqtt"),
    (2049, "nfs"),
    (2375, "docker"),
    (2376, "docker-tls"),
    (3000, "http"),
    (3306, "mysql"),
    (3389, "rdp"),
    (4443, "https"),
    (5000, "http"),
    (5432, "postgresql"),
    (5601, "kibana"),
    (5672, "amqp"),
    (5900, "vnc"),
    (5984, "couchdb"),
    (6379, "redis"),
    (6443, "kubernetes"),
    (7001, "weblogic"),
    (8000, "http"),
    (8008, "http"),
    (8080, "http"),
    (8081, "http"),
    (8088, "http"),
    (8443, "https"),
    (8888, "http"),
    (9000, "http"),
    (9090, "http"),
    (9200, "elasticsearch"),
    (9300, "elasticsearch"),
    (9443, "https"),
    (10000, "webmin"),
    (10250, "kubelet"),
    (11211, "memcached"),
    (15672, "rabbitmq"),
    (27017, "mongodb"),
];

pub fn service(port: u16) -> &'static str {
    TOP_PORTS
        .iter()
        .find(|(p, _)| *p == port)
        .map(|(_, s)| *s)
        .unwrap_or("unknown")
}

/// Ports where the web probe should look for an HTTP service.
pub fn is_web(port: u16, banner: &str) -> bool {
    matches!(
        service(port),
        "http"
            | "https"
            | "kibana"
            | "rabbitmq"
            | "webmin"
            | "elasticsearch"
            | "couchdb"
            | "weblogic"
    ) || banner.starts_with("HTTP/")
}

/// A port that should not be reachable from the internet, with how bad that is.
pub fn exposure(port: u16) -> Option<(Severity, &'static str)> {
    Some(match service(port) {
        "docker" | "kubelet" => (Severity::High, "Container management API exposed"),
        "redis" | "memcached" | "mongodb" | "elasticsearch" | "couchdb" => (
            Severity::High,
            "Database without built-in auth by default exposed",
        ),
        "mysql" | "postgresql" | "mssql" | "oracle" => (Severity::Medium, "Database port exposed"),
        "telnet" => (Severity::Medium, "Telnet exposed (clear-text login)"),
        "rdp" | "vnc" => (Severity::Medium, "Remote desktop exposed"),
        "smb" | "netbios" | "msrpc" | "rpcbind" | "nfs" => {
            (Severity::Medium, "File sharing / RPC service exposed")
        }
        "ftp" => (Severity::Low, "FTP exposed (clear-text)"),
        "rsync" | "ldap" | "mqtt" | "amqp" | "socks" => (Severity::Low, "Internal service exposed"),
        _ => return None,
    })
}

async fn probe(addr: SocketAddr) -> Option<String> {
    let mut s = tokio::time::timeout(Duration::from_millis(1500), TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let mut buf = [0u8; 256];
    let n = tokio::time::timeout(Duration::from_millis(1200), s.read(&mut buf))
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or(0);
    let banner: String = String::from_utf8_lossy(&buf[..n])
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(160)
        .collect();
    Some(banner.trim().to_string())
}

#[async_trait::async_trait]
impl Module for Ports {
    fn info(&self) -> ModuleInfo {
        ModuleInfo {
            name: "ports",
            phase: Phase::Ports,
            description: "TCP connect scan of 57 common ports with banners",
            needs_key: None,
            impact: Impact::Safe,
        }
    }

    async fn run(&self, ctx: &Ctx) -> anyhow::Result<()> {
        let ips: Vec<IpAddr> = ctx.scope.ips();
        let jobs: Vec<(IpAddr, u16)> = ips
            .iter()
            .flat_map(|ip| TOP_PORTS.iter().map(move |(p, _)| (*ip, *p)))
            .collect();
        each(ctx, jobs, 32, |(ip, port)| async move {
            // Scope is checked again right before the packet leaves.
            if !ctx.scope.ip_in_scope(ip) || ctx.throttle().await.is_err() {
                return;
            }
            let Some(banner) = probe(SocketAddr::new(ip, port)).await else { return };
            let key = match ip {
                IpAddr::V6(_) => format!("[{ip}]:{port}/tcp"),
                IpAddr::V4(_) => format!("{ip}:{port}/tcp"),
            };
            let mut a = Asset::new(AssetKind::Port, key, "ports").attr("port", port).attr("service", service(port)).attr("web", is_web(port, &banner));
            if !banner.is_empty() {
                a = a.attr("banner", banner.clone());
            }
            let Some(pid) = ctx.asset(a) else { return };
            ctx.edge(&asset_id(AssetKind::Ip, &ip.to_string()), &pid, "has_port");
            if let Some((sev, title)) = exposure(port) {
                ctx.finding(
                    Finding::new("ports", sev, title)
                        .on(pid)
                        .detail(format!("{ip}:{port} ({}) accepts connections from the internet.", service(port)))
                        .evidence(if banner.is_empty() { "TCP connect succeeded".to_string() } else { banner })
                        .fix("Restrict the port with a firewall or bind the service to a private interface.")
                        .rule("ports.exposed"),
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

    #[test]
    fn port_table() {
        assert_eq!(TOP_PORTS.len(), 57);
        assert_eq!(service(6379), "redis");
        assert_eq!(exposure(2375).unwrap().0, Severity::High);
        assert!(exposure(443).is_none());
        assert!(
            is_web(8443, "")
                && is_web(31337, "HTTP/1.1 200 OK")
                && !is_web(22, "SSH-2.0-OpenSSH_9.6")
        );
    }

    #[tokio::test]
    async fn reads_banner_from_local_listener() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let (mut s, _) = l.accept().await.unwrap();
            s.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await.unwrap();
        });
        assert_eq!(probe(addr).await.as_deref(), Some("SSH-2.0-OpenSSH_9.6"));
    }
}
