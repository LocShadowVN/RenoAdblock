//! Transparent TCP interception listener for Linux `nftables`/`iptables` REDIRECT
//! (recovers original destination via `SO_ORIGINAL_DST` and peeks TLS ClientHello SNI).
//!
//! Enables AdGuard-style capture of applications that ignore OS System Proxy settings,
//! with zero custom kernel modules required.

use crate::http_proxy::{handle_transparent_http_stream, handle_transparent_tls_stream, ProxyError, ProxyRuntime};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tracing::{debug, info, warn};

/// Extracts the Server Name Indication (SNI) hostname from a raw TLS ClientHello record.
pub fn extract_tls_client_hello_sni(buf: &[u8]) -> Option<String> {
    // TLS record header: type(1) == 0x16 (Handshake), version(2), length(2)
    if buf.len() < 43 || buf[0] != 0x16 {
        return None;
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let end = (5 + record_len).min(buf.len());
    let hs = &buf[5..end];
    // Handshake type 0x01 == ClientHello, length(3), client_version(2), random(32)
    if hs.len() < 38 || hs[0] != 0x01 {
        return None;
    }
    let mut pos = 38usize;
    // Session ID
    if pos >= hs.len() {
        return None;
    }
    let sid_len = hs[pos] as usize;
    pos += 1 + sid_len;
    // Cipher Suites
    if pos + 2 > hs.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2 + cs_len;
    // Compression Methods
    if pos >= hs.len() {
        return None;
    }
    let comp_len = hs[pos] as usize;
    pos += 1 + comp_len;
    // Extensions length
    if pos + 2 > hs.len() {
        return None;
    }
    let ext_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_len).min(hs.len());

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        if pos + len > ext_end {
            break;
        }
        // Extension 0x0000 = server_name
        if ext_type == 0x0000 && len >= 5 {
            let list_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
            let mut p = pos + 2;
            let list_end = (p + list_len).min(pos + len);
            while p + 3 <= list_end {
                let name_type = hs[p];
                let name_len = u16::from_be_bytes([hs[p + 1], hs[p + 2]]) as usize;
                p += 3;
                if p + name_len > list_end {
                    break;
                }
                if name_type == 0x00 {
                    if let Ok(s) = std::str::from_utf8(&hs[p..p + name_len]) {
                        return Some(s.to_ascii_lowercase());
                    }
                    return None;
                }
                p += name_len;
            }
        }
        pos += len;
    }
    None
}

/// Runs the transparent TCP proxy listener (intended for Linux `nftables`/`iptables` REDIRECT).
pub async fn run_transparent_proxy(
    bind_addr: SocketAddr,
    runtime: Arc<ProxyRuntime>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), ProxyError> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| ProxyError::Bind(bind_addr.to_string(), e))?;
    info!("RenoAdblock transparent proxy listening on {bind_addr}");

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    info!("Transparent proxy shutting down");
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let local = stream.local_addr().unwrap_or(bind_addr);
                        let rt = Arc::clone(&runtime);
                        tokio::spawn(async move {
                            if let Err(e) = handle_transparent_conn(stream, peer, local, rt).await {
                                debug!("Transparent connection ended: {e}");
                            }
                        });
                    }
                    Err(e) => warn!("Transparent accept error: {e}"),
                }
            }
        }
    }
    Ok(())
}

async fn handle_transparent_conn(
    stream: TcpStream,
    peer: SocketAddr,
    local: SocketAddr,
    runtime: Arc<ProxyRuntime>,
) -> Result<(), String> {
    let orig_dst = original_dst(&stream);
    let client_app = reno_platform::resolve_local_client_app(peer, local);

    let mut peek_buf = [0u8; 2048];
    let n = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.peek(&mut peek_buf),
    )
    .await
    .map_err(|_| "Transparent peek timeout".to_string())?
    .map_err(|e| e.to_string())?;
    if n == 0 {
        return Ok(());
    }

    if peek_buf[0] == 0x16 {
        let sni = extract_tls_client_hello_sni(&peek_buf[..n]);
        let (target_host, target_port) = match (sni, orig_dst) {
            (Some(host), Some(dst)) => (host, dst.port()),
            (Some(host), None) => (host, 443),
            (None, Some(dst)) => (dst.ip().to_string(), dst.port()),
            (None, None) => return Err("Cannot determine transparent TLS destination".into()),
        };
        handle_transparent_tls_stream(stream, target_host, target_port, client_app, runtime).await
    } else {
        handle_transparent_http_stream(stream, orig_dst, client_app, runtime).await
    }
}

#[cfg(target_os = "linux")]
fn original_dst(stream: &TcpStream) -> Option<SocketAddr> {
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::os::fd::AsRawFd;

    const SOL_IP: i32 = 0;
    const SO_ORIGINAL_DST: i32 = 80;

    #[repr(C)]
    struct SockAddrIn {
        sin_family: u16,
        sin_port: u16,
        sin_addr: u32,
        sin_zero: [u8; 8],
    }

    unsafe extern "C" {
        fn getsockopt(
            sockfd: i32,
            level: i32,
            optname: i32,
            optval: *mut std::ffi::c_void,
            optlen: *mut u32,
        ) -> i32;
    }

    let mut addr = SockAddrIn {
        sin_family: 0,
        sin_port: 0,
        sin_addr: 0,
        sin_zero: [0; 8],
    };
    let mut len = std::mem::size_of::<SockAddrIn>() as u32;
    let rc = unsafe {
        getsockopt(
            stream.as_raw_fd(),
            SOL_IP,
            SO_ORIGINAL_DST,
            (&mut addr as *mut SockAddrIn).cast(),
            &mut len,
        )
    };
    if rc == 0 && addr.sin_family == 2 {
        let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr));
        let port = u16::from_be(addr.sin_port);
        if port > 0 && !ip.is_unspecified() {
            return Some(SocketAddr::V4(SocketAddrV4::new(ip, port)));
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn original_dst(_stream: &TcpStream) -> Option<SocketAddr> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sni_from_raw_tls_client_hello() {
        let host = b"ads.example.com";
        let sni_entry_len = 3 + host.len();
        let sni_list_len = 2 + sni_entry_len;
        let ext_len = 4 + sni_list_len;

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        hs.extend_from_slice(&[0, 0, 0]); // placeholder length
        hs.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        hs.extend_from_slice(&[0u8; 32]); // random
        hs.push(0); // session id len
        hs.extend_from_slice(&[0, 2, 0x13, 0x01]); // cipher suites
        hs.extend_from_slice(&[1, 0]); // compression
        hs.extend_from_slice(&(ext_len as u16).to_be_bytes());
        hs.extend_from_slice(&0x0000u16.to_be_bytes()); // SNI ext
        hs.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
        hs.extend_from_slice(&(sni_entry_len as u16).to_be_bytes());
        hs.push(0x00); // host_name
        hs.extend_from_slice(&(host.len() as u16).to_be_bytes());
        hs.extend_from_slice(host);

        let hs_body_len = (hs.len() - 4) as u32;
        hs[1] = ((hs_body_len >> 16) & 0xFF) as u8;
        hs[2] = ((hs_body_len >> 8) & 0xFF) as u8;
        hs[3] = (hs_body_len & 0xFF) as u8;

        let mut rec = Vec::new();
        rec.push(0x16);
        rec.extend_from_slice(&[0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);

        assert_eq!(
            extract_tls_client_hello_sni(&rec).as_deref(),
            Some("ads.example.com")
        );
    }
}
