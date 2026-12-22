//! Cross-platform local client socket -> process (PID & app name) resolution
//! for AdGuard-style per-app attribution and per-app filtering without kernel drivers.

use reno_core::normalize_app_name;
use std::net::SocketAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientAppInfo {
    pub pid: u32,
    pub name: String,
    pub exe_path: Option<String>,
}

/// Resolves the local process owning the client side (`peer_addr`) of a loopback TCP connection
/// accepted on `local_addr`. Works without root/admin privileges for user-owned processes.
pub fn resolve_local_client_app(
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
) -> Option<ClientAppInfo> {
    if !peer_addr.ip().is_loopback() {
        return None;
    }

    #[cfg(target_os = "linux")]
    {
        linux::resolve(peer_addr, local_addr)
    }
    #[cfg(target_os = "windows")]
    {
        windows::resolve(peer_addr, local_addr)
    }
    #[cfg(target_os = "macos")]
    {
        macos::resolve(peer_addr, local_addr)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        let _ = (peer_addr, local_addr);
        None
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{normalize_app_name, ClientAppInfo};
    use parking_lot::Mutex;
    use std::collections::HashMap;
    use std::fs;
    use std::net::{IpAddr, SocketAddr};
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    struct CacheEntry {
        info: ClientAppInfo,
        expires_at: Instant,
    }

    static INODE_CACHE: OnceLock<Mutex<HashMap<u64, CacheEntry>>> = OnceLock::new();

    fn cache() -> &'static Mutex<HashMap<u64, CacheEntry>> {
        INODE_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
    }

    pub fn resolve(peer: SocketAddr, local: SocketAddr) -> Option<ClientAppInfo> {
        let inode = find_socket_inode(peer, local)?;

        // Fast path: recent inode hit
        {
            let guard = cache().lock();
            if let Some(hit) = guard.get(&inode)
                && hit.expires_at > Instant::now()
            {
                return Some(hit.info.clone());
            }
        }

        let target_link = format!("socket:[{inode}]");
        let self_pid = std::process::id();

        // Check self first (fast for self-probes and E2E tests), then all numeric /proc/<pid>
        if let Some(info) = check_pid_has_socket(self_pid, &target_link) {
            store_cache(inode, &info);
            return Some(info);
        }

        let proc_entries = fs::read_dir("/proc").ok()?;
        for entry in proc_entries.flatten() {
            let fname = entry.file_name();
            let Some(s) = fname.to_str() else {
                continue;
            };
            let Ok(pid) = s.parse::<u32>() else {
                continue;
            };
            if pid == self_pid {
                continue;
            }
            if let Some(info) = check_pid_has_socket(pid, &target_link) {
                store_cache(inode, &info);
                return Some(info);
            }
        }
        None
    }

    fn store_cache(inode: u64, info: &ClientAppInfo) {
        let mut guard = cache().lock();
        if guard.len() > 1024 {
            let now = Instant::now();
            guard.retain(|_, v| v.expires_at > now);
        }
        guard.insert(
            inode,
            CacheEntry {
                info: info.clone(),
                expires_at: Instant::now() + Duration::from_secs(3),
            },
        );
    }

    fn find_socket_inode(peer: SocketAddr, local: SocketAddr) -> Option<u64> {
        let path = match peer.ip() {
            IpAddr::V4(_) => "/proc/net/tcp",
            IpAddr::V6(_) => "/proc/net/tcp6",
        };
        let content = fs::read_to_string(path).ok()?;
        let want_src_port = format!("{:04X}", peer.port());
        let want_dst_port = format!("{:04X}", local.port());

        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 {
                continue;
            }
            // col 1 = local_address (client side), col 2 = rem_address (proxy side), col 9 = inode
            let Some((_, src_port)) = cols[1].split_once(':') else {
                continue;
            };
            let Some((_, dst_port)) = cols[2].split_once(':') else {
                continue;
            };
            if src_port.eq_ignore_ascii_case(&want_src_port)
                && dst_port.eq_ignore_ascii_case(&want_dst_port)
                && let Ok(inode) = cols[9].parse::<u64>()
                && inode > 0
            {
                return Some(inode);
            }
        }
        None
    }

    fn check_pid_has_socket(pid: u32, target_link: &str) -> Option<ClientAppInfo> {
        let fd_dir = format!("/proc/{pid}/fd");
        let entries = fs::read_dir(fd_dir).ok()?;
        for entry in entries.flatten() {
            if let Ok(link) = fs::read_link(entry.path())
                && link.to_string_lossy() == target_link
            {
                let exe_path = fs::read_link(format!("/proc/{pid}/exe"))
                    .ok()
                    .map(|p| p.to_string_lossy().to_string());
                let comm = fs::read_to_string(format!("/proc/{pid}/comm"))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let raw_name = exe_path
                    .as_deref()
                    .and_then(|p| p.rsplit('/').next())
                    .map(ToString::to_string)
                    .or(comm)
                    .unwrap_or_else(|| format!("pid-{pid}"));
                let name = normalize_app_name(&raw_name);
                return Some(ClientAppInfo {
                    pid,
                    name: if name.is_empty() { raw_name } else { name },
                    exe_path,
                });
            }
        }
        None
    }
}

#[cfg(target_os = "windows")]
mod windows {
    use super::{normalize_app_name, ClientAppInfo};
    use std::ffi::c_void;
    use std::net::{IpAddr, SocketAddr};

    const AF_INET: u32 = 2;
    const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    #[repr(C)]
    #[derive(Clone, Copy)]
    #[allow(dead_code)]
    struct MibTcpRowOwnerPid {
        dw_state: u32,
        dw_local_addr: u32,
        dw_local_port: u32,
        dw_remote_addr: u32,
        dw_remote_port: u32,
        dw_owning_pid: u32,
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetExtendedTcpTable(
            p_tcp_table: *mut c_void,
            pdw_size: *mut u32,
            b_order: i32,
            ul_af: u32,
            table_class: u32,
            reserved: u32,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> *mut c_void;
        fn QueryFullProcessImageNameW(
            h_process: *mut c_void,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    pub fn resolve(peer: SocketAddr, local: SocketAddr) -> Option<ClientAppInfo> {
        if !matches!(peer.ip(), IpAddr::V4(_)) {
            return None;
        }
        let pid = find_pid_v4(peer.port(), local.port())?;
        let exe_path = query_process_image(pid);
        let name = exe_path
            .as_deref()
            .map(normalize_app_name)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("pid-{pid}"));
        Some(ClientAppInfo {
            pid,
            name,
            exe_path,
        })
    }

    fn find_pid_v4(client_port: u16, proxy_port: u16) -> Option<u32> {
        let mut size: u32 = 0;
        let ret = unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if ret != ERROR_INSUFFICIENT_BUFFER || size < 4 {
            return None;
        }
        let mut buf = vec![0u8; size as usize + 128];
        let mut buf_len = buf.len() as u32;
        let ret2 = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut c_void,
                &mut buf_len,
                0,
                AF_INET,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if ret2 != 0 {
            return None;
        }
        let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let row_size = std::mem::size_of::<MibTcpRowOwnerPid>();
        if 4 + count * row_size > buf.len() {
            return None;
        }
        let rows_ptr = unsafe { buf.as_ptr().add(4).cast::<MibTcpRowOwnerPid>() };
        for i in 0..count {
            let row = unsafe { std::ptr::read_unaligned(rows_ptr.add(i)) };
            let loc_p = u16::from_be((row.dw_local_port & 0xFFFF) as u16);
            let rem_p = u16::from_be((row.dw_remote_port & 0xFFFF) as u16);
            if loc_p == client_port && rem_p == proxy_port && row.dw_owning_pid > 0 {
                return Some(row.dw_owning_pid);
            }
        }
        None
    }

    fn query_process_image(pid: u32) -> Option<String> {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
        unsafe {
            CloseHandle(handle);
        }
        if ok == 0 || len == 0 {
            return None;
        }
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::{normalize_app_name, ClientAppInfo};
    use std::net::SocketAddr;
    use std::process::Command;

    pub fn resolve(peer: SocketAddr, _local: SocketAddr) -> Option<ClientAppInfo> {
        let self_pid = std::process::id();
        let out = Command::new("lsof")
            .args([
                "-nP",
                &format!("-iTCP:{}", peer.port()),
                "-sTCP:ESTABLISHED",
                "-F",
                "pc",
            ])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let mut cur_pid: Option<u32> = None;
        let mut cur_cmd: Option<String> = None;
        let mut fallback: Option<ClientAppInfo> = None;

        for line in text.lines() {
            if let Some(p) = line.strip_prefix('p') {
                if let (Some(pid), Some(cmd)) = (cur_pid.take(), cur_cmd.take()) {
                    let info = ClientAppInfo {
                        pid,
                        name: normalize_app_name(&cmd),
                        exe_path: None,
                    };
                    if pid != self_pid {
                        return Some(info);
                    }
                    fallback = Some(info);
                }
                cur_pid = p.trim().parse::<u32>().ok();
            } else if let Some(c) = line.strip_prefix('c') {
                cur_cmd = Some(c.trim().to_string());
            }
        }
        if let (Some(pid), Some(cmd)) = (cur_pid, cur_cmd) {
            let info = ClientAppInfo {
                pid,
                name: normalize_app_name(&cmd),
                exe_path: None,
            };
            if pid != self_pid {
                return Some(info);
            }
            fallback = Some(info);
        }
        fallback
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn resolves_local_loopback_client_process() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let local_addr = listener.local_addr().unwrap();
        let _client = TcpStream::connect(local_addr).expect("connect loopback");
        let (_server, peer_addr) = listener.accept().expect("accept loopback");

        let info = resolve_local_client_app(peer_addr, local_addr);
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        {
            let info = info.expect("should resolve local loopback client PID");
            assert_eq!(info.pid, std::process::id());
            assert!(!info.name.is_empty());
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            let _ = info;
        }
    }
}
