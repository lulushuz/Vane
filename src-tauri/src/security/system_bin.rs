#[cfg(target_os = "windows")]
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};

#[cfg(target_os = "windows")]
fn windows_system32_dir() -> PathBuf {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
    }

    let mut buffer = [0u16; 260];
    let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if len > 0 && len < buffer.len() {
        let dir = String::from_utf16_lossy(&buffer[..len]);
        if !dir.is_empty() {
            return PathBuf::from(dir);
        }
    }
    PathBuf::from(r"C:\Windows\System32")
}

#[cfg(target_os = "windows")]
pub(crate) fn windows_netsh_path() -> PathBuf {
    windows_system32_dir().join("netsh.exe")
}

#[cfg(target_os = "windows")]
pub(crate) fn windows_schtasks_path() -> PathBuf {
    windows_system32_dir().join("schtasks.exe")
}

#[cfg(target_os = "windows")]
pub(crate) fn windows_powershell_path() -> PathBuf {
    windows_system32_dir()
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe")
}

#[cfg(target_os = "linux")]
fn resolve_first_existing(candidates: &[&str], label: &str) -> Result<PathBuf, String> {
    candidates
        .iter()
        .map(Path::new)
        .find(|path| path.is_absolute() && path.exists())
        .map(Path::to_path_buf)
        .ok_or_else(|| {
            format!(
                "Required system binary '{label}' was not found in standard OS directories: {candidates:?}"
            )
        })
}

#[cfg(target_os = "linux")]
pub(crate) fn linux_nmcli_path() -> Result<PathBuf, String> {
    resolve_first_existing(&["/usr/bin/nmcli", "/bin/nmcli"], "nmcli")
}

#[cfg(target_os = "linux")]
pub(crate) fn linux_resolvectl_path() -> Result<PathBuf, String> {
    resolve_first_existing(
        &[
            "/usr/bin/resolvectl",
            "/bin/resolvectl",
            "/usr/sbin/resolvectl",
        ],
        "resolvectl",
    )
}

#[cfg(target_os = "linux")]
pub(crate) fn linux_systemctl_path() -> Result<PathBuf, String> {
    resolve_first_existing(&["/usr/bin/systemctl", "/bin/systemctl"], "systemctl")
}

#[cfg(target_os = "linux")]
pub(crate) fn linux_pkexec_path() -> Result<PathBuf, String> {
    resolve_first_existing(&["/usr/bin/pkexec", "/bin/pkexec"], "pkexec")
}

#[cfg(target_os = "linux")]
pub(crate) fn linux_nft_path() -> Result<PathBuf, String> {
    resolve_first_existing(&["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"], "nft")
}

#[cfg(target_os = "linux")]
pub(crate) fn linux_iptables_path() -> Result<PathBuf, String> {
    resolve_first_existing(
        &["/usr/sbin/iptables", "/sbin/iptables", "/usr/bin/iptables"],
        "iptables",
    )
}

#[cfg(target_os = "linux")]
pub(crate) fn linux_ip6tables_path() -> Result<PathBuf, String> {
    resolve_first_existing(
        &[
            "/usr/sbin/ip6tables",
            "/sbin/ip6tables",
            "/usr/bin/ip6tables",
        ],
        "ip6tables",
    )
}

#[cfg(target_os = "linux")]
pub(crate) fn linux_iptables_save_path() -> Result<PathBuf, String> {
    resolve_first_existing(
        &[
            "/usr/sbin/iptables-save",
            "/sbin/iptables-save",
            "/usr/bin/iptables-save",
        ],
        "iptables-save",
    )
}

#[cfg(target_os = "linux")]
pub(crate) fn linux_resolve_firewall_tool(name: &str) -> Result<PathBuf, String> {
    match name {
        "nft" => linux_nft_path(),
        "iptables" => linux_iptables_path(),
        "ip6tables" => linux_ip6tables_path(),
        other => Err(format!("Unsupported Linux firewall tool: '{other}'")),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn no_unqualified_system_binary_spawns_remain() {
        let audited_files: &[(&str, &str)] = &[
            ("autostart/mod.rs", include_str!("../autostart/mod.rs")),
            ("dns/manager.rs", include_str!("../dns/manager.rs")),
            (
                "dns/firewall_plan.rs",
                include_str!("../dns/firewall_plan.rs"),
            ),
            (
                "platform/linux/command.rs",
                include_str!("../platform/linux/command.rs"),
            ),
            (
                "platform/linux/capabilities.rs",
                include_str!("../platform/linux/capabilities.rs"),
            ),
            (
                "platform/linux/runtime.rs",
                include_str!("../platform/linux/runtime.rs"),
            ),
        ];
        let forbidden = [
            "Command::new(\"netsh\")",
            "Command::new(\"schtasks\")",
            "Command::new(\"powershell.exe\")",
            "Command::new(\"nmcli\")",
            "Command::new(\"resolvectl\")",
            "Command::new(\"systemctl\")",
            "Command::new(\"pkexec\")",
            "Command::new(\"nft\")",
            "Command::new(\"iptables\")",
            "Command::new(\"ip6tables\")",
        ];
        for (file, source) in audited_files {
            for pattern in forbidden {
                assert!(
                    !source.contains(pattern),
                    "Unqualified system binary spawn {pattern:?} found in {file}"
                );
            }
        }
    }
}
