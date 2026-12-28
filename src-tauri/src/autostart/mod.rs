#[cfg(target_os = "linux")]
use std::ffi::OsStr;
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "windows", target_os = "linux"))]
use std::process::Command;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x08000000;

#[cfg(target_os = "windows")]
const TASK_NAME: &str = "Vane";

#[cfg(target_os = "linux")]
const SYSTEMD_SERVICE_NAME: &str = "vane";

#[cfg(target_os = "linux")]
const DESKTOP_ENTRY_FILENAME: &str = "vane.desktop";

fn has_control_chars(value: &str) -> bool {
    value.chars().any(char::is_control)
}

pub fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

pub fn render_windows_task_xml(exe_path: &str) -> Result<String, String> {
    if exe_path.is_empty() || has_control_chars(exe_path) {
        return Err("Invalid executable path characters detected.".to_string());
    }
    let escaped_exe = xml_escape(exe_path);
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n\
  <RegistrationInfo>\n\
    <Description>Vane DPI Bypass Engine</Description>\n\
  </RegistrationInfo>\n\
  <Triggers>\n\
    <LogonTrigger>\n\
      <Enabled>true</Enabled>\n\
    </LogonTrigger>\n\
  </Triggers>\n\
  <Principals>\n\
    <Principal id=\"Author\">\n\
      <LogonType>InteractiveToken</LogonType>\n\
      <RunLevel>HighestAvailable</RunLevel>\n\
    </Principal>\n\
  </Principals>\n\
  <Settings>\n\
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n\
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n\
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n\
    <AllowHardTerminate>true</AllowHardTerminate>\n\
    <StartWhenAvailable>false</StartWhenAvailable>\n\
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\n\
    <AllowStartOnDemand>true</AllowStartOnDemand>\n\
    <Enabled>true</Enabled>\n\
    <Hidden>false</Hidden>\n\
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n\
    <Priority>7</Priority>\n\
  </Settings>\n\
  <Actions Context=\"Author\">\n\
    <Exec>\n\
      <Command>{escaped_exe}</Command>\n\
      <Arguments>--autostart</Arguments>\n\
    </Exec>\n\
  </Actions>\n\
</Task>\n"
    ))
}

/// Applies Freedesktop Desktop Entry two-layer escaping for a double-quoted Exec= argument:
/// 1. Exec double-quote and field code escaping: `\`, `"`, `` ` ``, `$`, and `%`.
/// 2. Desktop Entry string value escaping: `\`.
pub fn escape_desktop_exec_arg(arg: &str) -> Result<String, String> {
    if arg.is_empty() || has_control_chars(arg) {
        return Err("Invalid executable path characters detected.".to_string());
    }

    let mut exec_escaped = String::with_capacity(arg.len());
    for ch in arg.chars() {
        match ch {
            '\\' => exec_escaped.push_str("\\\\"),
            '"' => exec_escaped.push_str("\\\""),
            '`' => exec_escaped.push_str("\\`"),
            '$' => exec_escaped.push_str("\\$"),
            '%' => exec_escaped.push_str("%%"),
            other => exec_escaped.push(other),
        }
    }

    Ok(exec_escaped.replace('\\', "\\\\"))
}

pub fn render_desktop_entry(exe_path: &str) -> Result<String, String> {
    let escaped = escape_desktop_exec_arg(exe_path)?;
    Ok(format!(
        "[Desktop Entry]\n\
Type=Application\n\
Version=1.0\n\
Name=Vane\n\
Comment=Vane DPI Bypass Engine\n\
Exec=\"{escaped}\" --autostart\n\
Icon=vane\n\
Terminal=false\n\
Hidden=false\n\
X-GNOME-Autostart-enabled=true\n"
    ))
}

// ─── Windows ────────────────────────────────────────────────────────────────

#[cfg(target_os = "windows")]
struct TempTaskXmlGuard(std::path::PathBuf);

#[cfg(target_os = "windows")]
impl Drop for TempTaskXmlGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Registers Vane in Windows Task Scheduler via XML definition to run at logon with highest
/// privileges, surviving battery transitions and without the default 72-hour execution timeout.
#[cfg(target_os = "windows")]
pub fn enable_autostart(exe_path: &str) -> Result<(), String> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    static XML_SEQ: AtomicU64 = AtomicU64::new(0);

    let xml = render_windows_task_xml(exe_path)?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = XML_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp_path = std::env::temp_dir().join(format!(
        "vane-task-{}-{nanos}-{seq}.xml",
        std::process::id()
    ));

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp_path)
        .map_err(|e| format!("Failed to create Task Scheduler XML temp file: {e}"))?;
    let guard = TempTaskXmlGuard(temp_path);
    file.write_all(xml.as_bytes())
        .map_err(|e| format!("Failed to write Task Scheduler XML: {e}"))?;
    drop(file);

    let mut cmd = Command::new(crate::security::system_bin::windows_schtasks_path());
    cmd.args(["/create", "/tn", TASK_NAME, "/xml"])
        .arg(&guard.0)
        .arg("/f")
        .creation_flags(CREATE_NO_WINDOW);

    let output = cmd
        .output()
        .map_err(|e| format!("Failed to execute schtasks: {e}"))?;

    if output.status.success() {
        tracing::info!("Auto-start task created: \"{}\"", TASK_NAME);
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        Err(format!(
            "schtasks /create failed (exit: {:?}): {detail}",
            output.status.code()
        ))
    }
}

#[cfg(target_os = "windows")]
pub fn disable_autostart() -> Result<(), String> {
    let mut cmd = Command::new(crate::security::system_bin::windows_schtasks_path());
    cmd.args(["/delete", "/tn", TASK_NAME, "/f"])
        .creation_flags(CREATE_NO_WINDOW);

    let output = cmd
        .output()
        .map_err(|e| format!("Failed to execute schtasks: {e}"))?;

    if output.status.success() {
        tracing::info!("Auto-start task deleted: \"{}\"", TASK_NAME);
        return Ok(());
    }

    let combined = format!(
        "{} {}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    let lower = combined.to_ascii_lowercase();
    if lower.contains("access is denied")
        || lower.contains("0x80070005")
        || combined.to_lowercase().contains("erişim engellendi")
    {
        return Err(format!(
            "Administrator privileges required to delete auto-start task: {}",
            combined.trim()
        ));
    }

    if output.status.code() == Some(1)
        || lower.contains("cannot find")
        || lower.contains("does not exist")
        || combined.to_lowercase().contains("bulunamıyor")
    {
        tracing::info!("Auto-start task was already absent: \"{}\"", TASK_NAME);
        return Ok(());
    }

    Err(format!(
        "schtasks /delete failed (exit: {:?}): {}",
        output.status.code(),
        combined.trim()
    ))
}

#[cfg(target_os = "windows")]
pub fn is_autostart_enabled() -> bool {
    let mut cmd = Command::new(crate::security::system_bin::windows_schtasks_path());
    cmd.args(["/query", "/tn", TASK_NAME])
        .creation_flags(CREATE_NO_WINDOW);
    match cmd.output() {
        Ok(output) => output.status.success(),
        Err(_) => false,
    }
}

// ─── Linux (Freedesktop XDG desktop autostart) ──────────────────────────────

#[cfg(target_os = "linux")]
fn xdg_config_home_from(
    xdg_env: Option<&OsStr>,
    home_env: Option<&OsStr>,
) -> Result<PathBuf, String> {
    if let Some(xdg) = xdg_env {
        if !xdg.is_empty() {
            let path = PathBuf::from(xdg);
            if path.is_absolute() {
                return Ok(path);
            }
        }
    }
    let home = home_env
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| "HOME environment variable is missing or not absolute.".to_string())?;
    Ok(home.join(".config"))
}

#[cfg(target_os = "linux")]
fn xdg_config_home() -> Result<PathBuf, String> {
    xdg_config_home_from(
        std::env::var_os("XDG_CONFIG_HOME").as_deref(),
        std::env::var_os("HOME").as_deref(),
    )
}

#[cfg(target_os = "linux")]
fn is_inside_appimage_mount(exe: &Path, appdir_env: Option<&OsStr>) -> bool {
    if exe.to_string_lossy().contains("/.mount_") {
        return true;
    }
    if let Some(appdir) = appdir_env.filter(|value| !value.is_empty()) {
        let appdir_path = Path::new(appdir);
        if appdir_path.is_absolute() && exe.starts_with(appdir_path) {
            return true;
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn resolve_autostart_executable_path_from(
    current_exe: &Path,
    appimage_env: Option<&OsStr>,
    appdir_env: Option<&OsStr>,
) -> Result<PathBuf, String> {
    if is_inside_appimage_mount(current_exe, appdir_env) {
        if let Some(raw_appimage) = appimage_env {
            let appimage_str = raw_appimage
                .to_str()
                .ok_or_else(|| "APPIMAGE path contains invalid UTF-8.".to_string())?;
            if appimage_str.is_empty() || has_control_chars(appimage_str) {
                return Err("APPIMAGE path is empty or contains control characters.".to_string());
            }
            let appimage_path = Path::new(appimage_str);
            if !appimage_path.is_absolute() {
                return Err("APPIMAGE path must be absolute.".to_string());
            }
            let meta = std::fs::symlink_metadata(appimage_path)
                .map_err(|e| format!("APPIMAGE path could not be inspected: {e}"))?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err("APPIMAGE path must be a regular non-symlink file.".to_string());
            }
            return std::fs::canonicalize(appimage_path)
                .map_err(|e| format!("APPIMAGE path could not be canonicalized: {e}"));
        }
    }

    let exe_str = current_exe
        .to_str()
        .ok_or_else(|| "Application path contains invalid UTF-8.".to_string())?;
    if exe_str.is_empty() || has_control_chars(exe_str) {
        return Err("Application path is empty or contains control characters.".to_string());
    }
    if !current_exe.is_absolute() {
        return Err("Application path must be absolute.".to_string());
    }
    std::fs::canonicalize(current_exe)
        .map_err(|e| format!("Application path could not be canonicalized: {e}"))
}

#[cfg(target_os = "linux")]
pub fn resolve_current_autostart_executable() -> Result<String, String> {
    let current_exe = std::env::current_exe()
        .map_err(|e| format!("Could not resolve current executable: {e}"))?;
    let resolved = resolve_autostart_executable_path_from(
        &current_exe,
        std::env::var_os("APPIMAGE").as_deref(),
        std::env::var_os("APPDIR").as_deref(),
    )?;
    resolved
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| "Resolved executable path contains invalid UTF-8.".to_string())
}

#[cfg(target_os = "linux")]
fn remove_path_if_exists_or_broken_symlink(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => std::fs::remove_file(path)
            .map_err(|e| format!("Failed to remove {}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Failed to inspect {}: {e}", path.display())),
    }
}

#[cfg(target_os = "linux")]
fn cleanup_legacy_systemd_service(config_home: &Path) {
    let systemd_dir = config_home.join("systemd").join("user");
    let service_path = systemd_dir.join(format!("{SYSTEMD_SERVICE_NAME}.service"));
    let wants_link = systemd_dir
        .join("default.target.wants")
        .join(format!("{SYSTEMD_SERVICE_NAME}.service"));

    if let Ok(systemctl) = crate::security::system_bin::linux_systemctl_path() {
        let _ = Command::new(&systemctl)
            .args(["--user", "disable", SYSTEMD_SERVICE_NAME])
            .output();
        if let Err(error) = remove_path_if_exists_or_broken_symlink(&wants_link) {
            tracing::warn!("Could not remove legacy systemd wants link: {error}");
        }
        if let Err(error) = remove_path_if_exists_or_broken_symlink(&service_path) {
            tracing::warn!("Could not remove legacy systemd service file: {error}");
        }
        let _ = Command::new(&systemctl)
            .args(["--user", "daemon-reload"])
            .output();
    } else {
        if let Err(error) = remove_path_if_exists_or_broken_symlink(&wants_link) {
            tracing::warn!("Could not remove legacy systemd wants link: {error}");
        }
        if let Err(error) = remove_path_if_exists_or_broken_symlink(&service_path) {
            tracing::warn!("Could not remove legacy systemd service file: {error}");
        }
    }
}

#[cfg(target_os = "linux")]
fn enable_autostart_in(config_home: &Path, exe_path: &str) -> Result<(), String> {
    let content = render_desktop_entry(exe_path)?;
    cleanup_legacy_systemd_service(config_home);

    let autostart_dir = config_home.join("autostart");
    std::fs::create_dir_all(&autostart_dir)
        .map_err(|e| format!("Failed to create XDG autostart directory: {e}"))?;

    let desktop_path = autostart_dir.join(DESKTOP_ENTRY_FILENAME);
    if let Ok(meta) = std::fs::symlink_metadata(&desktop_path) {
        if meta.file_type().is_symlink() {
            std::fs::remove_file(&desktop_path)
                .map_err(|e| format!("Failed to remove stale autostart symlink: {e}"))?;
        }
    }
    crate::settings::atomic_replace_bytes(&desktop_path, content.as_bytes())
        .map_err(|e| format!("Failed to write XDG autostart entry: {e}"))?;

    tracing::info!("Linux XDG autostart enabled: {}", desktop_path.display());
    Ok(())
}

#[cfg(target_os = "linux")]
fn disable_autostart_in(config_home: &Path) -> Result<(), String> {
    cleanup_legacy_systemd_service(config_home);
    let desktop_path = config_home.join("autostart").join(DESKTOP_ENTRY_FILENAME);
    remove_path_if_exists_or_broken_symlink(&desktop_path)?;
    tracing::info!("Linux XDG autostart disabled.");
    Ok(())
}

#[cfg(target_os = "linux")]
fn is_autostart_enabled_in(config_home: &Path) -> bool {
    let desktop_path = config_home.join("autostart").join(DESKTOP_ENTRY_FILENAME);
    let Ok(meta) = std::fs::symlink_metadata(&desktop_path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return false;
    }
    let Ok(content) = std::fs::read_to_string(&desktop_path) else {
        return false;
    };

    let mut in_desktop_entry = false;
    let mut has_exec = false;
    let mut hidden = false;
    let mut gnome_enabled = true;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_desktop_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "Exec" => has_exec = !value.is_empty(),
            "Hidden" => hidden = value.eq_ignore_ascii_case("true"),
            "X-GNOME-Autostart-enabled" => gnome_enabled = !value.eq_ignore_ascii_case("false"),
            _ => {}
        }
    }

    has_exec && !hidden && gnome_enabled
}

#[cfg(target_os = "linux")]
pub fn enable_autostart(exe_path: &str) -> Result<(), String> {
    let config_home = xdg_config_home()?;
    enable_autostart_in(&config_home, exe_path)
}

#[cfg(target_os = "linux")]
pub fn disable_autostart() -> Result<(), String> {
    let config_home = xdg_config_home()?;
    disable_autostart_in(&config_home)
}

#[cfg(target_os = "linux")]
pub fn is_autostart_enabled() -> bool {
    xdg_config_home()
        .map(|config_home| is_autostart_enabled_in(&config_home))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_task_xml_sets_battery_and_execution_limit_and_escapes() {
        let xml = render_windows_task_xml(r#"C:\Program Files\Vane & Co\vane.exe"#).unwrap();
        assert!(xml.contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"));
        assert!(xml.contains("<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>"));
        assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(xml.contains("Vane &amp; Co\\vane.exe"));
        assert!(xml.contains("<Arguments>--autostart</Arguments>"));

        assert!(render_windows_task_xml("C:\\vane.exe\n--bad").is_err());
        assert!(render_windows_task_xml("C:\\vane.exe\0").is_err());
        assert!(render_windows_task_xml("").is_err());
    }

    #[test]
    fn desktop_exec_escaping_handles_two_layer_freedesktop_rules() {
        let escaped = escape_desktop_exec_arg(r#"/opt/My $Vane "1" `2` %f\bin"#).unwrap();
        assert_eq!(escaped, r#"/opt/My \\$Vane \\"1\\" \\`2\\` %%f\\\\bin"#);

        let entry = render_desktop_entry("/usr/bin/vane").unwrap();
        assert!(entry.contains("[Desktop Entry]"));
        assert!(entry.contains("Exec=\"/usr/bin/vane\" --autostart"));
        assert!(entry.contains("Hidden=false"));
        assert!(entry.contains("X-GNOME-Autostart-enabled=true"));

        assert!(render_desktop_entry("/usr/bin/vane\nExec=evil").is_err());
        assert!(render_desktop_entry("/usr/bin/vane\0").is_err());
    }

    #[cfg(target_os = "linux")]
    mod linux_tests {
        use super::*;
        use std::os::unix::fs::symlink;
        use std::sync::atomic::{AtomicU64, Ordering};

        static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

        struct TempDir(PathBuf);

        impl TempDir {
            fn new() -> Self {
                let path = std::env::temp_dir().join(format!(
                    "vane-autostart-test-{}-{}",
                    std::process::id(),
                    TEST_SEQ.fetch_add(1, Ordering::Relaxed)
                ));
                std::fs::create_dir_all(&path).unwrap();
                Self(path)
            }
        }

        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        #[test]
        fn xdg_config_home_honors_absolute_override_and_falls_back_on_relative() {
            assert_eq!(
                xdg_config_home_from(Some(OsStr::new("/custom/cfg")), Some(OsStr::new("/home/u")))
                    .unwrap(),
                PathBuf::from("/custom/cfg")
            );
            assert_eq!(
                xdg_config_home_from(
                    Some(OsStr::new("relative/cfg")),
                    Some(OsStr::new("/home/u"))
                )
                .unwrap(),
                PathBuf::from("/home/u/.config")
            );
            assert_eq!(
                xdg_config_home_from(None, Some(OsStr::new("/home/u"))).unwrap(),
                PathBuf::from("/home/u/.config")
            );
        }

        #[test]
        fn xdg_autostart_roundtrip_cleans_legacy_service_and_handles_hidden_and_symlinks() {
            let temp = TempDir::new();
            let cfg = &temp.0;

            let systemd_dir = cfg.join("systemd").join("user");
            let wants_dir = systemd_dir.join("default.target.wants");
            std::fs::create_dir_all(&wants_dir).unwrap();
            let legacy_unit = systemd_dir.join("vane.service");
            std::fs::write(&legacy_unit, "[Unit]\n").unwrap();
            let wants_link = wants_dir.join("vane.service");
            symlink("/nonexistent/vane.service", &wants_link).unwrap();

            let autostart_dir = cfg.join("autostart");
            std::fs::create_dir_all(&autostart_dir).unwrap();
            let desktop = autostart_dir.join(DESKTOP_ENTRY_FILENAME);
            symlink("/nonexistent/vane.desktop", &desktop).unwrap();
            assert!(!is_autostart_enabled_in(cfg));

            enable_autostart_in(cfg, "/opt/Vane App/vane").unwrap();
            assert!(is_autostart_enabled_in(cfg));
            assert!(!legacy_unit.exists());
            assert!(std::fs::symlink_metadata(&wants_link).is_err());

            let content = std::fs::read_to_string(&desktop).unwrap();
            assert!(content.contains("Exec=\"/opt/Vane App/vane\" --autostart"));

            std::fs::write(&desktop, content.replace("Hidden=false", "Hidden=true")).unwrap();
            assert!(!is_autostart_enabled_in(cfg));

            std::fs::write(
                &desktop,
                content.replace(
                    "X-GNOME-Autostart-enabled=true",
                    "X-GNOME-Autostart-enabled=false",
                ),
            )
            .unwrap();
            assert!(!is_autostart_enabled_in(cfg));

            disable_autostart_in(cfg).unwrap();
            assert!(!is_autostart_enabled_in(cfg));
            assert!(std::fs::symlink_metadata(&desktop).is_err());
        }

        #[test]
        fn appimage_validation_only_applies_inside_mount_and_rejects_symlinks_and_relative_paths() {
            let temp = TempDir::new();
            let real_appimage = temp.0.join("Vane.AppImage");
            std::fs::write(&real_appimage, b"appimage").unwrap();
            let sym_appimage = temp.0.join("Vane-link.AppImage");
            symlink(&real_appimage, &sym_appimage).unwrap();

            let normal_exe = temp.0.join("vane-bin");
            std::fs::write(&normal_exe, b"bin").unwrap();

            // Outside AppImage mount: ignore bogus $APPIMAGE
            let resolved_normal = resolve_autostart_executable_path_from(
                &normal_exe,
                Some(OsStr::new("relative/evil.AppImage")),
                None,
            )
            .unwrap();
            assert_eq!(resolved_normal, std::fs::canonicalize(&normal_exe).unwrap());

            // Inside AppImage mount: valid absolute regular file passes
            let mounted = Path::new("/tmp/.mount_Vane1234/usr/bin/vane");
            let resolved_appimage = resolve_autostart_executable_path_from(
                mounted,
                Some(real_appimage.as_os_str()),
                Some(OsStr::new("/tmp/.mount_Vane1234")),
            )
            .unwrap();
            assert_eq!(
                resolved_appimage,
                std::fs::canonicalize(&real_appimage).unwrap()
            );

            // Reject relative, symlink, missing, and control-char $APPIMAGE
            assert!(resolve_autostart_executable_path_from(
                mounted,
                Some(OsStr::new("relative.AppImage")),
                None
            )
            .is_err());
            assert!(resolve_autostart_executable_path_from(
                mounted,
                Some(sym_appimage.as_os_str()),
                None
            )
            .is_err());
            assert!(resolve_autostart_executable_path_from(
                mounted,
                Some(temp.0.join("missing.AppImage").as_os_str()),
                None
            )
            .is_err());
            assert!(resolve_autostart_executable_path_from(
                mounted,
                Some(OsStr::new("/tmp/bad\n.AppImage")),
                None
            )
            .is_err());
        }
    }
}
