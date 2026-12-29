use crate::engine::manager::EngineEventDispatcher;
use tokio::io::{AsyncBufReadExt, BufReader};

fn format_engine_line(line: &str, is_stderr: bool) -> String {
    if is_stderr {
        if line.contains("cannot access hostlist file") || line.contains("file_open_test") {
            format!("[HATA] Hostlist kural dosyası okunamadı: {}", line)
        } else if line.contains("Access is denied") || line.contains("Permission denied") {
            format!(
                "[HATA] Erişim reddedildi — Lütfen Vane'i Yönetici olarak çalıştırın! ({})",
                line
            )
        } else {
            format!("[HATA] {}", line)
        }
    } else {
        #[cfg(target_os = "windows")]
        if line.contains("windivert") || line.contains("filter") {
            return format!(
                "[MOTOR] WinDivert sürücüsü paket filtresini başlattı: {}",
                line
            );
        }
        format!("[MOTOR] {}", line)
    }
}

pub fn spawn_log_reader<R, D>(stream: R, dispatcher: D, prefix: Option<&'static str>)
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    D: EngineEventDispatcher + 'static,
{
    tauri::async_runtime::spawn(async move {
        let mut reader = BufReader::new(stream).lines();
        let mut batch = Vec::new();
        let mut last_flush = std::time::Instant::now();
        let flush_interval = std::time::Duration::from_millis(200);

        while let Ok(Some(line)) = reader.next_line().await {
            // Limit to 1024 chars to prevent memory exhaustion from infinite lines
            let line: String = line.chars().take(1024).collect();
            let formatted = format_engine_line(&line, prefix.is_some());
            crate::logging::record_raw_log(formatted.clone());
            batch.push(formatted);

            if last_flush.elapsed() >= flush_interval || batch.len() >= 50 {
                dispatcher.emit_log_batch(batch.clone());
                batch.clear();
                last_flush = std::time::Instant::now();
            }
        }
        if !batch.is_empty() {
            dispatcher.emit_log_batch(batch);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_logger_strips_emojis_and_avoids_windivert_on_non_windows() {
        let err_line = format_engine_line("Permission denied", true);
        assert!(!err_line.contains("🛡️"));
        assert!(!err_line.contains("❌"));
        assert!(err_line.starts_with("[HATA]"));

        let out_line = format_engine_line("filter loaded on queue 200", false);
        assert!(!out_line.contains("🛡️"));
        #[cfg(not(target_os = "windows"))]
        assert!(!out_line.contains("WinDivert"));
        #[cfg(target_os = "windows")]
        assert!(out_line.contains("WinDivert"));
    }
}
