#[cfg(any(test, target_os = "windows"))]
const WINDOWS_IF_HARDWARE_BIT: u8 = 0x01;
#[cfg(any(test, target_os = "windows"))]
const WINDOWS_IF_FILTER_BIT: u8 = 0x02;

#[cfg(any(test, target_os = "windows"))]
fn is_countable_windows_interface(oper_status: i32, if_type: u32, flags_bitfield: u8) -> bool {
    oper_status == 1
        && if_type != 24
        && if_type != 131
        && if_type != 53
        && (flags_bitfield & WINDOWS_IF_HARDWARE_BIT) != 0
        && (flags_bitfield & WINDOWS_IF_FILTER_BIT) == 0
}

#[cfg(target_os = "windows")]
pub fn get_total_network_bytes() -> (u64, u64) {
    use windows::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfTable2, MIB_IF_ROW2, MIB_IF_TABLE2,
    };

    let mut table_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
    unsafe {
        if GetIfTable2(&mut table_ptr).is_ok() && !table_ptr.is_null() {
            let mut total_rx = 0u64;
            let mut total_tx = 0u64;
            let count = (*table_ptr).NumEntries as usize;
            let rows_ptr = std::ptr::addr_of!((*table_ptr).Table).cast::<MIB_IF_ROW2>();
            let rows = std::slice::from_raw_parts(rows_ptr, count);
            for row in rows {
                // Filter out loopback (24), tunnel (131), proprietary virtual (53),
                // non-hardware adapters, and stacked NDIS lightweight filter mirrors.
                if is_countable_windows_interface(
                    row.OperStatus.0,
                    row.Type,
                    row.InterfaceAndOperStatusFlags._bitfield,
                ) {
                    total_rx = total_rx.saturating_add(row.InOctets);
                    total_tx = total_tx.saturating_add(row.OutOctets);
                }
            }
            FreeMibTable(table_ptr as *const std::ffi::c_void);
            return (total_rx, total_tx);
        }
    }
    (0, 0)
}

#[cfg(not(target_os = "windows"))]
pub fn get_total_network_bytes() -> (u64, u64) {
    if let Ok(content) = std::fs::read_to_string("/proc/net/dev") {
        let mut total_rx = 0u64;
        let mut total_tx = 0u64;
        for line in content.lines().skip(2) {
            let Some((iface_raw, stats_raw)) = line.split_once(':') else {
                continue;
            };
            let iface = iface_raw.trim();
            if iface == "lo"
                || iface.starts_with("docker")
                || iface.starts_with("br-")
                || iface.starts_with("veth")
                || iface.starts_with("virbr")
                || iface.starts_with("tun")
            {
                continue;
            }
            let fields: Vec<&str> = stats_raw.split_whitespace().collect();
            if fields.len() >= 9 {
                if let (Ok(rx), Ok(tx)) = (fields[0].parse::<u64>(), fields[8].parse::<u64>()) {
                    total_rx = total_rx.saturating_add(rx);
                    total_tx = total_tx.saturating_add(tx);
                }
            }
        }
        return (total_rx, total_tx);
    }
    (0, 0)
}

#[cfg(test)]
mod tests {
    use super::is_countable_windows_interface;

    #[test]
    fn windows_interface_filter_keeps_hardware_non_filter_nics_only() {
        assert!(is_countable_windows_interface(1, 6, 0x01)); // active hardware Ethernet
        assert!(is_countable_windows_interface(1, 71, 0x01)); // active hardware Wi-Fi

        assert!(!is_countable_windows_interface(1, 6, 0x03)); // hardware + filter mirror
        assert!(!is_countable_windows_interface(1, 6, 0x02)); // filter interface
        assert!(!is_countable_windows_interface(1, 6, 0x00)); // virtual non-hardware
        assert!(!is_countable_windows_interface(2, 6, 0x01)); // not Up (OperStatus != 1)
        assert!(!is_countable_windows_interface(1, 24, 0x01)); // loopback
        assert!(!is_countable_windows_interface(1, 131, 0x01)); // tunnel
        assert!(!is_countable_windows_interface(1, 53, 0x01)); // proprietary virtual
    }
}
