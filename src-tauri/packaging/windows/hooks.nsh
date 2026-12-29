; Vane NSIS Uninstall Cleanup Hooks
; Uses only absolute $SYSDIR paths and removes strictly Vane-owned artifacts.

!macro NSIS_HOOK_PREUNINSTALL
  nsExec::ExecToLog `"$SYSDIR\taskkill.exe" /F /T /IM vane-dpi.exe`
  nsExec::ExecToLog `"$SYSDIR\taskkill.exe" /F /T /IM winws-x86_64-pc-windows-msvc.exe`
  nsExec::ExecToLog `"$SYSDIR\taskkill.exe" /F /T /IM winws.exe`
  nsExec::ExecToLog `"$SYSDIR\sc.exe" stop WinDivert`
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  ${If} $UpdateMode != 1
    nsExec::ExecToLog `"$SYSDIR\schtasks.exe" /Delete /TN "Vane" /F`
    nsExec::ExecToLog `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $$_.DisplayName -like 'Vane-DNS-*' -or $$_.DisplayName -eq 'VaneDNSKillSwitch' } | Remove-NetFirewallRule -ErrorAction SilentlyContinue; Get-DnsClientServerAddress -ErrorAction SilentlyContinue | Where-Object { $$_.ServerAddresses.Count -gt 0 -and -not ($$_.ServerAddresses | Where-Object { $$_ -ne '127.0.0.1' -and $$_ -ne '::1' }) } | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $$_.InterfaceIndex -ResetServerAddresses -ErrorAction SilentlyContinue }; foreach ($$name in @('dns-kill-switch.json','dns_restore_snapshot.json')) { if ($$env:APPDATA) { Remove-Item -LiteralPath (Join-Path $$env:APPDATA (Join-Path 'com.vane.dpi' $$name)) -Force -ErrorAction SilentlyContinue }; Get-ChildItem -Path 'C:\Users\*\AppData\Roaming\com.vane.dpi' -Filter $$name -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue }"`
  ${EndIf}
!macroend
