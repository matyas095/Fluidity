; Fluidity setup hooks (Tauri NSIS installerHooks).
; After the app is installed, offers to install OpenVPN and WireGuard from the installers bundled in
; $INSTDIR\vpn-installers. Tools that are already installed are skipped; answering "No" leaves
; them for you to install by hand (Fluidity's Advanced tab shows what is missing).
; Silent installs (/S) answer "Yes". Uninstalling Fluidity leaves OpenVPN and WireGuard installed.

Var FluidityNeedOpenVPN
Var FluidityNeedWireGuard

!macro NSIS_HOOK_PREINSTALL
!macroend

!macro NSIS_HOOK_POSTINSTALL
  StrCpy $FluidityNeedOpenVPN 0
  StrCpy $FluidityNeedWireGuard 0
  ${IfNot} ${FileExists} "$PROGRAMFILES64\OpenVPN\bin\openvpn.exe"
    StrCpy $FluidityNeedOpenVPN 1
  ${EndIf}
  ${IfNot} ${FileExists} "$PROGRAMFILES64\WireGuard\wireguard.exe"
    StrCpy $FluidityNeedWireGuard 1
  ${EndIf}

  ${If} $FluidityNeedOpenVPN == 0
  ${AndIf} $FluidityNeedWireGuard == 0
    Goto fluidity_vpn_done
  ${EndIf}

  MessageBox MB_YESNO|MB_ICONQUESTION "Fluidity needs OpenVPN and WireGuard to make connections.$\r$\n$\r$\nInstall them now, automatically? (recommended)$\r$\n$\r$\nChoose No if you want to install them yourself later." /SD IDYES IDYES fluidity_vpn_install IDNO fluidity_vpn_done

  fluidity_vpn_install:
    ${If} $FluidityNeedOpenVPN == 1
      DetailPrint "Installing OpenVPN ..."
      ExecWait 'msiexec /i "$INSTDIR\vpn-installers\openvpn.msi" /qn /norestart' $0
      DetailPrint "OpenVPN installer finished with code $0"
      ${If} $0 != 0
      ${AndIf} $0 != 3010
        MessageBox MB_OK|MB_ICONEXCLAMATION "OpenVPN could not be installed automatically (code $0).$\r$\nInstall it yourself: https://openvpn.net/community-downloads/" /SD IDOK
      ${EndIf}
    ${EndIf}
    ${If} $FluidityNeedWireGuard == 1
      DetailPrint "Installing WireGuard ..."
      ExecWait 'msiexec /i "$INSTDIR\vpn-installers\wireguard.msi" /qn /norestart DO_NOT_LAUNCH=1' $0
      DetailPrint "WireGuard installer finished with code $0"
      ${If} $0 != 0
      ${AndIf} $0 != 3010
        MessageBox MB_OK|MB_ICONEXCLAMATION "WireGuard could not be installed automatically (code $0).$\r$\nInstall it yourself: https://www.wireguard.com/install/" /SD IDOK
      ${EndIf}
    ${EndIf}

  fluidity_vpn_done:
!macroend

!macro NSIS_HOOK_PREUNINSTALL
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
!macroend
