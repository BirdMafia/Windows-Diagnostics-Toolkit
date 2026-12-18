; PC Health installs for all users (the installer runs as administrator), so
; it sets up the driver updater helper here. This is the one permission prompt
; the user sees; driver updates then install in the background.

!macro NSIS_HOOK_POSTINSTALL
  nsExec::Exec '"$INSTDIR\${MAINBINARYNAME}.exe" --install-driver-helper'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  nsExec::Exec 'schtasks.exe /Delete /TN "\PC Health\Driver Updater" /F'
  RMDir /r "$PROGRAMFILES64\PC Health Updater"
!macroend
