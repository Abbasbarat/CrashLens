; Silent NSIS hooks for CrashLensService (zero cmd/powershell windows via nsExec!)
!macro NSIS_HOOK_POSTINSTALL
  nsExec::ExecToStack 'sc.exe stop CrashLensService'
  Pop $0
  Pop $1
  nsExec::ExecToStack 'sc.exe delete CrashLensService'
  Pop $0
  Pop $1
  Sleep 500
  nsExec::ExecToStack 'sc.exe create CrashLensService binPath= "$\"$INSTDIR\crashlens-svc.exe$\" --service" start= auto DisplayName= "CrashLens System Diagnostic Service"'
  Pop $0
  Pop $1
  nsExec::ExecToStack 'sc.exe description CrashLensService "Observes Windows crash logs, WER reports, Minidumps, official sensors, and adaptive Flight Recorder locally."'
  Pop $0
  Pop $1
  nsExec::ExecToStack 'sc.exe failure CrashLensService reset= 86400 actions= restart/5000/restart/15000/""/0'
  Pop $0
  Pop $1
  nsExec::ExecToStack 'sc.exe start CrashLensService'
  Pop $0
  Pop $1
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  nsExec::ExecToStack 'sc.exe stop CrashLensService'
  Pop $0
  Pop $1
  Sleep 500
  nsExec::ExecToStack 'sc.exe delete CrashLensService'
  Pop $0
  Pop $1
!macroend
