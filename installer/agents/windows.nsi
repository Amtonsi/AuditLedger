Unicode true
ManifestDPIAware true
RequestExecutionLevel admin
CRCCheck force

!include "MUI2.nsh"
!include "FileFunc.nsh"
!include "LogicLib.nsh"
!include "StrFunc.nsh"
!include "WinVer.nsh"
!include "x64.nsh"
!include "nsDialogs.nsh"
${StrStr}

Name "AuditLedger Agent ${VERSION}"
VIProductVersion "${VERSION}.0"
VIAddVersionKey /LANG=1049 "ProductName" "AuditLedger Agent"
VIAddVersionKey /LANG=1049 "FileDescription" "Установка агента AuditLedger"
VIAddVersionKey /LANG=1049 "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=1049 "ProductVersion" "${VERSION}"
VIAddVersionKey /LANG=1049 "LegalCopyright" "Амаль А. (Amtonsi)"
OutFile "${OUTPUT}"
BrandingText "AuditLedger · Амаль А. (Amtonsi)"
ShowInstDetails show

Var ServerAddress
Var AddressField
Var PowerShellPath
Var CmdPath
Var SetupErrorPath
Var SetupStage

!define MUI_ABORTWARNING
!define MUI_ICON "${PAYLOAD}\AuditLedger.ico"
!define MUI_WELCOMEPAGE_TITLE "Установка агента AuditLedger"
!define MUI_WELCOMEPAGE_TEXT "Мастер установит службу инвентаризации Windows. Для регистрации нужен файл agent.json, выпущенный в AuditLedger для этого компьютера.$\r$\n$\r$\nПоместите agent.json рядом с установщиком. В мастере укажите IP-адрес сервера AuditLedger."
!insertmacro MUI_PAGE_WELCOME
!define MUI_PAGE_HEADER_TEXT "Правомерное использование и MIT"
!define MUI_PAGE_HEADER_SUBTEXT "Ознакомьтесь с условиями установки агента."
!define MUI_LICENSEPAGE_CHECKBOX
!define MUI_LICENSEPAGE_CHECKBOX_TEXT "Я прочитал условия и согласен с лицензией MIT."
!insertmacro MUI_PAGE_LICENSE "${PAYLOAD}\terms.txt"
Page custom ShowAddress ReadAddress
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_TITLE "Готово"
!define MUI_FINISHPAGE_TEXT "Служба AuditLedger Agent установлена и запущена. Откройте «Агенты сбора» на сервере AuditLedger, чтобы проверить первый опрос."
!define MUI_FINISHPAGE_BUTTON "Готово"
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_LANGUAGE "Russian"

Function .onInit
  ${IfNot} ${AtLeastWin7}
    MessageBox MB_ICONSTOP "Требуется Windows 7 SP1 или новее и Windows PowerShell 2.0." /SD IDOK
    SetErrorLevel 2
    Abort
  ${EndIf}
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "Для агента AuditLedger требуется 64-разрядная Windows." /SD IDOK
    SetErrorLevel 2
    Abort
  ${EndIf}
  ${If} ${AtMostWin7}
  ${AndIfNot} ${AtLeastServicePack} 1
    MessageBox MB_ICONSTOP "Установите пакет обновления SP1 для Windows 7." /SD IDOK
    SetErrorLevel 2
    Abort
  ${EndIf}
  StrCpy $PowerShellPath "$WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
  StrCpy $CmdPath "$WINDIR\Sysnative\cmd.exe"
  ${GetParameters} $0
  ${GetOptions} $0 "/SERVER=" $ServerAddress
  ${GetOptions} $0 "/ERRORLOG=" $SetupErrorPath
  IfSilent 0 done
  ${GetOptions} $0 "/ACCEPTMIT=" $1
  ${If} $1 != "1"
    SetErrorLevel 2
    Abort
  ${EndIf}
  done:
FunctionEnd

Function ShowAddress
  !insertmacro MUI_HEADER_TEXT "Сервер AuditLedger" "Введите IP-адрес, по которому агент будет обращаться к серверу."
  nsDialogs::Create 1018
  Pop $0
  ${If} $0 == error
    Abort
  ${EndIf}
  ${NSD_CreateLabel} 0 0 100% 12u "IP-адрес сервера"
  Pop $0
  ${NSD_CreateText} 0 17u 100% 13u "$ServerAddress"
  Pop $AddressField
  ${NSD_CreateLabel} 0 41u 100% 28u "Например, 192.168.152.1. Указывается один IPv4 или IPv6, без префикса https:// и без порта."
  Pop $0
  ${NSD_CreateLabel} 0 76u 100% 33u "Рядом с установщиком должен лежать agent.json из комплекта регистрации этого компьютера."
  Pop $0
  nsDialogs::Show
FunctionEnd

Function ReadAddress
  ${NSD_GetText} $AddressField $ServerAddress
  Call CheckAddress
FunctionEnd

; В фиксированную команду PowerShell разрешается передавать только символы, допустимые в IP-адресе.
; Установщик PowerShell также проверяет синтаксис полного IP-адреса.
Function CheckAddress
  StrLen $0 $ServerAddress
  ${If} $0 == 0
  ${OrIf} $0 > 45
    Goto invalid
  ${EndIf}
  StrCpy $1 0
  ${DoWhile} $1 < $0
    StrCpy $2 $ServerAddress 1 $1
    ${StrStr} $3 "0123456789abcdefABCDEF:." "$2"
    StrCmp $3 "" invalid
    IntOp $1 $1 + 1
  ${Loop}
  Return
  invalid:
  MessageBox MB_ICONSTOP "Введите IP-адрес сервера без URL и порта." /SD IDOK
  IfSilent 0 +2
  SetErrorLevel 2
  Abort
FunctionEnd

Function SaveSetupError
  ${If} $SetupErrorPath != ""
    StrCpy $2 $SetupErrorPath
  ${Else}
    GetTempFileName $2
  ${EndIf}
  ClearErrors
  FileOpen $3 "$2" w
  ${IfNot} ${Errors}
    FileWriteUTF16LE /BOM $3 "AuditLedger Agent (PowerShell: $0)$\r$\nNSIS stage: $SetupStage$\r$\nBootstrap: $PLUGINSDIR\install_endpoint_agent.ps1$\r$\n$1"
    FileClose $3
    DetailPrint "Журнал ошибки сохранён в $2"
  ${Else}
    StrCpy $2 "Журнал мастера"
  ${EndIf}
FunctionEnd

Section "Служба агента"
  Call CheckAddress
  IfFileExists "$EXEDIR\agent.json" profile_found
  MessageBox MB_ICONSTOP "Файл agent.json не найден рядом с установщиком. Скачайте комплект регистрации этого компьютера в AuditLedger." /SD IDOK
  SetErrorLevel 2
  Abort
  profile_found:
  InitPluginsDir
  SetOutPath "$PLUGINSDIR"
  File "${PAYLOAD}\*.ps1"
  File "${PAYLOAD}\auditledger-agent.exe"
  DetailPrint "Проверяются профиль регистрации и требования Windows."
  StrCpy $SetupStage "CheckOnly"
  Delete "$PLUGINSDIR\checkonly-output.txt"
  nsExec::ExecToStack /OEM '"$CmdPath" /c ""$PowerShellPath" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\install_endpoint_agent.ps1" -ProfilePath "$EXEDIR\agent.json" -ServerAddress "$ServerAddress" -CheckOnly < NUL > "$PLUGINSDIR\checkonly-output.txt" 2>&1"'
  Pop $0
  Pop $1
  nsExec::ExecToStack /OEM '"$CmdPath" /c type "$PLUGINSDIR\checkonly-output.txt"'
  Pop $5
  Pop $1
  DetailPrint $1
  ${If} $0 != 0
    Call SaveSetupError
    MessageBox MB_ICONSTOP "Проверка не пройдена. Проверьте IP, профиль этого компьютера, Windows PowerShell 2.0 и наличие ранее установленной службы.$\r$\n$2" /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
  DetailPrint "Устанавливается и запускается служба AuditLedger Agent."
  StrCpy $SetupStage "Install"
  Delete "$PLUGINSDIR\install-output.txt"
  nsExec::ExecToStack /OEM '"$CmdPath" /c ""$PowerShellPath" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\install_endpoint_agent.ps1" -ProfilePath "$EXEDIR\agent.json" -ServerAddress "$ServerAddress" < NUL > "$PLUGINSDIR\install-output.txt" 2>&1"'
  Pop $0
  Pop $1
  nsExec::ExecToStack /OEM '"$CmdPath" /c type "$PLUGINSDIR\install-output.txt"'
  Pop $5
  Pop $1
  DetailPrint $1
  ${If} $0 != 0
    Call SaveSetupError
    MessageBox MB_ICONSTOP "Службу не удалось установить.$\r$\n$2" /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
SectionEnd
