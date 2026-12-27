Unicode true
ManifestDPIAware true
RequestExecutionLevel admin
CRCCheck force
SetCompress off

!include "MUI2.nsh"
!include "x64.nsh"
!include "WinVer.nsh"

; Используем нативный PowerShell, чтобы регистрация задач и доступ к реестру использовали представление x64.
!define AUDIT_NATIVE_SYSTEM_DIR "$WINDIR\Sysnative"
!ifdef NSIS_PTR_SIZE
  !if ${NSIS_PTR_SIZE} == 8
    !undef AUDIT_NATIVE_SYSTEM_DIR
    !define AUDIT_NATIVE_SYSTEM_DIR "$WINDIR\System32"
  !endif
!endif
!define AUDIT_POWERSHELL "${AUDIT_NATIVE_SYSTEM_DIR}\WindowsPowerShell\v1.0\powershell.exe"

Name "AuditLedger ${VERSION}"
VIProductVersion "${VERSION}.0"
VIAddVersionKey /LANG=1049 "ProductName" "AuditLedger"
VIAddVersionKey /LANG=1049 "FileDescription" "Установка сервера AuditLedger"
VIAddVersionKey /LANG=1049 "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=1049 "ProductVersion" "${VERSION}"
VIAddVersionKey /LANG=1049 "LegalCopyright" "Амаль А. (Amtonsi)"
OutFile "${OUTPUT}"
InstallDir "$PROGRAMFILES64\AuditLedger"
BrandingText "AuditLedger · Амаль А. (Amtonsi)"
ShowInstDetails show
ShowUninstDetails show

!define MUI_ABORTWARNING
!define MUI_CUSTOMFUNCTION_ABORT RequestSetupCancellation
!define MUI_ICON "${PAYLOAD}\AuditLedger.ico"
!define MUI_UNICON "${PAYLOAD}\AuditLedger.ico"
!define MUI_WELCOMEPAGE_TITLE "Установка сервера AuditLedger"
!define MUI_WELCOMEPAGE_TEXT "Мастер установит AuditLedger, выделенный PostgreSQL, веб-сервер, планировщик и исполнитель. В комплект включены руководство и стартовые данные БДУ, БДА, CVE и OVAL.$\r$\n$\r$\nОзнакомьтесь с правилами правомерного использования и лицензией. Затем выберите, получать ли свежие данные из официальных источников."
!insertmacro MUI_PAGE_WELCOME
!define MUI_PAGE_HEADER_TEXT "Правомерное использование и MIT"
!define MUI_PAGE_HEADER_SUBTEXT "Прочитайте предупреждение, нормы ответственности и полный текст MIT."
!define MUI_LICENSEPAGE_CHECKBOX
!ifdef NPCAP_OEM
  !define MUI_LICENSEPAGE_CHECKBOX_TEXT "Я прочитал весь текст и согласен с условиями Npcap OEM и лицензией MIT."
!else
  !define MUI_LICENSEPAGE_CHECKBOX_TEXT "Я прочитал весь текст и согласен с лицензией MIT."
!endif
!insertmacro MUI_PAGE_LICENSE "${TERMS}"
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_TITLE "Готово"
!define MUI_FINISHPAGE_TEXT "AuditLedger установлен и готов к работе. Сервер можно открыть через меню «Пуск»."
!define MUI_FINISHPAGE_BUTTON "Готово"
!define MUI_FINISHPAGE_SHOWREADME "$INSTDIR\AuditLedger-Guide.html"
!define MUI_FINISHPAGE_SHOWREADME_TEXT "Открыть руководство AuditLedger"
!define MUI_FINISHPAGE_SHOWREADME_NOTCHECKED
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "Russian"

Var RefreshOption
Var AttemptReserved
Var DesktopShortcut
Var Configuring

Function RequestSetupCancellation
  ${If} $Configuring == 1
    ; Позволяем bootstrap остановить собственный процесс перед удалением попытки установки.
    ClearErrors
    FileOpen $9 "$PLUGINSDIR\cancel-requested" w
    ${If} ${Errors}
      MessageBox MB_ICONEXCLAMATION "Не удалось передать запрос на отмену. Повторите попытку."
      Abort
    ${EndIf}
    FileClose $9
    GetDlgItem $9 $HWNDPARENT 2
    EnableWindow $9 0
    DetailPrint "Запрошена отмена установки. Останавливается настройка."
    Abort
  ${EndIf}
  Call RollbackSetup
FunctionEnd

Function RollbackSetup
  ${If} $AttemptReserved == 1
    SetOutPath "$PLUGINSDIR"
    DetailPrint "Удаляются файлы и компоненты текущей попытки."
    nsExec::ExecToLog '"${AUDIT_POWERSHELL}" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\rollback.ps1" -Mode Rollback -Attempt "$PLUGINSDIR"'
    Pop $1
    ${If} $1 == 0
      StrCpy $AttemptReserved 0
    ${Else}
      DetailPrint "Откат не завершён. Проверьте подробности в журнале мастера."
    ${EndIf}
  ${EndIf}
FunctionEnd

Function .onInstFailed
  Call RollbackSetup
FunctionEnd

Function .onInit
  SetRegView 64
  SetShellVarContext all
  StrCpy $INSTDIR "$PROGRAMFILES64\AuditLedger"
  IfSilent 0 +3
    SetErrorLevel 2
    Abort
  ${IfNot} ${RunningX64}
  ${OrIfNot} ${AtLeastWin10}
    MessageBox MB_ICONSTOP "Требуется 64-разрядная Windows 10, 11 или Windows Server."
    Abort
  ${EndIf}
  IfFileExists "$INSTDIR\." occupied
  IfFileExists "$APPDATA\AuditLedger\." occupied
  Return
  occupied:
    MessageBox MB_ICONSTOP "На компьютере уже есть файлы AuditLedger. Для обновления или восстановления используйте раздел руководства о существующей установке."
    Abort
FunctionEnd

Section "Обновить базы после первого входа" Online
  StrCpy $RefreshOption "-Online"
SectionEnd

Section /o "Создать ярлык на рабочем столе" Desktop
  StrCpy $DesktopShortcut 1
SectionEnd

Section "Сервер, PostgreSQL и стартовые базы" Core
  SectionIn RO
  InitPluginsDir
  SetOutPath "$PLUGINSDIR"
  File "${PAYLOAD}\bootstrap.ps1"
  File "${PAYLOAD}\rollback.ps1"
  nsExec::ExecToLog '"${AUDIT_POWERSHELL}" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\bootstrap.ps1" -CheckOnly'
  Pop $0
  ${If} $0 == "error"
    DetailPrint "Не удалось запустить PowerShell: ${AUDIT_POWERSHELL}"
    SetErrorLevel 1
    MessageBox MB_ICONSTOP "Не удалось запустить PowerShell для предварительной проверки. Путь к нему указан в окне мастера."
    Abort
  ${EndIf}
  ${If} $0 != 0
    SetErrorLevel 1
    MessageBox MB_ICONSTOP "Прежде чем продолжить, проверьте наличие существующей установки и доступность портов 8080 и 55436. Подробности указаны в окне мастера."
    Abort
  ${EndIf}
  nsExec::ExecToLog '"${AUDIT_POWERSHELL}" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\rollback.ps1" -Mode Reserve -Attempt "$PLUGINSDIR"'
  Pop $0
  ${If} $0 != 0
    SetErrorLevel 1
    MessageBox MB_ICONSTOP "Не удалось подготовить каталог новой установки. Подробности указаны в окне мастера."
    Abort
  ${EndIf}
  StrCpy $AttemptReserved 1
  SetOutPath "$INSTDIR"
  File /r "${PAYLOAD}\*"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  DetailPrint "Настраивается PostgreSQL, загружаются каталоги и запускаются компоненты. Импорт полной базы CVE занимает несколько минут."
  StrCpy $Configuring 1
  GetDlgItem $9 $HWNDPARENT 2
  EnableWindow $9 1
  nsExec::ExecToLog '"${AUDIT_POWERSHELL}" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\bootstrap.ps1" -Wizard -Attempt "$PLUGINSDIR" $RefreshOption'
  Pop $0
  GetDlgItem $9 $HWNDPARENT 2
  EnableWindow $9 0
  StrCpy $Configuring 0
  ${If} ${FileExists} "$PLUGINSDIR\cancel-requested"
    Call RollbackSetup
    ${If} $AttemptReserved == 0
      SetErrorLevel 2
      MessageBox MB_ICONINFORMATION "Установка отменена. Файлы текущей попытки удалены, журналы сохранены."
    ${Else}
      SetErrorLevel 1
      MessageBox MB_ICONSTOP "Установка отменена, автоматическая очистка не завершилась. Проверьте журнал мастера."
    ${EndIf}
    Abort
  ${EndIf}
  ${If} $0 != 0
    SetErrorLevel 1
    Call RollbackSetup
    ${If} $AttemptReserved == 0
      MessageBox MB_ICONSTOP "Настройка не завершена. Файлы текущей установки удалены. Журналы сбоя, если они были созданы, сохранены в $APPDATA\AuditLedger-Setup-Logs."
    ${Else}
      MessageBox MB_ICONSTOP "Настройка и автоматическая очистка не завершены. Проверьте журнал мастера и $APPDATA\AuditLedger\setup.log."
    ${EndIf}
    Abort
  ${EndIf}
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\AuditLedger" "DisplayName" "AuditLedger"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\AuditLedger" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\AuditLedger" "Publisher" "Амаль А. (Amtonsi)"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\AuditLedger" "DisplayIcon" "$INSTDIR\AuditLedger.ico"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\AuditLedger" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\AuditLedger" "NoModify" 1
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\AuditLedger" "NoRepair" 1
  CreateDirectory "$SMPROGRAMS\AuditLedger"
  WriteINIStr "$SMPROGRAMS\AuditLedger\Открыть AuditLedger.url" "InternetShortcut" "URL" "http://127.0.0.1:8080/"
  WriteINIStr "$SMPROGRAMS\AuditLedger\Открыть AuditLedger.url" "InternetShortcut" "IconFile" "$INSTDIR\AuditLedger.ico"
  WriteINIStr "$SMPROGRAMS\AuditLedger\Открыть AuditLedger.url" "InternetShortcut" "IconIndex" "0"
  CreateShortCut "$SMPROGRAMS\AuditLedger\Руководство.lnk" "$INSTDIR\AuditLedger-Guide.html"
  ${If} $DesktopShortcut == 1
    IfFileExists "$DESKTOP\AuditLedger.url" desktop_exists
    ClearErrors
    WriteINIStr "$DESKTOP\AuditLedger.url" "InternetShortcut" "URL" "http://127.0.0.1:8080/"
    WriteINIStr "$DESKTOP\AuditLedger.url" "InternetShortcut" "IconFile" "$INSTDIR\AuditLedger.ico"
    WriteINIStr "$DESKTOP\AuditLedger.url" "InternetShortcut" "IconIndex" "0"
    ${IfNot} ${Errors}
      WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\AuditLedger" "DesktopShortcut" 1
    ${Else}
      Delete "$DESKTOP\AuditLedger.url"
      DetailPrint "Не удалось создать ярлык на рабочем столе."
    ${EndIf}
    Goto desktop_done
    desktop_exists:
      DetailPrint "Ярлык AuditLedger на рабочем столе уже существует."
    desktop_done:
  ${EndIf}
  StrCpy $AttemptReserved 0
  Delete "$INSTDIR\.auditledger-install-attempt"
  Delete "$APPDATA\AuditLedger\.auditledger-install-attempt"
SectionEnd

!ifdef NPCAP_OEM
Section "Npcap OEM для захвата пакетов" NpcapOem
  DetailPrint "Проверяется и устанавливается драйвер Npcap OEM."
  nsExec::ExecToLog '"${AUDIT_POWERSHELL}" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\npcap\install.ps1"'
  Pop $0
  ${If} $0 == 10
    SetRebootFlag true
  ${ElseIf} $0 != 0
    MessageBox MB_ICONEXCLAMATION "AuditLedger установлен. Npcap требует проверки. Журнал находится в $APPDATA\AuditLedger\npcap-install.log."
  ${EndIf}
SectionEnd
!endif

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${Online} "После смены начального пароля поставить БДУ, БДА, CVE и Windows OVAL в очередь обновлений. Мастер импортирует стартовые базы."
  !insertmacro MUI_DESCRIPTION_TEXT ${Desktop} "Добавить на рабочий стол ярлык со сверхновой для открытия AuditLedger."
  !insertmacro MUI_DESCRIPTION_TEXT ${Core} "Установить приложение, выделенный PostgreSQL, исполнитель, планировщик, зависимости, стартовые данные и руководство."
  !ifdef NPCAP_OEM
    !insertmacro MUI_DESCRIPTION_TEXT ${NpcapOem} "Установить подписанный драйвер для локального захвата пакетов с правами администратора. Действующая установка Npcap сохраняется."
  !endif
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Function un.onInit
  SetRegView 64
  SetShellVarContext all
  GetFullPathName $0 "$INSTDIR"
  GetFullPathName $1 "$PROGRAMFILES64\AuditLedger"
  ${If} $0 != $1
    Abort
  ${EndIf}
FunctionEnd

Section "Uninstall"
  nsExec::ExecToLog '"${AUDIT_POWERSHELL}" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\bootstrap.ps1" -RemoveServices'
  Pop $0
  ${If} $0 != 0
    SetErrorLevel 1
    MessageBox MB_ICONSTOP "Не удалось остановить компоненты AuditLedger. Файлы программы и данные сохранены."
    Abort
  ${EndIf}
  ReadRegDWORD $0 HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\AuditLedger" "DesktopShortcut"
  ${If} $0 == 1
    ReadINIStr $0 "$DESKTOP\AuditLedger.url" "InternetShortcut" "IconFile"
    ReadINIStr $1 "$DESKTOP\AuditLedger.url" "InternetShortcut" "URL"
    ${If} $0 == "$INSTDIR\AuditLedger.ico"
    ${AndIf} $1 == "http://127.0.0.1:8080/"
      Delete "$DESKTOP\AuditLedger.url"
    ${EndIf}
  ${EndIf}
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\AuditLedger"
  Delete "$SMPROGRAMS\AuditLedger\Открыть AuditLedger.url"
  Delete "$SMPROGRAMS\AuditLedger\Руководство.lnk"
  RMDir "$SMPROGRAMS\AuditLedger"
  SetOutPath "$TEMP"
  RMDir /r "$INSTDIR"
  DetailPrint "Данные, конфигурация, журналы и ключи оставлены в $APPDATA\AuditLedger."
SectionEnd
