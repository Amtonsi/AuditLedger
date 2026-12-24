"""Создаёт носители с ответным файлом и тестами для новой изолированной гостевой ОС Windows в VMware."""

import argparse
import hashlib
import io
import secrets
from pathlib import Path

import pycdlib


HERE = Path(__file__).resolve().parent
COMPONENT = 'processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"'


def answer(index, password):
    return rf"""<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend"
 xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
 <settings pass="windowsPE">
  <component name="Microsoft-Windows-International-Core-WinPE" {COMPONENT}>
   <SetupUILanguage><UILanguage>ru-RU</UILanguage></SetupUILanguage>
   <InputLocale>ru-RU</InputLocale><SystemLocale>ru-RU</SystemLocale><UILanguage>ru-RU</UILanguage>
   <UserLocale>ru-RU</UserLocale>
  </component>
  <component name="Microsoft-Windows-Setup" {COMPONENT}>
   <DiskConfiguration><Disk wcm:action="add"><DiskID>0</DiskID><WillWipeDisk>true</WillWipeDisk>
    <CreatePartitions>
     <CreatePartition wcm:action="add"><Order>1</Order><Type>EFI</Type><Size>260</Size></CreatePartition>
     <CreatePartition wcm:action="add"><Order>2</Order><Type>MSR</Type><Size>16</Size></CreatePartition>
     <CreatePartition wcm:action="add"><Order>3</Order><Type>Primary</Type><Extend>true</Extend></CreatePartition>
    </CreatePartitions>
    <ModifyPartitions>
     <ModifyPartition wcm:action="add"><Order>1</Order><PartitionID>1</PartitionID><Format>FAT32</Format><Label>System</Label></ModifyPartition>
     <ModifyPartition wcm:action="add"><Order>2</Order><PartitionID>3</PartitionID><Format>NTFS</Format><Label>AuditLedgerQA</Label><Letter>C</Letter></ModifyPartition>
    </ModifyPartitions>
   </Disk><WillShowUI>OnError</WillShowUI></DiskConfiguration>
   <ImageInstall><OSImage><InstallFrom><MetaData wcm:action="add">
    <Key>/IMAGE/INDEX</Key><Value>{index}</Value>
   </MetaData></InstallFrom><InstallTo><DiskID>0</DiskID><PartitionID>3</PartitionID></InstallTo>
   <WillShowUI>OnError</WillShowUI></OSImage></ImageInstall>
   <UserData><AcceptEula>true</AcceptEula><FullName>AuditLedger QA</FullName><Organization>AuditLedger QA</Organization></UserData>
  </component>
 </settings>
 <settings pass="specialize">
  <component name="Microsoft-Windows-Shell-Setup" {COMPONENT}>
   <ComputerName>AUDIT-WIN-QA</ComputerName><TimeZone>North Asia East Standard Time</TimeZone>
  </component>
 </settings>
 <settings pass="oobeSystem">
  <component name="Microsoft-Windows-International-Core" {COMPONENT}>
   <InputLocale>ru-RU</InputLocale><SystemLocale>ru-RU</SystemLocale><UILanguage>ru-RU</UILanguage>
   <UserLocale>ru-RU</UserLocale>
  </component>
  <component name="Microsoft-Windows-Shell-Setup" {COMPONENT}>
   <OOBE><HideEULAPage>true</HideEULAPage><HideOnlineAccountScreens>true</HideOnlineAccountScreens>
    <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE><ProtectYourPC>3</ProtectYourPC>
   </OOBE>
   <UserAccounts><LocalAccounts><LocalAccount wcm:action="add">
    <Name>AuditQA</Name><DisplayName>AuditLedger QA</DisplayName><Group>Administrators</Group>
    <Password><Value>{password}</Value><PlainText>true</PlainText></Password>
   </LocalAccount></LocalAccounts></UserAccounts>
   <AutoLogon><Enabled>true</Enabled><LogonCount>1</LogonCount><Username>AuditQA</Username>
    <Password><Value>{password}</Value><PlainText>true</PlainText></Password></AutoLogon>
   <FirstLogonCommands><SynchronousCommand wcm:action="add">
    <Order>1</Order><Description>AuditLedger clean setup test</Description>
    <CommandLine>cmd.exe /d /c for %d in (D E F G H I J K) do @if exist %d:\RUNQA.CMD call %d:\RUNQA.CMD</CommandLine>
   </SynchronousCommand></FirstLogonCommands>
  </component>
 </settings>
</unattend>
"""


def add(iso, name, joliet_name, contents):
    stream = io.BytesIO(contents)
    iso.add_fp(stream, len(contents), "/" + name + ";1", joliet_path="/" + joliet_name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image-index", type=int, required=True)
    parser.add_argument("--installer", type=Path, required=True)
    parser.add_argument("--directory", type=Path, required=True)
    args = parser.parse_args()
    directory = args.directory.resolve(strict=True)
    if not directory.name.startswith("AuditLedger-QA-") or not (directory / "lab.json").is_file():
        parser.error("Use the directory created for this isolated test VM.")
    if not 1 <= args.image_index <= 50 or not args.installer.is_file():
        parser.error("Pass an existing setup file and verified Windows image index.")
    output = directory / "audit-acceptance.iso"
    if output.exists():
        parser.error("The QA media already exists.")
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, vol_ident="AUDITQA")
    try:
        password = "QA-" + secrets.token_urlsafe(24) + "a9"
        add(iso, "AUTOUNATTEND.XML", "Autounattend.xml", answer(args.image_index, password).encode("utf-8-sig"))
        launcher = b'@echo off\r\npowershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Verify-QA.ps1"\r\n'
        add(iso, "RUNQA.CMD", "RUNQA.CMD", launcher)
        guest = (HERE / "verify-windows-install.ps1").read_text(encoding="utf-8")
        add(iso, "VERIFY.PS1", "Verify-QA.ps1", guest.encode("utf-8-sig"))
        iso.add_file(str(args.installer), "/SETUP.EXE;1", joliet_path="/" + args.installer.name)
        iso.write(str(output))
    finally:
        iso.close()
    with args.installer.open("rb") as stream:
        checksum = hashlib.file_digest(stream, "sha256").hexdigest()
    print(f"{output.name} staged for {directory.name}, installer SHA-256 {checksum}")


if __name__ == "__main__":
    main()
