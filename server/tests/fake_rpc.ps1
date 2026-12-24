$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$data = [Console]::In.ReadToEnd() | ConvertFrom-Json
if ($data.protocol -cne 'auditledger-inventory/1' -or $data.username -cne 'LocalAudit' -or $data.secret -cne 'RpcSecret!42') { exit 9 }
if ($env:AUDIT_TEST_RPC_EVIDENCE) {
    [IO.File]::WriteAllText($env:AUDIT_TEST_RPC_EVIDENCE, ($data.username + '|' + $data.address + '|' + $data.computer), [Text.UTF8Encoding]::new($false))
}
$snapshot = @{
    protocol=$data.protocol; request_id=$data.request_id; address=$data.address;
    platform='windows'; host='WORKSTATION'; os='Microsoft Windows 10 Pro';
    os_source='cim'; release='10.0.19045'; build='19045'; revision=4000;
    architecture='64-bit'; product_type=1; service_pack=0; role='workstation';
    manager='registry'; software=@(); updates=@('KB5030000'); update_scope='wmi_qfe'; warnings=@();
    software_coverage=@{registry=@{status='complete';records=0}};
    rpc_sections=@{
        build=@{status='partial';value=@{version='10.0.19045';build='19045';service_pack=0}};
        services=@{status='collected';value=@{entries=@()}};
        local_accounts=@{status='collected';value=@{accounts=@()}};
        system_files=@{status='partial';value=@{scope='system_sample';source='WMI:CIM_DataFile';files=@()}};
    }
}
[Console]::WriteLine('AUDIT_RPC_CHECKPOINT ' + ($snapshot | ConvertTo-Json -Depth 8 -Compress))
