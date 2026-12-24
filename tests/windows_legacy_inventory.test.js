const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const collector = fs.readFileSync(path.join(__dirname, '..', 'auditledger', 'windows_legacy_inventory.js'), 'utf8');
const expectedFiles = ['System32\\netapi32.dll', 'System32\\drivers\\mrxsmb.sys'];

function row(values) {
    return {Properties_: {Item(name) { return {Value: values[name]}; }}};
}

function enumerator(values) {
    let index = 0;
    return {
        atEnd() { return index >= values.length; },
        moveNext() { index += 1; },
        item() { return values[index]; }
    };
}

function collect(overrides = {}) {
    const processes = overrides.processes || [
        {Name: 'System Idle Process', ProcessId: 0, ParentProcessId: 0, ExecutablePath: null},
        {Name: 'System', ProcessId: 4, ParentProcessId: 0, ExecutablePath: null},
        {Name: 'services.exe', ProcessId: 100, ParentProcessId: 4, ExecutablePath: 'C:\\Windows\\System32\\services.exe'}
    ];
    const registry = {
        'HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters\\RequireSecuritySignature': 0,
        'HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters\\RequireSecuritySignature': 0,
        'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\fDenyTSConnections': 1,
        'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp\\UserAuthentication': 1,
        ...(overrides.registry || {})
    };
    const versions = {
        'System32\\netapi32.dll': '5.1.2600.2180',
        'System32\\drivers\\mrxsmb.sys': '5.1.2600.2180',
        ...(overrides.versions || {})
    };
    const installer = overrides.installer || {
        ProductsEx() { return []; },
        Products: [],
        ProductState() { return 5; },
        ProductInfo() { return ''; }
    };
    const echoes = [];

    function queryRows(statement) {
        if (statement.includes('Win32_OperatingSystem')) {
            return [row({Caption: 'Microsoft Windows XP Professional', Version: '5.1.2600', BuildNumber: '2600',
                ServicePackMajorVersion: 3, ProductType: 1})];
        }
        if (statement.includes('Win32_ComputerSystem')) {
            return [row({Manufacturer: 'Test vendor', Model: 'XP VM', TotalPhysicalMemory: 1073741824})];
        }
        if (statement.includes('Win32_Processor')) { return [row({Name: 'Test CPU'})]; }
        if (statement.includes('Win32_DiskDrive')) { return [row({Model: 'Test disk', Size: 10737418240})]; }
        if (statement.includes('Win32_NetworkAdapterConfiguration')) {
            return [row({Description: 'Test NIC', IPAddress: ['192.0.2.10'], DHCPEnabled: false})];
        }
        if (statement.includes('Win32_Process')) { return processes.map(row); }
        return [];
    }

    const filesystem = {
        BuildPath(left, right) { return left.replace(/[\\]$/, '') + '\\' + right; },
        GetFileVersion(absolute) {
            const relative = absolute.replace(/^C:\\Windows\\/, '');
            if (!versions[relative]) { throw new Error('File unavailable'); }
            return versions[relative];
        },
        GetSpecialFolder() { return 'C:\\Windows\\Temp'; },
        GetTempName() { return 'legacy-test'; },
        OpenTextFile() { throw new Error('Export unavailable'); },
        FileExists() { return false; },
        DeleteFile() {},
        Drives: []
    };
    const shell = {
        RegRead(name) {
            if (!Object.prototype.hasOwnProperty.call(registry, name)) { throw new Error('Missing registry value'); }
            return registry[name];
        },
        Environment() {
            return name => ({PROCESSOR_ARCHITECTURE: 'x86', PROCESSOR_ARCHITEW6432: ''})[name] || '';
        },
        ExpandEnvironmentStrings(value) { return value.replace(/%WINDIR%/g, 'C:\\Windows'); },
        Run() { return 1; },
        Exec() { return {Status: 1, ExitCode: 0, StdOut: {ReadAll() { return ''; }}}; }
    };
    const provider = {
        Methods_: {Item() { return {InParameters: {SpawnInstance_() { return {}; }}}; }},
        ExecMethod_(method) {
            if (method === 'EnumKey') { return {ReturnValue: 0, sNames: []}; }
            if (method === 'EnumValues') { return {ReturnValue: 0, sNames: [], Types: []}; }
            return {ReturnValue: 0, sValue: ''};
        }
    };
    const context = {
        Enumerator: enumerator,
        VBArray: function VBArray(value) { return {toArray() { return value; }}; },
        GetObject() { return {ExecQuery(statement) { return queryRows(statement); }}; },
        WScript: {
            Arguments: {length: 1, Item() { return '--snapshot'; }},
            CreateObject(name) {
                if (name === 'WScript.Shell') { return shell; }
                if (name === 'WScript.Network') { return {ComputerName: 'XP-TEST'}; }
                if (name === 'WbemScripting.SWbemNamedValueSet') { return {Add() {}}; }
                if (name === 'WbemScripting.SWbemLocator') {
                    return {ConnectServer() { return {Get() { return provider; }}; }};
                }
                if (name === 'WindowsInstaller.Installer') { return installer; }
                if (name === 'Scripting.FileSystemObject') { return filesystem; }
                if (name === 'HNetCfg.FwMgr') {
                    return {LocalPolicy: {CurrentProfile: {Type: 1, FirewallEnabled: true, ExceptionsNotAllowed: false}}};
                }
                throw new Error('Unexpected COM object: ' + name);
            },
            Echo(value) { echoes.push(value); },
            StdErr: {WriteLine(value) { throw new Error(value); }},
            Quit(code) { throw new Error('Unexpected exit ' + code); },
            Sleep() {}
        }
    };
    vm.runInNewContext(collector, context, {filename: 'windows_legacy_inventory.js'});
    assert.equal(echoes.length, 1);
    return JSON.parse(echoes[0]);
}

test('complete XP reads produce scoped statuses and separate process path coverage', () => {
    const snapshot = collect({processes: [
        {Name: 'System Idle Process', ProcessId: 0, ParentProcessId: 0, ExecutablePath: null},
        {Name: 'System', ProcessId: 4, ParentProcessId: 0, ExecutablePath: null},
        {Name: 'protected.exe', ProcessId: 100, ParentProcessId: 4, ExecutablePath: null},
        {Name: 'services.exe', ProcessId: 101, ParentProcessId: 4, ExecutablePath: 'C:\\Windows\\System32\\services.exe'}
    ]});
    const sections = snapshot.sections;
    assert.equal(sections.hardware.status, 'collected');
    assert.equal(sections.system_files.status, 'collected');
    assert.equal(sections.system_files.value.scope, 'system_sample');
    assert.deepEqual(sections.system_files.value.expected, expectedFiles);
    assert.deepEqual(sections.system_files.value.missing, []);
    assert.equal(sections.smb.status, 'collected');
    assert.equal(sections.remote_desktop.status, 'collected');
    assert.equal(sections.remote_desktop.value.enabled, false);
    assert.equal(sections.remote_desktop.value.nla, 'not_applicable');
    assert.equal(sections.processes.status, 'partial');
    assert.equal(sections.processes.value.enumeration, 'complete');
    assert.deepEqual(sections.processes.value.missing_executable_path, [100]);
    assert.deepEqual(sections.processes.value.executable_path_not_applicable, [0, 4]);
    assert.equal(sections.processes.value.entries[0].path_status, 'not_applicable');
    assert.equal(sections.processes.value.entries[1].path_status, 'not_applicable');
    assert.equal(sections.processes.value.entries[2].path_status, 'unavailable');
    assert.equal(sections.processes.value.entries[3].path_status, 'collected');
});

test('kernel process paths alone do not make process evidence partial', () => {
    const snapshot = collect();
    assert.equal(snapshot.sections.processes.status, 'collected');
    assert.equal(snapshot.sections.processes.value.enumeration, 'complete');
    assert.deepEqual(snapshot.sections.processes.value.missing_executable_path, []);
    assert.deepEqual(snapshot.sections.processes.value.executable_path_not_applicable, [0, 4]);
});

test('system file and SMB statuses retain missing evidence', () => {
    const oneFile = collect({versions: {'System32\\drivers\\mrxsmb.sys': ''}});
    assert.equal(oneFile.sections.system_files.status, 'partial');
    assert.deepEqual(oneFile.sections.system_files.value.missing, ['System32\\drivers\\mrxsmb.sys']);

    const noFiles = collect({versions: {'System32\\netapi32.dll': '', 'System32\\drivers\\mrxsmb.sys': ''}});
    assert.equal(noFiles.sections.system_files.status, 'unavailable');

    const oneSmb = collect({registry: {
        'HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters\\RequireSecuritySignature': null
    }});
    assert.equal(oneSmb.sections.smb.status, 'partial');
    assert.deepEqual(oneSmb.sections.smb.value.missing, ['client_sign']);
});

test('MSI fallback stays partial and records stage scope fallback and HRESULT', () => {
    const failure = new Error('ProductsEx is unsupported');
    failure.number = -2147024894;
    const snapshot = collect({installer: {
        ProductsEx() { throw failure; },
        Products: ['{TEST-PRODUCT}'],
        ProductState() { return 5; },
        ProductInfo(code, property) {
            return {InstalledProductName: 'Test product', VersionString: '1.0.0', Publisher: 'Test vendor'}[property] || '';
        }
    }});
    const msi = snapshot.inventory.software_coverage.msi;
    assert.equal(msi.status, 'partial');
    assert.equal(msi.records, 1);
    assert.equal(msi.errors, 1);
    assert.equal(msi.stage, 'ProductsEx');
    assert.equal(msi.fallback, 'Installer.Products');
    assert.equal(msi.scope, 'machine/current-user');
    assert.equal(msi.hresult, -2147024894);
});
