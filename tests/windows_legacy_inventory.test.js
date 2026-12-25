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
    assert.equal(msi.failed_operation, 'ProductsEx');
    assert.equal(msi.fallback, 'Installer.Products');
    assert.equal(msi.scope, 'machine/current-user');
    assert.equal(msi.hresult, -2147024894);
});

test('one denied or blank executable path does not discard the rest of the process table', () => {
    const snapshot = collect({processes: [
        {Name: 'first.exe', ProcessId: 10, ParentProcessId: 4, ExecutablePath: 'C:\\First.exe'},
        {Name: 'restricted.exe', ProcessId: 11, ParentProcessId: 4,
         get ExecutablePath() { throw new Error('denied'); }},
        {Name: 'blank.exe', ProcessId: 12, ParentProcessId: 4, ExecutablePath: '   '},
        {Name: 'last.exe', ProcessId: 13, ParentProcessId: 4, ExecutablePath: 'C:\\Last.exe'}
    ]});
    const {status, value} = snapshot.sections.processes;
    assert.equal(status, 'partial');
    assert.equal(value.enumeration, 'complete');
    assert.equal(value.total, 4);
    assert.deepEqual(value.entries.map(p => p.path_status), ['collected', 'unavailable', 'unavailable', 'collected']);
    assert.deepEqual(value.missing_executable_path, [11, 12]);
    assert.equal(value.entries[2].path, '');
    assert.equal(value.entries[3].path, 'C:\\Last.exe');
});

test('missing process IDs are not mistaken for the system idle process or serialized as NaN', () => {
    const snapshot = collect({processes: [
        {Name: 'idle', ProcessId: 0, ParentProcessId: 0, ExecutablePath: null},
        {Name: 'denied.exe', ProcessId: null, ParentProcessId: 4, ExecutablePath: null},
        {Name: 'malformed.exe', ProcessId: undefined, ParentProcessId: 4, ExecutablePath: null},
        {Name: 'valid.exe', ProcessId: '17', ParentProcessId: 4, ExecutablePath: 'C:\\Valid.exe'}
    ]});
    const {status, value} = snapshot.sections.processes;
    assert.equal(status, 'partial');
    assert.equal(value.total, 4);
    assert.equal(value.enumeration, 'partial');
    assert.deepEqual(value.entries.map(p => p.pid), [0, 17]);
    assert.deepEqual(value.executable_path_not_applicable, [0]);
});

test('unreadable ProductsEx entries retain the HRESULT and allow the limited MSI fallback', () => {
    const denied = Object.assign(new Error('private-error-message'), {number: -2147024891});
    const snapshot = collect({installer: {
        ProductsEx() { return [{InstallProperty() { throw denied; }}]; },
        Products: ['{TEST-PRODUCT}'],
        ProductState() { return 5; },
        ProductInfo(code, property) {
            return {InstalledProductName: 'Synthetic', VersionString: '1.0.0', Publisher: ''}[property];
        }
    }});
    const msi = snapshot.inventory.software_coverage.msi;
    assert.equal(msi.status, 'partial');
    assert.equal(msi.errors, 1);
    assert.equal(msi.hresult, denied.number);
    assert.equal(msi.failed_operation, 'Product');
    assert.equal(msi.records, 1);
    assert.equal(msi.fallback, 'Installer.Products');
    assert.equal(msi.scope, 'machine/current-user');
    assert.equal(snapshot.inventory.software.filter(row => row.source === 'msi').length, 1);
    assert.equal(JSON.stringify(snapshot).includes('private-error-message'), false);
});

test('partial ProductsEx results keep their scope and do not duplicate products via fallback', () => {
    const good = {ProductCode: '{GOOD}', InstallProperty(key) {
        return {State: '5', InstalledProductName: 'App', VersionString: '1.2', Publisher: ''}[key];
    }};
    const denied = Object.assign(new Error('not readable'), {number: -2147024891});
    let fallback = false;
    const snapshot = collect({installer: {
        ProductsEx() { return [good, {InstallProperty() { throw denied; }}]; },
        get Products() { fallback = true; return []; }
    }});
    const msi = snapshot.inventory.software_coverage.msi;
    assert.equal(msi.status, 'partial');
    assert.equal(msi.errors, 1);
    assert.equal(msi.hresult, denied.number);
    assert.equal(msi.failed_operation, 'Product');
    assert.equal(msi.records, 1);
    assert.equal(fallback, false);
});

test('an absent MSI state cannot be counted as a successful empty inventory', () => {
    const snapshot = collect({installer: {
        ProductsEx() { return [{InstallProperty() { return null; }}]; },
        Products: []
    }});
    const msi = snapshot.inventory.software_coverage.msi;
    assert.equal(msi.status, 'partial');
    assert.equal(msi.records, 0);
    assert.equal(msi.errors, 1);
    assert.equal(msi.scope, 'machine/current-user');
});

test('successful MSI enumeration handles optional publisher, skips advertisements and never falls back', () => {
    const app = {ProductCode: '{INSTALL}', InstallProperty(key) {
        if (key === 'Publisher') { throw new Error('optional field omitted'); }
        return {State: '5', InstalledProductName: 'Installed', VersionString: '1.2'}[key];
    }};
    const advertised = {InstallProperty(key) {
        if (key !== 'State') { throw new Error('must not read advertised entry'); }
        return '1';
    }};
    let fallback = false;
    const snapshot = collect({installer: {
        ProductsEx() { return [advertised, app]; },
        get Products() { fallback = true; return []; }
    }});
    const msi = snapshot.inventory.software_coverage.msi;
    assert.equal(msi.status, 'complete');
    assert.equal(msi.records, 1);
    assert.equal(msi.errors, 0);
    assert.equal(msi.hresult, undefined);
    assert.equal(msi.failed_operation, undefined);
    assert.equal(fallback, false);
    const records = snapshot.inventory.software.filter(row => row.source === 'msi');
    assert.equal(records.length, 1);
    assert.equal(records[0].name, 'Installed');
    assert.equal(records[0].vendor, '');
});

test('unreadable MSI fallback keeps the original failure and reports unavailable', () => {
    const error = Object.assign(new Error('unavailable'), {number: -2147467259});
    const snapshot = collect({installer: {
        ProductsEx() { throw error; },
        get Products() { throw Object.assign(new Error('denied'), {number: -2147024891}); }
    }});
    const msi = snapshot.inventory.software_coverage.msi;
    assert.equal(msi.status, 'unavailable');
    assert.equal(msi.records, 0);
    assert.equal(msi.errors, 2);
    assert.equal(msi.failed_operation, 'ProductsEx');
    assert.equal(msi.hresult, -2147467259);
});

test('permission errors on optional publisher retain the product and a partial warning', () => {
    const denied = Object.assign(new Error('no access'), {number: -2147024891});
    const app = {ProductCode: '{INSTALLED}', InstallProperty(key) {
        if (key === 'Publisher') { throw denied; }
        return {State: '5', InstalledProductName: 'Installed', VersionString: '1.2'}[key];
    }};
    const snapshot = collect({installer: {ProductsEx() { return [app]; }}});
    const msi = snapshot.inventory.software_coverage.msi;
    assert.equal(msi.status, 'partial');
    assert.equal(msi.records, 1);
    assert.equal(msi.errors, 1);
    assert.equal(msi.hresult, denied.number);
    assert.equal(msi.fallback, undefined);
});

test('a fallback HRESULT must not be attributed to an earlier failure without a code', () => {
    const snapshot = collect({installer: {
        ProductsEx() { throw new Error('no numeric status'); },
        get Products() { throw Object.assign(new Error('denied'), {number: -2147024891}); }
    }});
    const msi = snapshot.inventory.software_coverage.msi;
    assert.equal(msi.status, 'unavailable');
    assert.equal(msi.failed_operation, 'ProductsEx');
    assert.equal(msi.errors, 2);
    assert.equal(msi.hresult, undefined);
});
