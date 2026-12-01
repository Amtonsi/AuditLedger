/* Read-only Windows Script Host inventory. Run with cscript //nologo. */
var shell = WScript.CreateObject("WScript.Shell");
var network = WScript.CreateObject("WScript.Network");
var inventory = {
    format: "auditledger-windows-legacy/1",
    platform: "windows",
    host: network.ComputerName,
    netbios_name: network.ComputerName,
    manager: "registry+wmi",
    software: [],
    updates: [],
    services: [],
    local_accounts: [],
    coverage: {}
};

// The TCP/IP DNS suffix is distinct from the domain or workgroup name in WMI.
try {
    var tcpip = "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\";
    var dnsHost = String(shell.RegRead(tcpip + "Hostname"));
    var dnsSuffix = "";
    try { dnsSuffix = String(shell.RegRead(tcpip + "Domain")); } catch (error) { /* Workgroup without a DNS suffix. */ }
    if (dnsHost) { inventory.dns_name = dnsSuffix ? dnsHost + "." + dnsSuffix : dnsHost; }
} catch (error) { /* NetBIOS and the other inventory sections remain available. */ }

function json(value) {
    if (value === null) { return "null"; }
    if (typeof value === "boolean" || typeof value === "number") { return String(value); }
    if (typeof value === "string") {
        return '"' + value.replace(/[\\\x00-\x1f"\x7f-\uffff]/g, function (character) {
            var hex = character.charCodeAt(0).toString(16);
            return "\\u" + ("0000" + hex).slice(-4);
        }) + '"';
    }
    var values = [], i, key;
    if (value instanceof Array) {
        for (i = 0; i < value.length; i++) { values.push(json(value[i])); }
        return "[" + values.join(",") + "]";
    }
    for (key in value) {
        if (Object.prototype.hasOwnProperty.call(value, key)) {
            values.push(json(key) + ":" + json(value[key]));
        }
    }
    return "{" + values.join(",") + "}";
}

function text(value, limit) {
    return value === null || typeof value === "undefined" ? "" : String(value).slice(0, limit);
}

function variantArray(value) {
    return value === null || typeof value === "undefined" ? [] : new VBArray(value).toArray();
}

function query(statement, consume) {
    var rows = new Enumerator(wmi.ExecQuery(statement, "WQL", 48));
    for (; !rows.atEnd(); rows.moveNext()) { consume(rows.item()); }
}

function readSection(name, rows, read) {
    var initialCount = rows.length;
    try {
        read();
        inventory.coverage[name] = "collected";
    } catch (error) {
        inventory.coverage[name] = rows.length > initialCount ? "partial" : "unavailable";
    }
}

function field(row, name) {
    return row.Properties_.Item(name).Value;
}

var wmi;
function registryNumber(path) {
    try {
        var value = shell.RegRead("HKLM\\" + path);
        return typeof value === "number" ? value : null;
    } catch (error) { return null; }
}

function registryFlag(path) {
    var value = registryNumber(path);
    return value === 0 ? false : value === 1 ? true : null;
}

try {
    wmi = GetObject("winmgmts:{impersonationLevel=impersonate}!\\\\.\\root\\cimv2");
    query("SELECT * FROM Win32_OperatingSystem", function (row) {
        inventory.os = text(field(row, "Caption"), 200);
        inventory.release = text(field(row, "Version"), 40);
        inventory.build = text(field(row, "BuildNumber"), 20);
        inventory.service_pack = Number(field(row, "ServicePackMajorVersion"));
        var productType = Number(field(row, "ProductType"));
        inventory.role = ({1: "workstation", 2: "domain_controller", 3: "server"})[productType] || "unknown";
    });
    if (!inventory.os || !inventory.build) { throw new Error("Missing operating system"); }
    var environment = shell.Environment("PROCESS");
    var architecture = environment("PROCESSOR_ARCHITEW6432") || environment("PROCESSOR_ARCHITECTURE");
    inventory.architecture = ({x86: "x86", AMD64: "x64", ARM64: "arm64", IA64: "ia64"})[architecture] || "unknown";
    var currentVersion = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\";
    inventory.revision = registryNumber(currentVersion + "UBR");
    try { inventory.installation_type = text(shell.RegRead("HKLM\\" + currentVersion + "InstallationType"), 64); }
    catch (error) { inventory.installation_type = ""; }
} catch (error) {
    WScript.StdErr.WriteLine("Windows WMI identification unavailable.");
    WScript.Quit(2);
}

function readRegistry(view) {
    var context = WScript.CreateObject("WbemScripting.SWbemNamedValueSet");
    context.Add("__ProviderArchitecture", view);
    context.Add("__RequiredArchitecture", true);
    var locator = WScript.CreateObject("WbemScripting.SWbemLocator");
    var registry = locator.ConnectServer(".", "root\\default", "", "", "", "", 0, context);
    var provider = registry.Get("StdRegProv");
    var hklm = 0x80000002;
    var path = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall";

    function call(method, key, name) {
        var args = provider.Methods_.Item(method).InParameters.SpawnInstance_();
        args.hDefKey = hklm;
        args.sSubKeyName = key;
        if (name) { args.sValueName = name; }
        var result = provider.ExecMethod_(method, args, 0, context);
        if (result.ReturnValue === 2) { return null; }
        if (result.ReturnValue !== 0) { throw new Error("Registry read failed"); }
        return result;
    }

    function readValue(key, names, types, valueName, limit) {
        for (var i = 0; i < names.length; i++) {
            if (String(names[i]).toLowerCase() !== valueName.toLowerCase()) { continue; }
            var method = types[i] === 1 ? "GetStringValue" : types[i] === 2 ? "GetExpandedStringValue" : "";
            var value = method ? call(method, key, names[i]) : null;
            return value === null ? "" : text(value.sValue, limit);
        }
        return "";
    }

    var result = call("EnumKey", path);
    if (result === null) { return; }
    var keys = variantArray(result.sNames);
    var failed = false;
    for (var i = 0; i < keys.length; i++) {
        var key = path + "\\" + keys[i];
        try {
            var values = call("EnumValues", key);
            if (values === null) { continue; }
            var names = variantArray(values.sNames);
            var types = variantArray(values.Types);
            var name = readValue(key, names, types, "DisplayName", 320);
            if (name) {
                inventory.software.push({name: name, version: readValue(key, names, types, "DisplayVersion", 160),
                    vendor: readValue(key, names, types, "Publisher", 320),
                    source: "registry", scope: "machine", reference: key, registry_view: view});
            }
        } catch (error) {
            failed = true;
        }
    }
    if (failed) { throw new Error("Incomplete registry enumeration"); }
}

readSection("registry32", inventory.software, function () { readRegistry(32); });
if (inventory.architecture !== "x86" && inventory.architecture !== "unknown") {
    readSection("registry64", inventory.software, function () { readRegistry(64); });
}
readSection("updates", inventory.updates, function () {
    query("SELECT HotFixID FROM Win32_QuickFixEngineering", function (row) {
        var id = text(field(row, "HotFixID"), 80);
        if (/^KB[0-9]+$/i.test(id)) { inventory.updates.push(id.toUpperCase()); }
    });
});
readSection("services", inventory.services, function () {
    query("SELECT Name, DisplayName, State, StartMode FROM Win32_Service", function (row) {
        inventory.services.push({name: text(field(row, "Name"), 256), display_name: text(field(row, "DisplayName"), 256),
            state: text(field(row, "State"), 40), start_mode: text(field(row, "StartMode"), 40)});
    });
});
if (inventory.role === "domain_controller") {
    inventory.coverage.local_accounts = "not_applicable";
} else {
readSection("local_accounts", inventory.local_accounts, function () {
    query("SELECT Name, SID, Disabled, Lockout, PasswordExpires, PasswordRequired FROM Win32_UserAccount WHERE LocalAccount=True",
        function (row) {
            inventory.local_accounts.push({name: text(field(row, "Name"), 256), sid: text(field(row, "SID"), 128),
                disabled: field(row, "Disabled"), locked: field(row, "Lockout"),
                password_expires: field(row, "PasswordExpires"), password_required: field(row, "PasswordRequired")});
        });
});
}

var server = "SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters\\";
var client = "SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters\\";
var terminal = "SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\";
var denyRdp = registryFlag(terminal + "fDenyTSConnections");
inventory.configuration = {
    smb: {server_sign: registryFlag(server + "RequireSecuritySignature"),
        client_sign: registryFlag(client + "RequireSecuritySignature")},
    remote_desktop: {enabled: denyRdp === null ? null : !denyRdp,
        nla: registryFlag(terminal + "WinStations\\RDP-Tcp\\UserAuthentication")}
};

inventory.system_files = [];
// Use the native System32 view. WOW64 would return different binaries.
if (!environment("PROCESSOR_ARCHITEW6432")) {
    try {
        var filesystem = WScript.CreateObject("Scripting.FileSystemObject");
        var windows = shell.ExpandEnvironmentStrings("%WINDIR%");
        var paths = ["System32\\netapi32.dll", "System32\\drivers\\mrxsmb.sys"];
        for (var file = 0; file < paths.length; file++) {
            var absolute = filesystem.BuildPath(windows, paths[file]);
            try {
                var version = filesystem.GetFileVersion(absolute);
                if (version) {
                    inventory.system_files.push({relative_path: paths[file], path: absolute, version: version});
                }
            } catch (error) { /* The corresponding OVAL object will be uncollected. */ }
        }
    } catch (error) { /* The file system provider is unavailable. */ }
}
WScript.Echo(json(inventory));
