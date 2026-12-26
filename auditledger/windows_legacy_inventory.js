/* Инвентаризация Windows Script Host только для чтения. Запускать с cscript //nologo. */
var shell = WScript.CreateObject("WScript.Shell");
var network = WScript.CreateObject("WScript.Network");
var inventory = {
    format: "auditledger-windows-legacy/1",
    platform: "windows",
    host: network.ComputerName,
    netbios_name: network.ComputerName,
    manager: "registry+wmi",
    software: [],
    software_coverage: {},
    updates: [],
    services: [],
    local_accounts: [],
    coverage: {}
};

// DNS-суффикс TCP/IP отличается от имени домена или рабочей группы в WMI.
try {
    var tcpip = "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\";
    var dnsHost = text(shell.RegRead(tcpip + "Hostname"), 255);
    var dnsSuffix = "";
    try { dnsSuffix = text(shell.RegRead(tcpip + "Domain"), 255); } catch (error) { /* Рабочая группа без DNS-суффикса. */ }
    if (dnsHost) { inventory.dns_name = dnsSuffix ? dnsHost + "." + dnsSuffix : dnsHost; }
} catch (error) { /* NetBIOS и остальные разделы инвентаризации остаются доступными. */ }

function json(value) {
    if (value === null || typeof value === "undefined" ||
        (typeof value === "number" && !isFinite(value))) { return "null"; }
    if (typeof value === "boolean" || typeof value === "number") { return String(value); }
    if (typeof value === "string") {
        return '"' + value.replace(/[\\\x00-\x1f"\x7f-\uffff]/g, function (character) {
            var hex = character.charCodeAt(0).toString(16);
            return "\\u" + ("0000" + hex).slice(-4);
        }) + '"';
    }
    var values = [], i, key;
    if (Object.prototype.toString.call(value) === "[object Array]") {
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

// WMI может вернуть VT_NULL, пустой вариант или десятичную строку.
// Number(null) и Number("") подменяют отсутствие реальным нулём.
function unsigned(value, limit) {
    if (typeof value === "string" && /^[0-9]{1,16}$/.test(value)) { value = Number(value); }
    if (typeof value !== "number" || !isFinite(value) || value < 0 ||
        value > limit || Math.floor(value) !== value) { return null; }
    return value;
}

function optionalField(row, name) {
    try { return field(row, name); }
    catch (error) { return null; }
}

function flagField(row, name) {
    var value = optionalField(row, name);
    return typeof value === "boolean" ? value : null;
}

function localAccountRid(sid) {
    var match = /^S-1-5-21-([0-9]{1,10})-([0-9]{1,10})-([0-9]{1,10})-([0-9]{1,10})$/.exec(sid);
    if (!match) { return null; }
    for (var k = 1; k <= 4; k++) {
        if (unsigned(match[k], 4294967295) === null) { return null; }
    }
    return Number(match[4]);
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
        inventory.service_pack = unsigned(field(row, "ServicePackMajorVersion"), 3);
        if (inventory.service_pack === null) { throw new Error("Missing Service Pack"); }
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

function readRegistry(view, userState) {
    var context = WScript.CreateObject("WbemScripting.SWbemNamedValueSet");
    context.Add("__ProviderArchitecture", view);
    context.Add("__RequiredArchitecture", true);
    var locator = WScript.CreateObject("WbemScripting.SWbemLocator");
    var registry = locator.ConnectServer(".", "root\\default", "", "", "", "", 0, context);
    var provider = registry.Get("StdRegProv");
    var hklm = 0x80000002;
    var hku = 0x80000003;
    var path = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall";

    function call(hive, method, key, name) {
        var args = provider.Methods_.Item(method).InParameters.SpawnInstance_();
        args.hDefKey = hive;
        args.sSubKeyName = key;
        if (name) { args.sValueName = name; }
        var result = provider.ExecMethod_(method, args, 0, context);
        if (result.ReturnValue === 2) { return null; }
        if (result.ReturnValue !== 0) { throw new Error("Registry read failed"); }
        return result;
    }

    function readValue(hive, key, names, types, valueName, limit) {
        for (var i = 0; i < names.length; i++) {
            if (String(names[i]).toLowerCase() !== valueName.toLowerCase()) { continue; }
            var method = types[i] === 1 ? "GetStringValue" : types[i] === 2 ? "GetExpandedStringValue" : "";
            var value = method ? call(hive, method, key, names[i]) : null;
            return value === null ? "" : text(value.sValue, limit);
        }
        return "";
    }

    function keys(hive, key) {
        var result = call(hive, "EnumKey", key);
        return result === null ? [] : variantArray(result.sNames);
    }

    function readUninstall(hive, prefix, source, scope) {
        var names = keys(hive, prefix);
        var failed = false;
        for (var i = 0; i < names.length; i++) {
            var key = prefix + "\\" + names[i];
            try {
                var values = call(hive, "EnumValues", key);
                if (values === null) { continue; }
                var propertyNames = variantArray(values.sNames);
                var types = variantArray(values.Types);
                var name = readValue(hive, key, propertyNames, types, "DisplayName", 320);
                if (name) {
                    inventory.software.push({name: name,
                        version: readValue(hive, key, propertyNames, types, "DisplayVersion", 160),
                        vendor: readValue(hive, key, propertyNames, types, "Publisher", 320),
                        source: source, scope: scope, reference: key, registry_view: view});
                    if (userState) { userState.records++; }
                }
            } catch (error) {
                failed = true;
                if (userState) { userState.errors++; }
            }
        }
        if (failed && !userState) { throw new Error("Incomplete registry enumeration"); }
    }

    if (!userState) {
        readUninstall(hklm, path, "registry", "machine");
        return;
    }
    // Определять обычные загруженные кусты пользователей и записывать профили, требующие другого источника.
    var sidPattern = /^S-1-5-21-(?:[0-9]+-){3}[0-9]+$/i;
    var loaded = keys(hku, "");
    var registered = keys(hklm, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList");
    var profiles = {};
    for (var j = 0; j < registered.length; j++) {
        if (sidPattern.test(registered[j])) { profiles[registered[j]] = false; }
    }
    for (var k = 0; k < loaded.length; k++) {
        var sid = loaded[k];
        if (!sidPattern.test(sid)) { continue; }
        profiles[sid] = true;
        readUninstall(hku, sid + "\\" + path, "user_registry", sid);
    }
    for (var profile in profiles) {
        if (!Object.prototype.hasOwnProperty.call(profiles, profile)) { continue; }
        userState.profiles++;
        if (!profiles[profile]) { userState.profiles_unloaded++; }
    }
}

readSection("registry32", inventory.software, function () { readRegistry(32); });
if (inventory.architecture !== "x86" && inventory.architecture !== "unknown") {
    readSection("registry64", inventory.software, function () { readRegistry(64); });
}
var userRegistry = {status: "unavailable", records: 0, errors: 0, profiles: 0, profiles_unloaded: 0};
var userViews = inventory.architecture === "x64" ? [32, 64] : [32];
var completedViews = 0;
for (var viewIndex = 0; viewIndex < userViews.length; viewIndex++) {
    var viewState = {records: 0, errors: 0, profiles: 0, profiles_unloaded: 0};
    try {
        readRegistry(userViews[viewIndex], viewState);
        completedViews++;
    } catch (error) { viewState.errors++; }
    userRegistry.records += viewState.records;
    userRegistry.errors += viewState.errors;
    userRegistry.profiles = Math.max(userRegistry.profiles, viewState.profiles);
    userRegistry.profiles_unloaded = Math.max(userRegistry.profiles_unloaded, viewState.profiles_unloaded);
}
if (completedViews || userRegistry.records) {
    userRegistry.status = userRegistry.errors || userRegistry.profiles_unloaded ? "partial" : "complete";
}
inventory.software_coverage.user_registry = userRegistry;
// API Windows Installer только для чтения включает регистрации для пользователя и компьютера.
var msi = {status: "unavailable", records: 0, errors: 0, stage: "CreateObject"};
var msiOperation = "CreateObject";
function recordMsiError(error) {
    msi.errors++;
    if (msi.errors > 1) { return; }
    msi.failed_operation = msiOperation;
    if (error && typeof error.number === "number" &&
            Math.floor(error.number) === error.number && error.number >= -2147483648 && error.number <= 4294967295) {
        msi.hresult = error.number;
    }
}
function installedMsiState(state) {
    // Пустой ответ не подтверждает отсутствие установленного продукта.
    var code = text(state, 16);
    if (!/^-?[0-9]+$/.test(code)) { recordMsiError(); return false; }
    return Number(code) === 5;
}
function addMsiProduct(name, version, publisher, code, scope) {
    name = text(name, 320);
    if (!name) { recordMsiError(); return; }
    inventory.software.push({
        name: name, source: "msi", reference: text(code, 80), scope: scope,
        version: text(version, 160), vendor: text(publisher, 320)
    });
    msi.records++;
}
var installer;
function optionalMsiPublisher(read) {
    // ARPPUBLISHER необязателен. Отсутствие значения не должно приводить к исключению установленного продукта.
    try { return read(); }
    catch (error) {
        // Отказ E_ACCESSDENIED отличается от незаданного необязательного свойства.
        if (error && (error.number === -2147024891 || error.number === 0x80070005)) { recordMsiError(error); }
        return "";
    }
}
try {
    installer = WScript.CreateObject("WindowsInstaller.Installer");
    msi.stage = msiOperation = "ProductsEx";
    var registrations = installer.ProductsEx("", "S-1-1-0", 7);
    msiOperation = "Enumerator";
    var products = new Enumerator(registrations);
    for (; !products.atEnd(); products.moveNext()) {
        try {
            msiOperation = "Product";
            var product = products.item();
            if (!installedMsiState(product.InstallProperty("State"))) { continue; }
            addMsiProduct(product.InstallProperty("InstalledProductName"), product.InstallProperty("VersionString"),
                optionalMsiPublisher(function () { return product.InstallProperty("Publisher"); }), product.ProductCode, "");
        } catch (error) { recordMsiError(error); }
        finally { msiOperation = "Enumerator"; }
    }
    msi.status = msi.errors ? (msi.records ? "partial" : "unavailable") : "complete";
} catch (error) {
    recordMsiError(error);
    msi.status = msi.records ? "partial" : "unavailable";
}
if (installer && msi.status === "unavailable") {
    // Старые версии Installer могут перечислять регистрации, видимые текущему пользователю.
    msi.fallback = "Installer.Products";
    msi.scope = "machine/current-user";
    try {
        var codes = new Enumerator(installer.Products);
        for (; !codes.atEnd(); codes.moveNext()) {
            try {
                var current = String(codes.item());
                if (!installedMsiState(installer.ProductState(current))) { continue; }
                addMsiProduct(installer.ProductInfo(current, "InstalledProductName"),
                    installer.ProductInfo(current, "VersionString"),
                    optionalMsiPublisher(function () { return installer.ProductInfo(current, "Publisher"); }),
                    current, "machine/current-user");
            } catch (error) { recordMsiError(error); }
        }
        msi.status = "partial";
    } catch (error) {
        recordMsiError(error);
        if (msi.records) { msi.status = "partial"; }
    }
}
inventory.software_coverage.msi = msi;
readSection("updates", inventory.updates, function () {
    query("SELECT HotFixID FROM Win32_QuickFixEngineering", function (row) {
        var id = text(field(row, "HotFixID"), 80);
        if (/^KB[0-9]+$/i.test(id)) { inventory.updates.push(id.toUpperCase()); }
    });
});
var incompleteServices = false, incompleteAccounts = false;
readSection("services", inventory.services, function () {
    query("SELECT Name, DisplayName, State, StartMode, StartName, PathName, ProcessId FROM Win32_Service", function (row) {
        var name = text(field(row, "Name"), 256), display = text(field(row, "DisplayName"), 256);
        var command = text(field(row, "PathName"), 512);
        var binary = /^\s*"?([^"]+?\.exe)(?:"|\s|$)/i.exec(command);
        var state = text(field(row, "State"), 40);
        var pid = unsigned(optionalField(row, "ProcessId"), 4294967295);
        if (pid === null) { incompleteServices = true; }
        inventory.services.push({name: name, display_name: display, state: state,
            start_mode: text(field(row, "StartMode"), 40), identity: text(field(row, "StartName"), 256),
            binary: binary ? binary[1] : "", pid: pid});
        if (display && name) {
            inventory.software.push({name: display, source: "services", reference: name, scope: state});
        }
    });
});
if (incompleteServices) { inventory.coverage.services = "partial"; }
if (inventory.role === "domain_controller") {
    inventory.coverage.local_accounts = "not_applicable";
} else {
readSection("local_accounts", inventory.local_accounts, function () {
    query("SELECT Name, SID, Disabled, Lockout, PasswordExpires, PasswordRequired FROM Win32_UserAccount WHERE LocalAccount=True",
        function (row) {
            var account = {name: text(field(row, "Name"), 256), sid: text(field(row, "SID"), 128),
                disabled: flagField(row, "Disabled"), locked: flagField(row, "Lockout"),
                password_expires: flagField(row, "PasswordExpires"), password_required: flagField(row, "PasswordRequired")};
            if (account.disabled === null || account.locked === null ||
                account.password_expires === null || account.password_required === null) { incompleteAccounts = true; }
            inventory.local_accounts.push(account);
        });
});
if (incompleteAccounts) { inventory.coverage.local_accounts = "partial"; }
}

var server = "SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters\\";
var client = "SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters\\";
var terminal = "SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\";
var denyRdp = registryFlag(terminal + "fDenyTSConnections");
inventory.configuration = {
    smb: {server_sign: registryFlag(server + "RequireSecuritySignature"),
        client_sign: registryFlag(client + "RequireSecuritySignature")},
    remote_desktop: {enabled: denyRdp === null ? null : !denyRdp,
        nla: parseInt(inventory.release, 10) < 6 ? "not_applicable" :
            registryFlag(terminal + "WinStations\\RDP-Tcp\\UserAuthentication")}
};

var systemFilePaths = ["System32\\netapi32.dll", "System32\\drivers\\mrxsmb.sys"];
inventory.system_files = [];
// Использовать собственное представление System32. WOW64 вернёт другие двоичные файлы.
if (!environment("PROCESSOR_ARCHITEW6432")) {
    try {
        var filesystem = WScript.CreateObject("Scripting.FileSystemObject");
        var windows = shell.ExpandEnvironmentStrings("%WINDIR%");
        for (var file = 0; file < systemFilePaths.length; file++) {
            var absolute = filesystem.BuildPath(windows, systemFilePaths[file]);
            try {
                var version = filesystem.GetFileVersion(absolute);
                if (version) {
                    inventory.system_files.push({relative_path: systemFilePaths[file], path: absolute, version: version});
                }
            } catch (error) { /* Соответствующий объект OVAL не будет собран. */ }
        }
    } catch (error) { /* Провайдер файловой системы недоступен. */ }
}

function readLocalFiles() {
    var state = {
        status: "unavailable", records: 0, errors: 0, roots: [], all_local_disks: true,
        files_seen: 0, directories_seen: 0, binaries_seen: 0, reparse_skipped: 0
    };
    try {
        var filesystem = WScript.CreateObject("Scripting.FileSystemObject");
        var drives = new Enumerator(filesystem.Drives);
        var stack = [];
        for (; !drives.atEnd(); drives.moveNext()) {
            var drive = drives.item();
            if (Number(drive.DriveType) !== 2) { continue; }
            if (!drive.IsReady) { state.errors++; continue; }
            var root = String(drive.Path) + "\\";
            stack.push(root);
            state.roots.push(root);
        }
        while (stack.length) {
            var path = stack.pop();
            try {
                var directory = filesystem.GetFolder(path);
                state.directories_seen++;
                var subfolders = new Enumerator(directory.SubFolders);
                for (; !subfolders.atEnd(); subfolders.moveNext()) {
                    var child = subfolders.item();
                    if (Number(child.Attributes) & 1024) { state.reparse_skipped++; }
                    else { stack.push(String(child.Path)); }
                }
                var files = new Enumerator(directory.Files);
                for (; !files.atEnd(); files.moveNext()) {
                    var item = files.item();
                    state.files_seen++;
                    if (Number(item.Attributes) & 1024) { state.reparse_skipped++; continue; }
                    if (!/\.(exe|dll|sys|ocx|cpl|scr|com)$/i.test(String(item.Name))) { continue; }
                    state.binaries_seen++;
                    try {
                        var version = text(filesystem.GetFileVersion(item.Path), 160);
                        if (!version) { continue; }
                        if (String(item.Path).length > 384) {
                            state.limited = true;
                            continue;
                        }
                        inventory.software.push({name: text(item.Name, 320), version: version,
                            source: "files", reference: String(item.Path)});
                        state.records++;
                    } catch (error) { state.errors++; }
                }
            } catch (error) { state.errors++; }
        }
        if (state.directories_seen) { state.status = state.errors || state.limited ? "partial" : "complete"; }
    } catch (error) {
        state.errors++;
        if (state.directories_seen) { state.status = "partial"; }
    }
    return state;
}

// Использовать ту же оболочку подписанного снимка, что и PowerShell, сохраняя
// прежний формат для существующих вызывающих сторон. В штатных XP и 7 достаточно cscript.exe.
function offlineSnapshot() {
    var sections = {};
    var filesystem = WScript.CreateObject("Scripting.FileSystemObject");
    var nativeSystem = shell.ExpandEnvironmentStrings("%WINDIR%\\System32");

    function collect(name, read) {
        try { sections[name] = read(); }
        catch (error) { sections[name] = {status: "unavailable", reason: "read_error"}; }
    }
    function evidence(value, partial) {
        return {status: partial ? "partial" : "collected", value: value};
    }
    function sectionRows(statement, convert) {
        var rows = [];
        query(statement, function (row) { rows.push(convert(row)); });
        return rows;
    }
    function utcNow() {
        var now = new Date();
        function two(n) { return ("0" + n).slice(-2); }
        return now.getUTCFullYear() + "-" + two(now.getUTCMonth() + 1) + "-" + two(now.getUTCDate()) + "T" +
            two(now.getUTCHours()) + ":" + two(now.getUTCMinutes()) + ":" + two(now.getUTCSeconds()) + "Z";
    }
    function putRegistryEvidence(name, flags) {
        var count = 0, missing = [], values = {};
        for (var key in flags) {
            if (!Object.prototype.hasOwnProperty.call(flags, key)) { continue; }
            values[key] = flags[key];
            if (flags[key] === "not_applicable") { continue; }
            if (flags[key] === null || typeof flags[key] === "undefined") { missing.push(key); }
            else { count++; }
        }
        values.missing = missing;
        sections[name] = count ? evidence(values, missing.length > 0) :
            {status: "unavailable", value: values};
    }
    function collectPasswordPolicy() {
        var prefix = filesystem.BuildPath(filesystem.GetSpecialFolder(2), filesystem.GetTempName());
        var cfg = prefix + ".inf", log = prefix + ".log", stream;
        try {
            var command = '"' + filesystem.BuildPath(nativeSystem, "secedit.exe") +
                '" /export /cfg "' + cfg + '" /areas SECURITYPOLICY /log "' + log + '" /quiet';
            var exitCode = shell.Run(command, 0, true);
            stream = filesystem.OpenTextFile(cfg, 1, false, -1);
            var fields = /^(MinimumPasswordAge|MaximumPasswordAge|MinimumPasswordLength|PasswordComplexity|PasswordHistorySize|LockoutBadCount|ResetLockoutCount|LockoutDuration|ClearTextPassword)\s*=\s*(-?\d+)\s*$/;
            var values = {}, count = 0, match;
            while (!stream.AtEndOfStream) {
                match = fields.exec(stream.ReadLine().replace(/^\s+/, ""));
                if (match && typeof values[match[1]] === "undefined") {
                    values[match[1]] = Number(match[2]);
                    count++;
                }
            }
            if (count) { return evidence({source: "secedit /export", values: values}, exitCode !== 0 || count < 9); }
        } catch (error) {
            // Локальная команда net accounts может сообщить подмножество без экспорта.
        } finally {
            if (stream) { stream.Close(); }
            if (filesystem.FileExists(cfg)) { filesystem.DeleteFile(cfg); }
            if (filesystem.FileExists(log)) { filesystem.DeleteFile(log); }
        }
        var output = prefix + ".txt", reader;
        try {
            var cmd = '"' + filesystem.BuildPath(nativeSystem, "cmd.exe") + '" /d /s /c ""' +
                filesystem.BuildPath(nativeSystem, "net.exe") + '" accounts > "' + output + '""';
            if (shell.Run(cmd, 0, true) !== 0) { throw new Error("net accounts failed"); }
            // Внешние консольные программы пишут в кодовой странице OEM, а не ANSI Windows.
            var oem = shell.RegRead("HKLM\\SYSTEM\\CurrentControlSet\\Control\\Nls\\CodePage\\OEMCP");
            reader = WScript.CreateObject("ADODB.Stream");
            reader.Type = 2;
            reader.Charset = "cp" + oem;
            reader.Open();
            reader.LoadFromFile(output);
            var rows = reader.ReadText().split(/\r?\n/);
            var names = {
                "minimum password age (days)": "MinimumPasswordAge",
                "\u043c\u0438\u043d\u0438\u043c\u0430\u043b\u044c\u043d\u044b\u0439 \u0441\u0440\u043e\u043a \u0434\u0435\u0439\u0441\u0442\u0432\u0438\u044f \u043f\u0430\u0440\u043e\u043b\u044f (\u0434\u043d\u0435\u0439)": "MinimumPasswordAge",
                "maximum password age (days)": "MaximumPasswordAge",
                "\u043c\u0430\u043a\u0441\u0438\u043c\u0430\u043b\u044c\u043d\u044b\u0439 \u0441\u0440\u043e\u043a \u0434\u0435\u0439\u0441\u0442\u0432\u0438\u044f \u043f\u0430\u0440\u043e\u043b\u044f (\u0434\u043d\u0435\u0439)": "MaximumPasswordAge",
                "minimum password length": "MinimumPasswordLength",
                "\u043c\u0438\u043d\u0438\u043c\u0430\u043b\u044c\u043d\u0430\u044f \u0434\u043b\u0438\u043d\u0430 \u043f\u0430\u0440\u043e\u043b\u044f": "MinimumPasswordLength",
                "length of password history maintained": "PasswordHistorySize",
                "\u0445\u0440\u0430\u043d\u0435\u043d\u0438\u0435 \u043d\u0435\u043f\u043e\u0432\u0442\u043e\u0440\u044f\u044e\u0449\u0438\u0445\u0441\u044f \u043f\u0430\u0440\u043e\u043b\u0435\u0439": "PasswordHistorySize",
                "lockout threshold": "LockoutBadCount",
                "\u0431\u043b\u043e\u043a\u0438\u0440\u043e\u0432\u043a\u0430 \u043f\u043e\u0441\u043b\u0435 \u043e\u0448\u0438\u0431\u043e\u043a \u0432\u0432\u043e\u0434\u0430 \u043f\u0430\u0440\u043e\u043b\u044f": "LockoutBadCount",
                "lockout duration (minutes)": "LockoutDuration",
                "\u0434\u043b\u0438\u0442\u0435\u043b\u044c\u043d\u043e\u0441\u0442\u044c \u0431\u043b\u043e\u043a\u0438\u0440\u043e\u0432\u043a\u0438 (\u043c\u0438\u043d\u0443\u0442)": "LockoutDuration",
                "lockout observation window (minutes)": "ResetLockoutCount",
                "\u0441\u0431\u0440\u043e\u0441 \u0441\u0447\u0435\u0442\u0447\u0438\u043a\u0430 \u0431\u043b\u043e\u043a\u0438\u0440\u043e\u0432\u043e\u043a \u0447\u0435\u0440\u0435\u0437 (\u043c\u0438\u043d\u0443\u0442)": "ResetLockoutCount"
            };
            var observed = {}, observedCount = 0;
            for (var index = 0; index < rows.length; index++) {
                var parts = /^\s*([^:]+?)\s*:\s*(.*?)\s*$/.exec(rows[index].toLowerCase().replace(/\u0451/g, "\u0435"));
                if (!parts || !Object.prototype.hasOwnProperty.call(names, parts[1])) { continue; }
                var name = names[parts[1]], value = parts[2];
                if ((name === "LockoutBadCount" || name === "PasswordHistorySize") &&
                        /^(never|none|\u043d\u0438\u043a\u043e\u0433\u0434\u0430|\u043d\u0435\u0442)$/.test(value)) { value = "0"; }
                if (name === "MaximumPasswordAge" &&
                        /^(unlimited|never|\u043d\u0438\u043a\u043e\u0433\u0434\u0430|\u043d\u0435\u043e\u0433\u0440\u0430\u043d\u0438\u0447\u0435\u043d\u043d\u043e)$/.test(value)) { value = "-1"; }
                if (/^-?\d+$/.test(value)) { observed[name] = Number(value); observedCount++; }
            }
            if (!observedCount) { throw new Error("No account policy data"); }
            return evidence({source: "net accounts (local policy)", values: observed}, true);
        } finally {
            if (reader && reader.State) { reader.Close(); }
            if (filesystem.FileExists(output)) { filesystem.DeleteFile(output); }
        }
    }

    inventory.os_source = "wmi";
    inventory.product_type = ({workstation: 1, domain_controller: 2, server: 3})[inventory.role] || 0;
    inventory.warnings = inventory.coverage.updates === "unavailable" ? ["updates_unavailable"] : [];
    var registryStates = [inventory.coverage.registry32];
    if (inventory.coverage.registry64) { registryStates.push(inventory.coverage.registry64); }
    var available = 0, complete = 0, records = 0, i;
    for (i = 0; i < registryStates.length; i++) {
        if (registryStates[i] !== "unavailable") { available++; }
        if (registryStates[i] === "collected") { complete++; }
    }
    for (i = 0; i < inventory.software.length; i++) {
        if (inventory.software[i].source === "registry") { records++; }
    }
    inventory.software_coverage.registry = {records: records,
        status: complete === registryStates.length ? "complete" : available ? "partial" : "unavailable"};
    inventory.software_coverage.services = {records: inventory.services.length,
        status: inventory.coverage.services === "collected" ? "complete" : inventory.coverage.services};

    sections.build = evidence({version: inventory.release, build: inventory.build,
        service_pack: inventory.service_pack, revision: inventory.revision}, false);
    var systemFilesSeen = {}, systemFilesMissing = [];
    for (i = 0; i < inventory.system_files.length; i++) {
        item = inventory.system_files[i];
        if (item.relative_path && item.version) { systemFilesSeen[item.relative_path] = true; }
    }
    for (i = 0; i < systemFilePaths.length; i++) {
        if (!systemFilesSeen[systemFilePaths[i]]) { systemFilesMissing.push(systemFilePaths[i]); }
    }
    sections.system_files = {
        status: !systemFilesMissing.length ? "collected" : inventory.system_files.length ? "partial" : "unavailable",
        value: {files: inventory.system_files, source: "FileSystemObject.GetFileVersion",
            scope: "system_sample", expected: systemFilePaths.slice(0), missing: systemFilesMissing}
    };
    var serviceEntries = [], accounts = [], item, defender = null;
    for (i = 0; i < inventory.services.length; i++) {
        item = inventory.services[i];
        serviceEntries.push({name: item.name, display: item.display_name, state: item.state, startup: item.start_mode,
            identity: item.identity, binary: item.binary, pid: item.pid});
        if (item.name.toLowerCase() === "windefend") { defender = item; }
    }
    for (i = 0; i < inventory.local_accounts.length; i++) {
        item = inventory.local_accounts[i];
        accounts.push({name: item.name, sid: item.sid, enabled: typeof item.disabled === "boolean" ? !item.disabled : null,
            locked: item.locked, password_expires_flag: item.password_expires, password_required: item.password_required,
            builtin_rid: localAccountRid(item.sid)});
    }
    sections.services = {status: inventory.coverage.services, value: {entries: serviceEntries}};
    if (inventory.coverage.services === "collected") {
        sections.defender = evidence({installed: defender !== null, source: "Win32_Service",
            service_state: defender ? defender.state : null, start_mode: defender ? defender.start_mode : null},
            defender !== null);
    }
    sections.local_accounts = {status: inventory.coverage.local_accounts, value: {accounts: accounts}};
    putRegistryEvidence("smb", inventory.configuration.smb);
    putRegistryEvidence("remote_desktop", inventory.configuration.remote_desktop);
    var policy = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\";
    if (parseInt(inventory.release, 10) >= 6) {
        putRegistryEvidence("uac", {enabled: registryFlag(policy + "EnableLUA"),
            secure_desktop: registryFlag(policy + "PromptOnSecureDesktop"),
            prompt: registryNumber(policy + "ConsentPromptBehaviorAdmin")});
    }
    collect("password_policy", collectPasswordPolicy);
    collect("firewall", function () {
        if (parseInt(inventory.release, 10) < 6) {
            var profile = WScript.CreateObject("HNetCfg.FwMgr").LocalPolicy.CurrentProfile;
            return evidence({profiles: [{name: profile.Type === 0 ? "Domain" : "Standard",
                enabled: profile.FirewallEnabled, exceptions_allowed: !profile.ExceptionsNotAllowed}]}, false);
        }
        var firewall = WScript.CreateObject("HNetCfg.FwPolicy2");
        var profiles = [], names = ["Domain", "Private", "Public"];
        for (var index = 0; index < names.length; index++) {
            profiles.push({name: names[index], enabled: firewall.FirewallEnabled(1 << index)});
        }
        return evidence({profiles: profiles}, false);
    });
    collect("hardware", function () {
        var partial = false;
        function bytes(row, name) {
            var value = unsigned(optionalField(row, name), 9007199254740991);
            if (!value) { partial = true; return null; }
            return value;
        }
        var systems = sectionRows("SELECT Manufacturer, Model, TotalPhysicalMemory FROM Win32_ComputerSystem", function (row) {
            return {manufacturer: text(field(row, "Manufacturer"), 200), model: text(field(row, "Model"), 200),
                memory: bytes(row, "TotalPhysicalMemory")};
        });
        if (!systems.length) { throw new Error("No hardware data"); }
        var system = systems[0];
        system.processors = sectionRows("SELECT Name FROM Win32_Processor", function (row) {
            return {name: text(field(row, "Name"), 200)};
        });
        system.disks = sectionRows("SELECT Model, Size FROM Win32_DiskDrive", function (row) {
            return {model: text(field(row, "Model"), 200), size: bytes(row, "Size")};
        });
        system.interfaces = sectionRows("SELECT Description, IPAddress, DHCPEnabled FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled=True", function (row) {
            var raw = optionalField(row, "IPAddress"), addresses = [], dhcp = flagField(row, "DHCPEnabled");
            if (raw === null || typeof raw === "undefined" || dhcp === null) { partial = true; }
            try {
                var list = variantArray(raw);
                for (var j = 0; j < list.length; j++) {
                    if (typeof list[j] === "string") { addresses.push(list[j]); }
                    else { partial = true; }
                }
            } catch (error) { partial = true; }
            return {description: text(field(row, "Description"), 200), addresses: addresses, dhcp: dhcp};
        });
        return evidence(system, partial || !system.processors.length);
    });
    collect("processes", function () {
        var total = 0, rows = [], missing = [], notApplicable = [];
        function processId(row, fieldName) {
            return unsigned(optionalField(row, fieldName), 4294967295);
        }
        query("SELECT Name, ProcessId, ParentProcessId, ExecutablePath FROM Win32_Process", function (row) {
            total++;
            var item;
            try {
                var pid = processId(row, "ProcessId");
                if (pid === null) { return; }
                item = {name: text(field(row, "Name"), 256), pid: pid,
                    parent: processId(row, "ParentProcessId"), path: ""};
            } catch (error) { return; }
            // Отказ в доступе к пути одного процесса не должен скрывать остальные записи.
            try { item.path = text(field(row, "ExecutablePath"), 384); }
            catch (error) { item.path = ""; }
            if (!/\S/.test(item.path)) { item.path = ""; }
            if (item.path) {
                item.path_status = "collected";
            } else if (pid === 0 || pid === 4) {
                item.path_status = "not_applicable";
                notApplicable.push(pid);
            } else {
                item.path_status = "unavailable";
                missing.push(pid);
            }
            rows.push(item);
        });
        return evidence({total: total, entries: rows, enumeration: total === rows.length ? "complete" : "partial",
            missing_executable_path: missing, executable_path_not_applicable: notApplicable},
            total !== rows.length || missing.length > 0);
    });
    collect("tcp", function () {
        var netstat = shell.Exec('"' + filesystem.BuildPath(nativeSystem, "netstat.exe") + '" -ano');
        var output = netstat.StdOut.ReadAll();
        for (var attempt = 0; netstat.Status === 0 && attempt < 10; attempt++) { WScript.Sleep(25); }
        if (netstat.Status !== 1 || netstat.ExitCode !== 0) { throw new Error("netstat failed"); }
        var tcp = [], udp = [], incomplete = {TCP: false, UDP: false}, end;
        var lines = output.split(/\r?\n/);
        for (var index = 0; index < lines.length; index++) {
            var fields = lines[index].replace(/^\s+|\s+$/g, "").split(/\s+/);
            var protocol = fields[0];
            if (protocol !== "TCP" && protocol !== "UDP") { continue; }
            if (fields.length < (protocol === "TCP" ? 5 : 4)) { incomplete[protocol] = true; continue; }
            // Внешняя конечная точка прослушивателя имеет нулевой порт независимо от языка отображения.
            if (protocol === "TCP" && !/:0$/.test(fields[2])) { continue; }
            end = /^(.+):(\d+)$/.exec(fields[1]);
            var port = end ? unsigned(end[2], 65535) : null;
            var pid = unsigned(fields[fields.length - 1], 4294967295);
            if (!port || pid === null) { incomplete[protocol] = true; continue; }
            (protocol === "TCP" ? tcp : udp).push({ip: end[1].replace(/^\[|\]$/g, ""), port: port, pid: pid});
        }
        sections.udp = evidence({entries: udp}, incomplete.UDP);
        return evidence({entries: tcp}, incomplete.TCP);
    });
    return {format: "auditledger-windows-offline/1", platform: "windows", inventory: inventory,
        sections: sections, captured_at: utcNow(), netbios_name: inventory.netbios_name,
        dns_name: inventory.dns_name || null};
}

var snapshot = false, includeFiles = false, outputPath = "";
for (var argument = 0; argument < WScript.Arguments.length; argument++) {
    var option = WScript.Arguments.Item(argument);
    if (option === "--snapshot") { snapshot = true; }
    else if (option === "--files") { includeFiles = true; }
    else if (option === "--output" && argument + 1 < WScript.Arguments.length) {
        outputPath = WScript.Arguments.Item(++argument);
    } else {
        WScript.StdErr.WriteLine("Expected --snapshot, --files or --output followed by a destination.");
        WScript.Quit(3);
    }
}
if (includeFiles) {
    inventory.software_coverage.files = readLocalFiles();
}
var serialized = json(snapshot ? offlineSnapshot() : inventory);
if (outputPath) {
    var destination = WScript.CreateObject("Scripting.FileSystemObject");
    var pending = outputPath + "." + destination.GetTempName();
    var outputFile = destination.CreateTextFile(pending, false, false);
    // После успешного CreateTextFile удаляем при ошибке только свой временный файл.
    try {
        try { outputFile.Write(serialized); }
        finally { outputFile.Close(); }
        destination.MoveFile(pending, outputPath);
    } catch (writeError) {
        try { destination.DeleteFile(pending); }
        catch (cleanupError) { WScript.StdErr.WriteLine("Could not remove the temporary inventory file."); }
        throw writeError;
    }
} else {
    WScript.Echo(serialized);
}
