/**
 * LEGION-UI — main-process defense helpers.
 *
 * Keeps the data armor outside the renderer so ACLs are restored even when the
 * window is gone, installs High priority and a detached watchdog that restarts
 * the station after a kill and records the processes around the disappearance.
 */

const fs = require("fs");
const path = require("path");
const {execFile, execFileSync, spawn} = require("child_process");

let app = null;
let signale = console;
let ipc = null;
let userData = "";
let legionDir = "";
let stateFile = "";
let watchdogScript = "";
let watchdogLog = "";
let watchdogStop = "";
let watchdogProcess = null;
let applied = [];      // [{path, type}]
let armorEnabled = false;

function log(...args) {
    try { signale.info("[LEGION]", ...args); } catch (e) {}
}

function run(file, args, timeout) {
    return new Promise(resolve => {
        execFile(file, args, {windowsHide: true, timeout: timeout || 30000, maxBuffer: 8 * 1024 * 1024, encoding: "utf8"}, (err, stdout, stderr) => {
            resolve({ok: !err, stdout: String(stdout || ""), stderr: String(stderr || (err && err.message) || "")});
        });
    });
}

function isWindows() {
    return process.platform === "win32";
}

function armorTargets() {
    const env = process.env;
    const home = env.USERPROFILE || "";
    const list = [
        {path: path.join(env.LOCALAPPDATA || "", "Google", "Chrome", "User Data"), type: "folder"},
        {path: path.join(env.LOCALAPPDATA || "", "Microsoft", "Edge", "User Data"), type: "folder"},
        {path: path.join(env.LOCALAPPDATA || "", "Yandex", "YandexBrowser", "User Data"), type: "folder"},
        {path: path.join(env.APPDATA || "", "Telegram Desktop", "tdata"), type: "folder"},
        {path: path.join(env.APPDATA || "", "discord", "Local Storage"), type: "folder"},
        {path: path.join(env.APPDATA || "", "discordptb", "Local Storage"), type: "folder"},
        {path: path.join(env.APPDATA || "", "discordcanary", "Local Storage"), type: "folder"},
        {path: path.join(env.APPDATA || "", "Electrum", "wallets"), type: "folder"},
        {path: path.join(env.APPDATA || "", "Exodus", "exodus.wallet"), type: "folder-or-file"},
        {path: path.join(env.APPDATA || "", "Bitcoin", "wallets"), type: "folder"},
        {path: path.join(env.APPDATA || "", "Ethereum", "keystore"), type: "folder"},
        {path: path.join(env.APPDATA || "", "Litecoin", "wallets"), type: "folder"},
        {path: path.join(env.APPDATA || "", "Monero", "wallets"), type: "folder"},
        {path: path.join(env.APPDATA || "", "Zcash", "wallets"), type: "folder"},
        {path: path.join(env.LOCALAPPDATA || "", "Coinomi", "Coinomi", "wallets"), type: "folder"},
        {path: path.join(env.APPDATA || "", "Binance", "wallets"), type: "folder"}
    ];
    const seen = new Set();
    return list.filter(x => {
        if (!x.path || !path.isAbsolute(x.path)) return false;
        const key = x.path.toLowerCase();
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
    });
}

function loadState() {
    try {
        const j = JSON.parse(fs.readFileSync(stateFile, "utf8"));
        applied = Array.isArray(j.applied) ? j.applied : [];
        armorEnabled = !!j.enabled;
    } catch (e) {
        applied = [];
        armorEnabled = false;
    }
}

function saveState() {
    try {
        fs.mkdirSync(legionDir, {recursive: true});
        fs.writeFileSync(stateFile, JSON.stringify({
            enabled: armorEnabled,
            applied,
            updatedAt: new Date().toISOString()
        }, null, 4));
    } catch (e) {
        log("cannot save armor state:", e.message);
    }
}

async function denyAcl(entry) {
    const target = entry.path;
    let st;
    try { st = fs.statSync(target); } catch (e) { return {ok: false, missing: true, path: target}; }
    const dir = st.isDirectory();
    const args = dir
        ? ["/deny", "*S-1-1-0:(OI)(CI)(RX,W,D)", "/C", target]
        : ["/deny", "*S-1-1-0:(R,W,D)", target];
    const r = await run("icacls", args, 40000);
    return {ok: r.ok, path: target, type: dir ? "folder" : "file", error: r.ok ? null : (r.stderr || "icacls failed")};
}

async function restoreEntry(entry) {
    const target = entry.path;
    let dir = entry.type === "folder";
    try { dir = fs.statSync(target).isDirectory(); } catch (e) {}
    const args = dir ? ["/remove:d", "*S-1-1-0", "/T", "/C", target] : ["/remove:d", "*S-1-1-0", target];
    const r = await run("icacls", args, 60000);
    return {ok: r.ok, path: target, error: r.ok ? null : (r.stderr || "icacls failed")};
}

async function applyArmor() {
    if (!isWindows()) {
        return {enabled: false, locked: [], errors: ["Броня данных доступна только в Windows."]};
    }
    if (armorEnabled && applied.length) {
        return {enabled: true, locked: applied.map(x => x.path), errors: []};
    }
    const locked = [];
    const errors = [];
    const targets = armorTargets();
    for (const entry of targets) {
        if (!fs.existsSync(entry.path)) continue;
        const r = await denyAcl(entry);
        if (r.ok) {
            if (!applied.some(x => x.path.toLowerCase() === entry.path.toLowerCase())) {
                applied.push({path: entry.path, type: r.type});
            }
            locked.push(entry.path);
        } else if (!r.missing) {
            errors.push(entry.path + ": " + (r.error || "ошибка icacls"));
        }
    }
    armorEnabled = locked.length > 0;
    saveState();
    log("armor enabled:", locked.length, "targets,", errors.length, "errors");
    return {enabled: armorEnabled, locked, errors};
}

async function restoreArmor() {
    if (!isWindows()) {
        armorEnabled = false;
        applied = [];
        saveState();
        return {enabled: false, locked: [], errors: []};
    }
    const errors = [];
    const restored = [];
    for (const entry of applied.slice()) {
        const r = await restoreEntry(entry);
        if (r.ok || !fs.existsSync(entry.path)) restored.push(r.path);
        else errors.push(r.path + ": " + (r.error || "ошибка icacls"));
    }
    applied = [];
    armorEnabled = false;
    saveState();
    log("armor restored:", restored.length, "targets,", errors.length, "errors");
    return {enabled: false, locked: restored, errors};
}

function restoreArmorSync() {
    if (!isWindows()) {
        armorEnabled = false;
        applied = [];
        return;
    }
    for (const entry of applied.slice()) {
        try {
            let dir = entry.type === "folder";
            try { dir = fs.statSync(entry.path).isDirectory(); } catch (e) {}
            const args = dir ? ["/remove:d", "*S-1-1-0", "/T", "/C", entry.path] : ["/remove:d", "*S-1-1-0", entry.path];
            execFileSync("icacls", args, {windowsHide: true, timeout: 30000, stdio: "ignore"});
            log("restored ACL synchronously:", entry.path);
        } catch (e) {
            log("failed to restore ACL:", entry.path, e.message);
        }
    }
    applied = [];
    armorEnabled = false;
    try { saveState(); } catch (e) {}
}

function setHighPriority() {
    if (!isWindows()) return;
    const pid = process.pid;
    run("wmic", ["process", "where", "processid=" + pid, "CALL", "setpriority", "High Priority"], 15000).then(r => {
        if (r.ok) {
            log("priority set to High for PID", pid);
        } else {
            run("powershell.exe", ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
                "$p=Get-Process -Id " + pid + " -ErrorAction SilentlyContinue; if($p){$p.PriorityClass='High'}"], 15000).then(r2 => {
                log(r2.ok ? "priority set via PowerShell" : "priority change failed");
            });
        }
    });
}

function psQuote(s) {
    return "'" + String(s).replace(/'/g, "''") + "'";
}

function installWatchdog() {
    if (!isWindows()) return;
    try {
        fs.mkdirSync(legionDir, {recursive: true});
        const appPath = app.getAppPath();
        const restartCmd = "Start-Process -FilePath " + psQuote(process.execPath) +
            (process.defaultApp ? (" -ArgumentList " + psQuote(appPath)) : "");
        const script = [
            "# LEGION-UI watchdog — перезапускает станцию, если её убили.",
            "$ErrorActionPreference='SilentlyContinue'",
            "$parentPid=" + process.pid,
            "$log=" + psQuote(watchdogLog),
            "$stop=" + psQuote(watchdogStop),
            "if((Test-Path -LiteralPath $log) -and ((Get-Item -LiteralPath $log).Length -gt 1048576)){ Remove-Item -LiteralPath $log -Force }",
            "function Write-Log($text){ Add-Content -LiteralPath $log -Value ((Get-Date).ToString('yyyy-MM-dd HH:mm:ss') + ' | ' + $text) -Encoding UTF8 }",
            "Write-Log 'Watchdog armed for PID " + process.pid + ".'",
            "while($true){",
            "  Start-Sleep -Seconds 2",
            "  if(Test-Path -LiteralPath $stop){ Write-Log 'Stop flag detected, watchdog exiting.'; break }",
            "  $p=Get-Process -Id $parentPid -ErrorAction SilentlyContinue",
            "  if($p){ continue }",
            "  Write-Log 'STATION DISAPPEARED. Collecting culprit data...'",
            "  $recent=Get-CimInstance Win32_Process | Sort-Object CreationDate -Descending | Select-Object -First 25 ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine,CreationDate",
            "  $recent | ForEach-Object { Write-Log ('PROC ' + $_.ProcessId + ' <- ' + $_.ParentProcessId + ' ' + $_.Name + ' | ' + $_.ExecutablePath + ' | ' + $_.CommandLine) }",
            "  $ev=Get-WinEvent -FilterHashtable @{LogName='Security';Id=4688;StartTime=(Get-Date).AddMinutes(-3)} -MaxEvents 40 -ErrorAction SilentlyContinue",
            "  foreach($e in $ev){ Write-Log ('EVENT4688 ' + ($e.Message -replace \"`r`n\",' ')) }",
            "  $sysmon=Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 30 -ErrorAction SilentlyContinue | Where-Object { $_.Id -in 1,5 }",
            "  foreach($e in $sysmon){ Write-Log ('SYSMON ' + ($e.Message -replace \"`r`n\",' ')) }",
            "  Start-Sleep -Seconds 2",
            "  " + restartCmd,
            "  Write-Log 'Restart requested.'",
            "  break",
            "}"
        ].join("\r\n");
        fs.writeFileSync(watchdogScript, "\uFEFF" + script, "utf8");
        try { fs.unlinkSync(watchdogStop); } catch (e) {}
        watchdogProcess = spawn("powershell.exe", ["-NoLogo", "-NoProfile", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass", "-File", watchdogScript], {
            detached: true,
            stdio: "ignore",
            windowsHide: true
        });
        watchdogProcess.unref();
        log("watchdog armed, log:", watchdogLog);
    } catch (e) {
        log("watchdog failed:", e.message);
    }
}

function stopWatchdog() {
    try { fs.writeFileSync(watchdogStop, "stop", "utf8"); } catch (e) {}
    try { if (watchdogProcess) watchdogProcess.kill(); } catch (e) {}
    watchdogProcess = null;
}

function init(options) {
    app = options.app;
    signale = options.signale || console;
    ipc = options.ipc;
    userData = app.getPath("userData");
    legionDir = path.join(userData, "legion");
    stateFile = path.join(legionDir, "armor_state.json");
    watchdogScript = path.join(legionDir, "legion_watchdog.ps1");
    watchdogLog = path.join(legionDir, "watchdog.log");
    watchdogStop = path.join(legionDir, "watchdog.stop");
    try { fs.mkdirSync(legionDir, {recursive: true}); } catch (e) {}

    // A previous crash may have left ACLs behind. Restore them before anything
    // else so the user's browsers and wallets are not locked out.
    loadState();
    if (applied.length) {
        log("found stale armor state, restoring", applied.length, "entries");
        restoreArmorSync();
    }
    armorEnabled = false;

    ipc.handle("legion-armor-state", async () => ({enabled: armorEnabled, locked: applied.map(x => x.path)}));
    ipc.handle("legion-armor-set", async (e, enabled) => {
        if (enabled) return await applyArmor();
        return await restoreArmor();
    });

    app.whenReady().then(() => {
        setHighPriority();
        installWatchdog();
    });
}

module.exports = {
    init,
    restoreArmor,
    restoreArmorSync,
    stopWatchdog,
    armorTargets
};
