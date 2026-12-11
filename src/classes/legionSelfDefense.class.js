/**
 * LEGION-UI — self-defense layer (renderer side).
 *
 * Data armor is toggled through the main process (see _legion_defense.js) so
 * ACLs are restored even when the window dies. File/folder locks, firewall
 * rules, IFEO bans and honeypots are managed here because they are per-target.
 */
var LegionBuffer = (typeof Buffer !== "undefined") ? Buffer : require("buffer").Buffer;

class LegionSelfDefense {
    constructor(core) {
        this.core = core;
        this.fs = require("fs");
        this.path = require("path");
        this.os = require("os");
        this.childProcess = require("child_process");
        this.targetsFile = this.path.join(core.legionDir, "blocked_targets.json");
        this.targets = { locks: [], bans: [], firewall: [], remote: [] };
        this._honeypots = [];
        this._watchers = [];
        this._baitWriting = false;
        this._baitTimers = new Map();
        this._loadTargets();
    }

    async init() {
        this._createHoneypots();
        this._startHoneypotWatchers();
    }

    /* ============================================================
     * Data armor
     * ============================================================ */

    async toggleArmor() {
        return this.setArmor(!this.core.armorEnabled);
    }

    async setArmor(enabled) {
        if (enabled && !this.core.isAdmin) {
            const message = "Для «Брони данных» нужны права Администратора. Перезапустите LEGION-UI от имени Администратора.";
            this.core.notify({ title: "БРОНЯ ДАННЫХ", message, critical: true, persistent: true });
            return { ok: false, message };
        }

        try {
            const r = await this.core.ipc.invoke("legion-armor-set", !!enabled);
            this.core.armorEnabled = !!(r && r.enabled);
            this.core._renderArmor();

            const locked = (r && r.locked) || [];
            const errors = (r && r.errors) || [];
            const summary = enabled
                ? ("Броня включена. Закрыто каталогов: " + locked.length + (errors.length ? "; ошибок: " + errors.length : ""))
                : "Броня выключена, исходные права восстановлены.";

            this.core.termLog("ДАННЫЕ / БРОНЯ", [summary].concat(locked.slice(0, 8), errors.slice(0, 5)));
            this.core.notify({
                title: "БРОНЯ ДАННЫХ: " + (enabled ? "ВКЛ" : "ВЫКЛ"),
                message: summary,
                critical: false
            });
            if (window.audioManager) window.audioManager.granted.play();
            return { ok: !errors.length, message: summary, locked, errors };
        } catch (e) {
            const message = "Не удалось переключить броню: " + (e && e.message ? e.message : e);
            this.core.notify({ title: "БРОНЯ ДАННЫХ", message, critical: true, persistent: true });
            return { ok: false, message };
        }
    }

    /* ============================================================
     * Honeypots
     * ============================================================ */

    _baitContents() {
        return {
            "passwords_2026.txt": [
                "chrome_login | user@example.com | P@ssw0rd!2026",
                "edge_login   | admin@corp.local  | Qwerty_2025!",
                "vpn          | vpn-user         | Legion#Demo2026",
                "bank         | client           | Sber_2024$test"
            ].join("\r\n"),
            "seed_phrase.txt": "abandon ability able about above absent absorb abstract absurd abuse access accident",
            "wallet.dat": LegionBuffer.concat([
                LegionBuffer.from("00000000", "hex"),
                LegionBuffer.from("LEGION-UI DECEPTION WALLET - NOT A REAL WALLET", "utf8"),
                LegionBuffer.alloc(512, 0x11)
            ]),
            "Telegram tdata.txt": "dc1: 149.154.175.53:443\r\nauth_key: DECOY-LEGION-BAIT-DO-NOT-USE"
        };
    }

    _createHoneypots() {
        if (!this.core.isWindows) return;
        const dirs = [];
        if (process.env.TEMP) dirs.push(this.path.join(process.env.TEMP, ".legion_bait"));
        if (process.env.USERPROFILE) dirs.push(this.path.join(process.env.USERPROFILE, "Documents", ".legion_bait"));

        dirs.forEach(dir => {
            try {
                this.fs.mkdirSync(dir, { recursive: true });
                const files = this._baitContents();
                Object.keys(files).forEach(name => {
                    const fp = this.path.join(dir, name);
                    if (!this.fs.existsSync(fp)) this.fs.writeFileSync(fp, files[name]);
                    try { this.fs.utimesSync(fp, new Date(), new Date()); } catch (e) {}
                });
                try {
                    this.childProcess.execFile("attrib", ["+h", "+s", dir, this.path.join(dir, "*")], { windowsHide: true }, () => {});
                } catch (e) {}
                this._honeypots.push(dir);
            } catch (e) {
                console.warn("LEGION honeypot:", e);
            }
        });
    }

    _startHoneypotWatchers() {
        if (!this.core.isWindows) return;
        this._honeypots.forEach(dir => {
            try {
                const watcher = this.fs.watch(dir, { persistent: true }, (event, filename) => {
                    if (this._baitWriting || !filename) return;
                    this._onBaitTouched(this.path.join(dir, filename), "изменение");
                });
                watcher.on("error", () => {});
                this._watchers.push(watcher);
            } catch (e) {}

            const files = ["passwords_2026.txt", "seed_phrase.txt", "wallet.dat", "Telegram tdata.txt"];
            const state = new Map();
            files.forEach(name => {
                const fp = this.path.join(dir, name);
                try { state.set(fp, this.fs.statSync(fp).atimeMs); } catch (e) {}
            });
            setInterval(() => {
                if (this._baitWriting) return;
                files.forEach(name => {
                    const fp = this.path.join(dir, name);
                    try {
                        const at = this.fs.statSync(fp).atimeMs;
                        if (state.has(fp) && at - state.get(fp) > 300) {
                            state.set(fp, at);
                            this._onBaitTouched(fp, "чтение");
                        } else if (!state.has(fp)) {
                            state.set(fp, at);
                        }
                    } catch (e) {}
                });
            }, 2500);
        });
    }

    _onBaitTouched(file, action) {
        if (this._baitTimers.has(file)) return;
        this._baitTimers.set(file, setTimeout(() => this._baitTimers.delete(file), 4000));

        this.core.termLog("ЛОВУШКА СРАБОТАЛА", [file, "действие: " + action]);
        this._identifyOwner(file).then(pid => {
            if (pid) {
                this._suspect(pid, file, action);
            } else {
                this.core.criticalAlert(
                    "ЛОВУШКА СРАБОТАЛА",
                    "Файл-приманка " + file + " был затронут (" + action + "), но Windows не отдала PID владельца дескриптора. Проверьте файл и процессы вручную.",
                    { name: "не определён", pid: "—", path: file },
                    [
                        { label: "ПРОВЕРИТЬ ФАЙЛ", fn: () => this.core.openAnalyzer(file) },
                        { label: "ОТКРЫТЬ РАДАР", fn: () => this.core.switchView("analyzer") }
                    ]
                );
            }
        }).catch(() => {});
    }

    async _identifyOwner(file) {
        // Sysinternals handle.exe is the most reliable userland way to map a
        // file handle back to a PID. It is used when present.
        const names = ["handle64.exe", "handle.exe"];
        for (let i = 0; i < names.length; i++) {
            try {
                const where = await this.core.execFileP("where", [names[i]], 4000);
                const exe = where.split(/\r?\n/)[0].trim();
                if (!exe) continue;
                const out = await this.core.execFileP(exe, ["-accepteula", "-nobanner", "-n", file], 8000);
                const pids = [];
                const re = /pid:\s*(\d+)/gi;
                let m;
                while ((m = re.exec(out))) pids.push(Number(m[1]));
                const candidate = pids.find(pid => pid && pid !== process.pid);
                if (candidate) return candidate;
            } catch (e) {}
        }

        // WMI fallback: a process whose command line / executable references
        // the bait file. This catches stealers that open a known path directly.
        try {
            const data = await this.core.psJson(
                "@(Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*" + this.path.basename(file).replace(/'/g, "''") + "*' -or $_.ExecutablePath -like '*" + this.path.basename(file).replace(/'/g, "''") + "*' } | Select-Object -ExpandProperty ProcessId) | ConvertTo-Json -Compress",
                10000
            );
            const arr = Array.isArray(data) ? data : (data ? [data] : []);
            const candidate = arr.find(pid => pid && pid !== process.pid);
            if (candidate) return Number(candidate);
        } catch (e) {}

        // Fallback: object-access auditing (event 4663), if the user already
        // enabled File System auditing. We never turn auditing on silently.
        try {
            const scope = this.path.basename(file);
            const data = await this.core.psJson(
                "$ErrorActionPreference='SilentlyContinue';" +
                "$e=Get-WinEvent -FilterHashtable @{LogName='Security';Id=4663;StartTime=(Get-Date).AddMinutes(-3)} -MaxEvents 400;" +
                "$r=@(); foreach($x in $e){ if($x.Message -like '*" + scope.replace(/'/g, "''") + "*'){ $p=($x.Properties | Where-Object {$_.Value -match '^\\d+$'}) | Select-Object -First 1; if($p){ $r += [int]$p.Value } } };" +
                "$r | Select-Object -Unique | ConvertTo-Json -Compress", 12000
            );
            const arr = Array.isArray(data) ? data : (data ? [data] : []);
            const candidate = arr.find(pid => pid && pid !== process.pid);
            return candidate || null;
        } catch (e) {
            return null;
        }
    }

    async _suspect(pid, file, action) {
        let info = { pid, name: "PID " + pid, path: file };
        try {
            const data = await this.core.psJson("Get-CimInstance Win32_Process -Filter \"ProcessId=" + Number(pid) + "\" | Select-Object ProcessId,Name,ExecutablePath | ConvertTo-Json -Compress", 8000);
            if (data) {
                info.name = data.Name || info.name;
                info.path = data.ExecutablePath || file;
            }
        } catch (e) {}

        this.core.criticalAlert(
            "ЛОВУШКА: КРАЖА / ШИФРОВАНИЕ",
            "Обнаружено " + action + " файла-приманки. Процесс " + info.name + " (PID " + pid + ") был остановлен, его сетевой доступ заблокирован.",
            info,
            [
                { label: "ПРОВЕРИТЬ ФАЙЛ", fn: () => this.core.openAnalyzer(info.path) },
                { label: "ОТКРЫТЬ РАДАР", fn: () => this.core.switchView("analyzer") }
            ]
        );

        await this.killProcess(pid, true);
        if (info.path && this.core.isWindows) {
            await this.firewallBlockFile(info.path, true);
        }
    }

    /* ============================================================
     * Process control
     * ============================================================ */

    async killProcess(pid, silent) {
        pid = Number(pid);
        if (!pid || pid === process.pid) return { ok: false, message: "некорректный PID" };
        try {
            await this.core.execFileP("taskkill", ["/PID", String(pid), "/F", "/T"], 10000);
            const msg = "Процесс PID " + pid + " убит.";
            this.core.termLog("TASKKILL /PID " + pid + " /F /T", msg);
            if (!silent) this.core.notify({ title: "ПРОЦЕСС ОСТАНОВЛЕН", message: msg });
            return { ok: true, message: msg };
        } catch (e) {
            const msg = "Не удалось убить PID " + pid + ": " + e.message;
            this.core.termLog("TASKKILL /PID " + pid, msg);
            if (!silent) this.core.notify({ title: "ОШИБКА ОСТАНОВКИ", message: msg, critical: true });
            return { ok: false, message: msg };
        }
    }

    _nativeProcessScript(pid, mode) {
        const targetPid = Number(pid);
        return [
            "$ErrorActionPreference='Stop'",
            "$code = @'",
            "using System;",
            "using System.Runtime.InteropServices;",
            "public static class LegionNative {",
            '  [DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr h);',
            '  [DllImport("ntdll.dll")] public static extern int NtResumeProcess(IntPtr h);',
            '  [DllImport("kernel32.dll")] public static extern IntPtr OpenProcess(uint a, bool b, int pid);',
            '  [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);',
            "}",
            "'@",
            "Add-Type -TypeDefinition $code",
            "$h=[LegionNative]::OpenProcess(0x1F0FFF,$false," + targetPid + ")",
            "if($h -eq [IntPtr]::Zero){ throw 'OpenProcess failed' }",
            (mode === "resume" ? "[LegionNative]::NtResumeProcess($h)" : "[LegionNative]::NtSuspendProcess($h)") + " | Out-Null",
            "[LegionNative]::CloseHandle($h) | Out-Null",
            "Write-Output 'OK'"
        ].join("\r\n");
    }

    async freezeProcess(pid, silent) {
        pid = Number(pid);
        if (!pid || pid === process.pid) return { ok: false, message: "некорректный PID" };
        try {
            await this.core.ps(this._nativeProcessScript(pid, "suspend"), 20000);
            const msg = "Потоки процесса PID " + pid + " заморожены (NtSuspendProcess).";
            this.core.termLog("NTDLL NtSuspendProcess PID " + pid, msg);
            if (!silent) this.core.notify({ title: "ПОТОКИ ЗАМОРОЖЕНЫ", message: msg });
            return { ok: true, message: msg };
        } catch (e) {
            const msg = "Не удалось заморозить PID " + pid + ": " + e.message;
            this.core.termLog("SUSPEND PID " + pid, msg);
            if (!silent) this.core.notify({ title: "ОШИБКА ЗАМОРОЗКИ", message: msg, critical: true });
            return { ok: false, message: msg };
        }
    }

    async resumeProcess(pid) {
        pid = Number(pid);
        try {
            await this.core.ps(this._nativeProcessScript(pid, "resume"), 20000);
            const msg = "Потоки PID " + pid + " разморожены.";
            this.core.termLog("NTDLL NtResumeProcess PID " + pid, msg);
            this.core.notify({ title: "ПОТОКИ РАЗМОРОЖЕНЫ", message: msg });
            return { ok: true, message: msg };
        } catch (e) {
            return { ok: false, message: "Ошибка разморозки: " + e.message };
        }
    }

    async fileOfProcess(pid) {
        try {
            const d = await this.core.psJson("Get-CimInstance Win32_Process -Filter \"ProcessId=" + Number(pid) + "\" | Select-Object ProcessId,Name,ExecutablePath,CommandLine | ConvertTo-Json -Compress", 8000);
            return d || null;
        } catch (e) { return null; }
    }

    /* ============================================================
     * Filesystem locks / firewall / IFEO
     * ============================================================ */

    _loadTargets() {
        try {
            const data = JSON.parse(this.fs.readFileSync(this.targetsFile, "utf8"));
            this.targets = Object.assign({ locks: [], bans: [], firewall: [], remote: [] }, data);
            this.targets.locks = this.targets.locks || [];
            this.targets.bans = this.targets.bans || [];
            this.targets.firewall = this.targets.firewall || [];
            this.targets.remote = this.targets.remote || [];
        } catch (e) {}
    }

    _saveTargets() {
        try {
            this.fs.mkdirSync(this.path.dirname(this.targetsFile), { recursive: true });
            this.fs.writeFileSync(this.targetsFile, JSON.stringify(this.targets, null, 4));
        } catch (e) {}
    }

    _protectedPath(target, isDirectory) {
        if (!this.core.isWindows) return "Системные блокировки доступны только в Windows.";
        const p = this.path.resolve(target);
        const root = this.path.parse(p).root;
        const winDir = (process.env.WINDIR || "C:\\Windows").toLowerCase();
        const pf = (process.env.ProgramFiles || "C:\\Program Files").toLowerCase();
        const pf86 = (process.env["ProgramFiles(x86)"] || "C:\\Program Files (x86)").toLowerCase();
        const home = (process.env.USERPROFILE || "").toLowerCase();
        const lower = p.toLowerCase();

        if (p === root) return "Нельзя замораживать корень диска.";
        if (lower === winDir || lower.startsWith(winDir + "\\")) return "Нельзя замораживать системный каталог Windows.";
        if (lower === pf || lower.startsWith(pf + "\\") || lower === pf86 || lower.startsWith(pf86 + "\\")) {
            return "Нельзя замораживать Program Files.";
        }
        const userRoots = ["Desktop", "Downloads", "Documents"].map(d => this.path.join(process.env.USERPROFILE || "", d).toLowerCase());
        if (userRoots.includes(lower)) return "Нельзя замораживать корневые папки Рабочего стола / Загрузок / Документов.";
        if (home && lower === home) return "Нельзя замораживать профиль пользователя.";
        if (isDirectory && lower === this.core.userData.toLowerCase()) return "Нельзя замораживать каталог самой станции.";
        return null;
    }

    async lockPath(target, silent) {
        const p = this.path.resolve(target);
        if (!this.fs.existsSync(p)) return { ok: false, message: "Путь не найден: " + p };
        let st;
        try { st = this.fs.statSync(p); } catch (e) { return { ok: false, message: e.message }; }
        const dir = st.isDirectory();
        const blocked = this._protectedPath(p, dir);
        if (blocked) return { ok: false, message: blocked };

        const args = dir
            ? ["/deny", "*S-1-1-0:(OI)(CI)(W,D)", "/C", p]
            : ["/deny", "*S-1-1-0:(W,D)", p];

        try {
            const cmd = "icacls \"" + p + "\" /deny *S-1-1-0:" + (dir ? "(OI)(CI)(W,D)" : "(W,D)");
            await this.core.execFileP("icacls", args, 30000);
            if (!this.targets.locks.some(x => x.path.toLowerCase() === p.toLowerCase())) {
                this.targets.locks.push({ path: p, type: dir ? "folder" : "file", at: new Date().toISOString() });
                this._saveTargets();
            }
            this.core.termLog(cmd, "Запись/изменение/удаление запрещены.");
            if (!silent) this.core.notify({ title: "ФАЙЛ ЗАМОРОЖЕН", message: cmd });
            return { ok: true, message: "Заморожено: " + p };
        } catch (e) {
            return { ok: false, message: "icacls: " + e.message };
        }
    }

    async unlockPath(target) {
        const p = this.path.resolve(target);
        let dir = true;
        try { dir = this.fs.statSync(p).isDirectory(); } catch (e) {}
        const args = dir ? ["/remove:d", "*S-1-1-0", "/T", "/C", p] : ["/remove:d", "*S-1-1-0", p];
        try {
            const cmd = "icacls \"" + p + "\" /remove:d *S-1-1-0" + (dir ? " /T" : "");
            await this.core.execFileP("icacls", args, 30000);
            this.targets.locks = this.targets.locks.filter(x => x.path.toLowerCase() !== p.toLowerCase());
            this._saveTargets();
            this.core.termLog(cmd, "Права восстановлены.");
            return { ok: true, message: "Разблокировано: " + p };
        } catch (e) {
            return { ok: false, message: "icacls: " + e.message };
        }
    }

    async firewallBlockFile(target, silent) {
        const p = this.path.resolve(target);
        const base = this.path.basename(p).replace(/[^\w.\-]/g, "_");
        const rules = [
            { name: "LEGION-UI OUT " + base, dir: "out" },
            { name: "LEGION-UI IN " + base, dir: "in" }
        ];
        const results = [];
        for (const rule of rules) {
            try {
                await this.core.execFileP("netsh", [
                    "advfirewall", "firewall", "add", "rule",
                    "name=" + rule.name, "dir=" + rule.dir, "action=block",
                    "program=" + p, "enable=yes", "profile=any"
                ], 20000);
                this.targets.firewall.push({ rule: rule.name, target: p, at: new Date().toISOString() });
                results.push(rule.name);
            } catch (e) {
                results.push(rule.name + ": " + e.message);
            }
        }
        this._saveTargets();
        this.core.termLog("netsh advfirewall: " + p, results.join("\n"));
        if (!silent) this.core.notify({ title: "СЕТЬ ПЕРЕКРЫТА", message: p });
        return { ok: results.some(r => !r.includes(":")), message: results.join("; ") };
    }

    async firewallBlockRemote(target, silent) {
        let ip = String(target || "").trim();
        if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) {
            try {
                const dns = require("dns").promises;
                ip = (await dns.lookup(ip)).address;
            } catch (e) {
                return { ok: false, message: "Не удалось определить IP: " + target };
            }
        }
        const rule = "LEGION-UI REMOTE " + ip;
        try {
            await this.core.execFileP("netsh", [
                "advfirewall", "firewall", "add", "rule",
                "name=" + rule, "dir=out", "action=block",
                "remoteip=" + ip, "enable=yes", "profile=any"
            ], 20000);
            this.targets.remote.push({ rule, target: ip, at: new Date().toISOString() });
            this._saveTargets();
            this.core.termLog("netsh advfirewall remoteip=" + ip, "Исходящие соединения заблокированы.");
            if (!silent) this.core.notify({ title: "C2 ОТРЕЗАН", message: ip + " заблокирован в брандмауэре." });
            return { ok: true, message: "Заблокирован IP " + ip };
        } catch (e) {
            return { ok: false, message: "netsh: " + e.message };
        }
    }

    async _removeFirewallRule(name) {
        try {
            await this.core.execFileP("netsh", ["advfirewall", "firewall", "delete", "rule", "name=" + name], 15000);
            return true;
        } catch (e) { return false; }
    }

    async banName(target) {
        const name = this.path.basename(String(target || "").trim());
        if (!/^[\w .()\-]+\.(exe|com|bat|cmd|scr|ps1|vbs|js)$/i.test(name)) {
            return { ok: false, message: "Ожидается имя исполняемого файла, например virus.exe" };
        }
        if (!this.core.isWindows) return { ok: false, message: "IFEO доступен только в Windows." };
        if (!this.core.isAdmin) return { ok: false, message: "Нужны права Администратора." };

        const key = "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\" + name;
        const cmd = 'reg add "' + key + '" /v Debugger /t REG_SZ /d "%SystemRoot%\\System32\\systray.exe" /f';
        try {
            await this.core.execFileP("reg", ["add", key, "/v", "Debugger", "/t", "REG_SZ", "/d", "%SystemRoot%\\System32\\systray.exe", "/f"], 15000);
            if (!this.targets.bans.some(x => x.name.toLowerCase() === name.toLowerCase())) {
                this.targets.bans.push({ name, at: new Date().toISOString() });
                this._saveTargets();
            }
            this.core.termLog(cmd, "Запуск " + name + " забанен через IFEO.");
            this.core.notify({ title: "IFEO-БАН", message: "Запуск " + name + " заблокирован." });
            return { ok: true, message: "Забанен: " + name };
        } catch (e) {
            return { ok: false, message: "reg: " + e.message };
        }
    }

    async unbanName(name) {
        const key = "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\" + name;
        try {
            await this.core.execFileP("reg", ["delete", key, "/f"], 15000);
        } catch (e) {}
        this.targets.bans = this.targets.bans.filter(x => x.name.toLowerCase() !== String(name).toLowerCase());
        this._saveTargets();
        this.core.termLog("reg delete \"" + key + "\" /f", "IFEO-бан снят.");
        return { ok: true, message: "IFEO-бан снят: " + name };
    }

    async lockTarget(target) {
        const r = await this.lockPath(target, true);
        const f = await this.firewallBlockFile(target, true);
        this.core.notify({
            title: "ЦЕЛЬ ЗАБЛОКИРОВАНА",
            message: (r.message || "") + " · " + (f.message || ""),
            critical: false
        });
        return { ok: r.ok || f.ok, message: (r.message || "") + "; " + (f.message || "") };
    }

    async unlockTarget(target) {
        const t = String(target || "").trim();
        const base = this.path.basename(t);
        const messages = [];

        const matchingLocks = this.targets.locks.filter(x =>
            x.path.toLowerCase() === this.path.resolve(t).toLowerCase() ||
            this.path.basename(x.path).toLowerCase() === base.toLowerCase()
        );
        for (const l of matchingLocks) {
            const r = await this.unlockPath(l.path);
            messages.push(r.message);
        }

        const matchingFirewall = this.targets.firewall.filter(x =>
            this.path.basename(x.target).toLowerCase() === base.toLowerCase() ||
            x.target.toLowerCase() === this.path.resolve(t).toLowerCase()
        );
        for (const f of matchingFirewall) {
            await this._removeFirewallRule(f.rule);
            messages.push("Снято правило " + f.rule);
        }
        this.targets.firewall = this.targets.firewall.filter(x => !matchingFirewall.includes(x));

        const matchingRemote = this.targets.remote.filter(x => x.target === t);
        for (const f of matchingRemote) {
            await this._removeFirewallRule(f.rule);
            messages.push("Снята блокировка IP " + f.target);
        }
        this.targets.remote = this.targets.remote.filter(x => !matchingRemote.includes(x));

        const matchingBans = this.targets.bans.filter(x => x.name.toLowerCase() === base.toLowerCase());
        for (const b of matchingBans) {
            await this.unbanName(b.name);
            messages.push("Снят IFEO-бан " + b.name);
        }

        this._saveTargets();
        if (!messages.length) messages.push("Активных блокировок для " + t + " не найдено.");
        this.core.termLog("EDEX-UNLOCK " + t, messages.join("\n"));
        return { ok: true, message: messages.join(" · ") };
    }

    async blockVssDeletion() {
        const results = [];
        for (const name of ["vssadmin.exe", "wbadmin.exe"]) {
            const r = await this.banName(name);
            results.push(r.message || (r.ok ? "готово" : "не удалось"));
        }
        return { ok: results.every(r => r.ok), message: results.join(" · ") };
    }

    async deleteRegistryValue(key, value) {
        if (!/^HK(LM|CU)\\/i.test(key)) return { ok: false, message: "Разрешены только ветки HKLM/HKCU." };
        const args = ["delete", key, "/f"];
        if (value) args.splice(2, 0, "/v", value);
        try {
            await this.core.execFileP("reg", args, 15000);
            const cmd = "reg delete \"" + key + "\"" + (value ? " /v \"" + value + "\"" : "") + " /f";
            this.core.termLog(cmd, "Ключ удалён.");
            return { ok: true, message: "Удалено: " + key + (value ? " / " + value : "") };
        } catch (e) {
            return { ok: false, message: "reg: " + e.message };
        }
    }

    async removeScheduledTask(name) {
        if (!/^[\w .\\\-]+$/.test(name)) return { ok: false, message: "Некорректное имя задачи." };
        try {
            await this.core.execFileP("schtasks", ["/Delete", "/TN", name, "/F"], 15000);
            this.core.termLog("schtasks /Delete /TN \"" + name + "\" /F", "Задача удалена.");
            return { ok: true, message: "Задача удалена: " + name };
        } catch (e) {
            return { ok: false, message: "schtasks: " + e.message };
        }
    }

    async deployFakeDatabases(dir) {
        const root = this.path.resolve(dir || this.path.join(this.core.userData, "legion", "decoy"));
        const files = this._baitContents();
        try {
            this.fs.mkdirSync(this.path.join(root, "Chrome", "User Data", "Default"), { recursive: true });
            this.fs.mkdirSync(this.path.join(root, "Telegram", "tdata"), { recursive: true });
            Object.keys(files).forEach((name, i) => {
                const target = i % 2 === 0
                    ? this.path.join(root, "Chrome", "User Data", "Default", name)
                    : this.path.join(root, "Telegram", "tdata", name);
                this.fs.writeFileSync(target, files[name]);
            });
            this.core.termLog("DECOY DEPLOY " + root, "Созданы фейковые базы браузера и Telegram.");
            return { ok: true, message: "Фейковые базы созданы: " + root };
        } catch (e) {
            return { ok: false, message: "Не удалось создать приманки: " + e.message };
        }
    }
}
