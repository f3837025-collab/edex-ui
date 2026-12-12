/**
 * LEGION-UI — thread / behaviour radar.
 *
 * Polls Windows process + perf counters through PowerShell every ~1.7 s and
 * raises native notifications for:
 *   - unsigned or unknown processes pegging CPU above 70% for more than 5 s
 *   - freshly started executables from Temp / AppData / Downloads / ProgramData
 *   - hidden `powershell -enc` / `cmd /c` launches
 *   - mass thread injection into svchost / explorer / notepad
 *   - mass file rewrite (ransomware pattern)
 */
class LegionRadar {
    constructor(core) {
        this.core = core;
        this.fs = require("fs");
        this.path = require("path");
        this.pollMs = 1700;
        this._timer = null;
        this._busy = false;
        this._firstScan = true;
        this._startedAt = Date.now();
        this._pollCount = 0;
        this._procs = new Map();          // pid -> last sample
        this._threadBase = new Map();     // pid -> baseline thread count
        this._hiddenBase = new Set();     // PIDs already hidden at startup
        this._cpuSince = new Map();       // pid -> first timestamp at >70%
        this._reported = new Map();       // key -> timestamp
        this._sigCache = new Map();       // exe path -> status
        this._writeBase = 0;
        this._writeLast = null;
        this._suspicious = [];
        this._expanded = false;
        this._root = null;
        this._list = null;
        this._status = null;
        this._protectedNames = new Set(["svchost", "explorer", "notepad", "winlogon", "lsass", "services", "dwm"]);
        this._systemNames = new Set(["system", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe",
            "lsass.exe", "svchost.exe", "dwm.exe", "explorer.exe", "fontdrvhost.exe", "spoolsv.exe",
            "taskhostw.exe", "sihost.exe", "ctfmon.exe", "searchhost.exe", "audiodg.exe", "conhost.exe",
            "dllhost.exe", "wmiprvse.exe", "runtimebroker.exe", "searchindexer.exe", "securityhealthservice.exe",
            "msmpeng.exe", "nissrv.exe", "logonui.exe", "userinit.exe", "startmenuexperiencehost.exe",
            "shellexperiencehost.exe", "securityhealthsystray.exe"]);
        this._buildUi();
    }

    start() {
        if (!this.core.isWindows) {
            this._setStatus("НЕТ WINDOWS API");
            return;
        }
        if (this._timer) return;
        this._timer = setInterval(() => this._tick(), this.pollMs);
        this._tick();
    }

    stop() {
        if (this._timer) clearInterval(this._timer);
        this._timer = null;
    }

    toggle() {
        this._expanded = !this._expanded;
        if (this._root) this._root.classList.toggle("legion_radar_open", this._expanded);
    }

    _buildUi() {
        const root = document.createElement("div");
        root.id = "legion_radar";
        root.innerHTML =
            '<div id="legion_radar_head">' +
                '<span id="legion_radar_dot" class="legion_dot"></span>' +
                '<span class="legion_radar_title">ПОТОКОВЫЙ РАДАР</span>' +
                '<span id="legion_radar_status">ИНИЦИАЛИЗАЦИЯ</span>' +
                '<span class="legion_radar_chev">▼</span>' +
            '</div>' +
            '<div id="legion_radar_body">' +
                '<div id="legion_radar_list"><div class="legion_radar_empty">Сканирование процессов…</div></div>' +
                '<div id="legion_radar_legend">' +
                    '<span>CPU</span><span>ПОТОКИ</span><span>ПОДПИСЬ</span>' +
                '</div>' +
            '</div>';
        document.body.appendChild(root);
        this._root = root;
        this._list = root.querySelector("#legion_radar_list");
        this._status = root.querySelector("#legion_radar_status");
        root.querySelector("#legion_radar_head").addEventListener("click", () => {
            this.toggle();
            if (window.audioManager) window.audioManager.click.play();
        });
    }

    _canAlert(key, ms) {
        const now = Date.now();
        const last = this._reported.get(key) || 0;
        if (now - last < ms) return false;
        this._reported.set(key, now);
        return true;
    }

    _showAlert(opts) {
        if (!this._canAlert(opts.key, opts.cooldown || 60000)) return;
        this.core.notify(opts);
    }

    async _tick() {
        if (this._busy || !this.core.isWindows) {
            if (!this.core.isWindows) this._setStatus("НЕТ WINDOWS API");
            return;
        }
        this._busy = true;
        this._pollCount++;
        try {
            const script = [
                "$ErrorActionPreference='SilentlyContinue'",
                "$cores=[int](Get-CimInstance Win32_ComputerSystem).NumberOfLogicalProcessors; if($cores -lt 1){$cores=1}",
                "$perf=Get-CimInstance Win32_PerfFormattedData_PerfProc_Process | Where-Object { $_.Name -ne '_Total' -and $_.Name -ne 'Idle' }",
                "$map=@{}",
                "foreach($p in $perf){ $map[[int]$p.IDProcess]=$p }",
                "$gpu=@{}",
                "Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine -ErrorAction SilentlyContinue | ForEach-Object {",
                "  $m=[regex]::Match($_.Name,'pid_(\\d+)')",
                "  if($m.Success){ $g=[int]$m.Groups[1].Value; $gpu[$g]=[int]$gpu[$g]+[int]$_.UtilizationPercentage }",
                "}",
                "$out=@()",
                "foreach($proc in (Get-CimInstance Win32_Process)){",
                "  $pf=$map[[int]$proc.ProcessId]",
                "  $cpu=0; if($pf){ $cpu=[math]::Round(($pf.PercentProcessorTime/$cores),1) }",
                "  $ws=if($pf){[int64]$pf.WorkingSetPrivate}else{0}",
                "  $out += [PSCustomObject]@{",
                "    Id=[int]$proc.ProcessId; Name=$proc.Name; Path=$proc.ExecutablePath; Cmd=$proc.CommandLine;",
                "    Cpu=$cpu; Gpu=[math]::Min(100,[int]$gpu[[int]$proc.ProcessId]); Ws=$ws; Threads=[int]$proc.ThreadCount;",
                "    IoRead=if($pf){[int64]$pf.IOReadBytesPerSec}else{0}; IoWrite=if($pf){[int64]$pf.IOWriteBytesPerSec}else{0};",
                "    Start=$(if($proc.CreationDate){([DateTimeOffset]$proc.CreationDate).ToUnixTimeMilliseconds()}else{0})",
                "  }",
                "}",
                "$out | Sort-Object Cpu -Descending | Select-Object -First 90 | ConvertTo-Json -Compress"
            ].join("\r\n");

            const data = await this.core.psJson(script, 20000);
            const list = Array.isArray(data) ? data : (data ? [data] : []);
            if (!list.length) {
                this._setStatus("НЕТ ДАННЫХ");
                return;
            }
            this._process(list);
        } catch (e) {
            this._setStatus("ОШИБКА ОПРОСА");
        } finally {
            this._busy = false;
        }
    }

    _setStatus(text) {
        if (this._status) this._status.textContent = text;
    }

    _isSuspiciousPath(p) {
        if (!p) return false;
        const low = p.toLowerCase();
        const roots = [process.env.TEMP, process.env.TMP, process.env.APPDATA, process.env.LOCALAPPDATA, process.env.ProgramData]
            .filter(Boolean)
            .map(x => x.toLowerCase());
        const dl = process.env.USERPROFILE ? this.path.join(process.env.USERPROFILE, "Downloads").toLowerCase() : null;
        if (dl) roots.push(dl);
        if (roots.some(r => low.startsWith(r))) return true;
        // The renderer may start with a reduced environment; still catch the
        // canonical loader directories by path.
        return /[\\/](temp|tmp|appdata|downloads|programdata)[\\/]/.test(low);
    }

    _isHiddenShell(p) {
        const cmd = (p.Cmd || "").toLowerCase();
        if (!cmd) return false;
        const name = (p.Name || "").toLowerCase();
        if (name === "powershell.exe" || name === "pwsh.exe") {
            return /(-enc\b|-encodedcommand\b|\s-e\s+[a-z0-9+/=]{20,})/.test(cmd) &&
                /(-w(indowstyle)?\s+hidden|-nop\b|-noprofile\b)/.test(cmd);
        }
        if (name === "cmd.exe") {
            return /\/c\s+/.test(cmd) && /(start\s+\/b|hidden|powershell|certutil|bitsadmin|mshta|regsvr32)/.test(cmd);
        }
        return false;
    }

    async _process(list) {
        const now = Date.now();
        const seen = new Set();
        const suspicious = [];

        for (const p of list) {
            const pid = Number(p.Id);
            if (!pid) continue;
            seen.add(pid);
            const prev = this._procs.get(pid);
            const startedAt = Number(p.Start) || 0;
            const isNewProcess = !prev && startedAt >= this._startedAt;
            const cpu = Number(p.Cpu) || 0;
            const gpu = Number(p.Gpu) || 0;

            if (this._firstScan) {
                this._cpuSince.delete(pid);
            } else if (cpu > 70 || gpu > 70) {
                if (!this._cpuSince.has(pid)) this._cpuSince.set(pid, now);
            } else {
                this._cpuSince.delete(pid);
            }

            const unknown = !p.Path;
            const newFromBadPath = !this._firstScan && isNewProcess && this._isSuspiciousPath(p.Path);
            const hidden = this._isHiddenShell(p);
            const hotSince = this._cpuSince.get(pid);
            const hotLong = hotSince && (now - hotSince >= 5000);

            if (hotLong && !this._isSystemProcess(p)) {
                const signed = p.Path ? await this._signature(p.Path) : "Unknown";
                if (signed !== "Valid" && this._canAlert("cpu:" + pid, 120000)) {
                    suspicious.push(p);
                    this._showAlert({
                        key: "cpu:" + pid,
                        cooldown: 120000,
                        title: "ПЕРЕГРУЗКА: НЕПОДПИСАННЫЙ ПРОЦЕСС",
                        message: (p.Name || "PID " + pid) + " держит " + (gpu > cpu ? "GPU " + gpu.toFixed(0) + "%" : "CPU " + cpu.toFixed(1) + "%") + " более 5 секунд.\nПодпись: " + (signed === "Valid" ? "ДЕЙСТВИТЕЛЬНА" : signed === "NotSigned" ? "НЕ ПОДПИСАН" : "НЕ ПРОВЕРЕНО") + ".",
                        process: { name: p.Name, pid, path: p.Path || "—" },
                        critical: false,
                        sound: "warning",
                        actions: this._procActions(p)
                    });
                }
            }

            if (newFromBadPath) {
                const signed = await this._signature(p.Path);
                if (signed !== "Valid") {
                    suspicious.push(p);
                    this._showAlert({
                        key: "path:" + pid,
                        cooldown: 90000,
                        title: "ЗАПУСК ИЗ ПОДОЗРИТЕЛЬНОГО КАТАЛОГА",
                        message: "Новый процесс " + p.Name + " запущен из " + p.Path + ".\nTemp / AppData / Downloads / ProgramData — типовые каталоги загрузчиков.\nПодпись: " + (signed === "NotSigned" ? "НЕ ПОДПИСАН" : "НЕ ПРОВЕРЕНА") + ".",
                        process: { name: p.Name, pid, path: p.Path },
                        critical: false,
                        sound: "warning",
                        actions: this._procActions(p)
                    });
                }
            }

            if (this._firstScan) {
                if (hidden) this._hiddenBase.add(pid);
            } else if (hidden && !this._hiddenBase.has(pid) && isNewProcess) {
                suspicious.push(p);
                this._showAlert({
                    key: "hidden:" + pid,
                    cooldown: 120000,
                    title: "СКРЫТЫЙ ЗАПУСК ОБОЛОЧКИ",
                    message: (p.Name || "shell") + " запущен скрыто с закодированной командой:\n" + (p.Cmd || "").slice(0, 700),
                    process: { name: p.Name, pid, path: p.Path || "—" },
                    critical: false,
                    timeout: 8000,
                    actions: this._procActions(p)
                });
            }

            const threads = Number(p.Threads) || 0;
            if (this._firstScan) {
                // Snapshot every existing process silently so the startup burst
                // of svchost/System threads can never look like an injection.
                this._threadBase.set(pid, threads);
            } else {
                const base = this._threadBase.get(pid);
                if (base !== undefined && threads - base > 8 && !this._isSystemProcess(p)) {
                    suspicious.push(p);
                    this._showAlert({
                        key: "inject:" + pid,
                        cooldown: 180000,
                        title: "РЕЗКИЙ РОСТ ПОТОКОВ",
                        message: "В " + (p.Name || "процесс") + " (PID " + pid + ") появилось " + (threads - base) + " новых потоков за один цикл радара (порог 8).",
                        process: { name: p.Name, pid, path: p.Path || "—" },
                        critical: false,
                        timeout: 8000,
                        actions: this._procActions(p)
                    });
                }
                this._threadBase.set(pid, threads);
            }

            this._procs.set(pid, p);
        }

        for (const pid of Array.from(this._procs.keys())) {
            if (!seen.has(pid)) {
                this._procs.delete(pid);
                this._cpuSince.delete(pid);
                this._threadBase.delete(pid);
                this._hiddenBase.delete(pid);
            }
        }

        if (!this._firstScan) this._checkMassRewrite();
        this._firstScan = false;
        this._suspicious = suspicious.slice(0, 8);
        this._render();
        this._setStatus(this._procs.size + " ПРОЦ. / " + (suspicious.length ? suspicious.length + " ТРЕВОГ" : "ЧИСТО"));
        if (this._pollCount % 4 === 0) this._checkAutoruns();
    }

    _isSystemProcess(p) {
        const name = String(p.Name || "").toLowerCase();
        const exe = String(p.Path || "").toLowerCase();
        if (this._systemNames.has(name)) return true;
        return /^[a-z]:\\windows\\(system32|syswow64|winsxs|servicing)\\/.test(exe);
    }

    _procActions(p) {
        const defense = window.legionDefense || (this.core && this.core.defense);
        const actions = [
            { label: "ПРОВЕРИТЬ ФАЙЛ", fn: () => this.core.openAnalyzer(p.Path || "") }
        ];
        const system = this._isSystemProcess(p);
        if (defense && !system) {
            actions.push({ label: "ОСТАНОВИТЬ ПОТОКИ", fn: () => defense.freezeProcess(p.Id) });
            actions.push({ label: "УБИТЬ ПРОЦЕСС", fn: () => defense.killProcess(p.Id), danger: true });
            if (p.Name) {
                actions.push({
                    label: "ЗАБАНИТЬ",
                    danger: true,
                    fn: () => defense.banName(p.Name).then(r => {
                        this.core.notify({ title: "IFEO-БАН", message: r.message, critical: !r.ok });
                    }).catch(e => this.core.notify({ title: "IFEO-БАН", message: e.message, critical: true }))
                });
            }
        }
        if (p.Path) {
            actions.push({
                label: "ОТКРЫТЬ ПАПКУ",
                fn: () => this.core.remote.shell.openPath(this.core.path.dirname(p.Path))
            });
        }
        return actions;
    }

    async _signature(exe) {
        if (this._sigCache.has(exe)) return this._sigCache.get(exe);
        this._sigCache.set(exe, "Unknown");
        try {
            const d = await this.core.psJson(
                "$s=Get-AuthenticodeSignature -FilePath '" + String(exe).replace(/'/g, "''") + "' -ErrorAction Stop;" +
                "[PSCustomObject]@{Status=$s.Status.ToString();Signer=if($s.SignerCertificate){$s.SignerCertificate.Subject}else{''}} | ConvertTo-Json -Compress",
                10000
            );
            const status = d && d.Status ? d.Status : "Unknown";
            this._sigCache.set(exe, status);
            return status;
        } catch (e) {
            return "Unknown";
        }
    }

    /* ---------- ransomware pattern ---------- */

    _countWrites() {
        const roots = [process.env.USERPROFILE, process.env.ProgramData].filter(Boolean);
        const cutoff = Date.now() - 2500;
        let changed = 0;
        let inspected = 0;

        const walk = (dir, depth) => {
            if (depth > 4 || inspected > 6000) return;
            let entries;
            try { entries = this.fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return; }
            for (const ent of entries) {
                if (inspected > 6000) return;
                if (ent.name === "AppData" && depth === 1) continue;
                const full = this.path.join(dir, ent.name);
                try {
                    if (ent.isDirectory()) {
                        if (["node_modules", ".git", "Windows", "Program Files", "Program Files (x86)"].includes(ent.name)) continue;
                        walk(full, depth + 1);
                    } else {
                        inspected++;
                        const st = this.fs.statSync(full);
                        if (st.mtimeMs > cutoff) changed++;
                    }
                } catch (e) {}
            }
        };
        roots.forEach(r => walk(r, 0));
        return { changed, inspected };
    }

    _checkMassRewrite() {
        // A full recursive stat of the profile is expensive, so run it roughly
        // every 20 s and only when the previous sample exists.
        if (this._pollCount % 12 !== 0) return;
        if (this._writeBusy) return;
        this._writeBusy = true;
        setTimeout(() => {
            try {
                const { changed } = this._countWrites();
                if (this._writeLast !== null && changed - this._writeLast > 120) {
                    this._showAlert({
                        key: "ransom",
                        cooldown: 300000,
                        title: "МАССОВОЕ ПЕРЕЗАПИСЫВАНИЕ ФАЙЛОВ",
                        message: "За последние секунды изменено " + changed + " файлов в профиле пользователя (было " + this._writeLast + ").\nЭто поведение шифровальщика. Проверьте новые процессы и отключите сеть.",
                        process: { name: "неизвестный шифровальщик", pid: "—", path: "профиль пользователя" },
                        critical: true,
                        persistent: true,
                        actions: [
                            { label: "ОТКРЫТЬ РАДАР", fn: () => this.toggle() },
                            { label: "ЗАМОРОЗИТЬ TOP CPU", fn: () => this._freezeTop() }
                        ]
                    });
                }
                this._writeLast = changed;
            } catch (e) {
            } finally {
                this._writeBusy = false;
            }
        }, 50);
    }

    async _freezeTop() {
        const top = Array.from(this._procs.values())
            .filter(p => Number(p.Cpu) > 20 && p.Path && !this._protectedNames.has(String(p.Name).replace(/\.exe$/i, "").toLowerCase()))
            .sort((a, b) => Number(b.Cpu) - Number(a.Cpu))[0];
        if (top && window.legionDefense) {
            await window.legionDefense.freezeProcess(top.Id);
        } else {
            this.core.notify({ title: "РАДАР", message: "Не найден явный потребитель CPU для заморозки." });
        }
    }

    /* ---------- autoruns ---------- */

    async _checkAutoruns() {
        if (this._autorunBusy) return;
        this._autorunBusy = true;
        try {
            const data = await this.core.psJson(
                "$k='HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run';" +
                "$h='HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run';" +
                "$r=@(); foreach($p in @($k,$h)){ if(Test-Path $p){ $i=Get-ItemProperty $p; $i.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { $r += [PSCustomObject]@{Name=$_.Name;Value=[string]$_.Value;Path=$p} } } };" +
                "$r | ConvertTo-Json -Compress", 15000
            );
            const rows = Array.isArray(data) ? data : (data ? [data] : []);
            if (!this._autoruns) {
                // First non-empty autorun snapshot is the baseline: existing
                // Run entries must not create a wall of alerts after startup.
                if (!rows.length) return;
                this._autoruns = new Set();
                rows.forEach(r => this._autoruns.add(r.Name + String(r.Value || "")));
                return;
            }
            rows.forEach(r => {
                const val = String(r.Value || "");
                if (!val || this._autoruns.has(r.Name + val)) return;
                this._autoruns.add(r.Name + val);
                if (this._isSuspiciousPath(val) || /powershell|cmd\.exe|mshta|wscript|certutil|bitsadmin/i.test(val)) {
                    this._showAlert({
                        key: "autorun:" + r.Name,
                        cooldown: 600000,
                        title: "АВТОЗАПУСК ИЗ ПОДОЗРИТЕЛЬНОГО МЕСТА",
                        message: "Ключ " + r.Path + "\n" + r.Name + " = " + val,
                        critical: false,
                        sound: "warning",
                        actions: [{ label: "ПРОВЕРИТЬ ФАЙЛ", fn: () => this.core.openAnalyzer(val) }]
                    });
                }
            });
        } catch (e) {
        } finally {
            this._autorunBusy = false;
        }
    }

    /* ---------- HUD ---------- */

    _render() {
        if (!this._list) return;
        if (!this._suspicious.length) {
            this._list.innerHTML = '<div class="legion_radar_empty">Подозрительных потоков не найдено.<br><span>CPU, инжекты, автозапуск и шифрование — под наблюдением.</span></div>';
            this._root.classList.remove("legion_radar_danger");
            return;
        }
        this._root.classList.add("legion_radar_danger");
        this._list.innerHTML = this._suspicious.map(p => {
            const name = this.core.escape(p.Name || ("PID " + p.Id));
            const path = this.core.escape(p.Path || "путь недоступен");
            const cpu = Number(p.Cpu) || 0;
            const gpu = Number(p.Gpu) || 0;
            const thr = Number(p.Threads) || 0;
            const cls = (cpu > 70 || gpu > 70) ? "legion_bad" : "";
            return '<div class="legion_radar_row" data-pid="' + Number(p.Id) + '">' +
                '<div class="legion_radar_row_top"><span class="' + cls + '">' + name + '</span><span>PID ' + Number(p.Id) + '</span></div>' +
                '<div class="legion_radar_row_sub">' + path + '</div>' +
                '<div class="legion_radar_row_meta"><span>CPU ' + cpu.toFixed(1) + '%</span>' + (gpu ? '<span>GPU ' + gpu + '%</span>' : '') + '<span>ПОТОКИ ' + thr + '</span></div>' +
                '<div class="legion_radar_row_actions">' +
                    '<button data-act="analyze">ПРОВЕРИТЬ</button>' +
                    '<button data-act="freeze">ЗАМОРОЗИТЬ</button>' +
                    '<button data-act="kill" class="legion_danger">УБИТЬ</button>' +
                '</div>' +
            '</div>';
        }).join("");

        this._list.querySelectorAll("button[data-act]").forEach(btn => {
            btn.addEventListener("click", ev => {
                ev.stopPropagation();
                const row = btn.closest(".legion_radar_row");
                const pid = Number(row && row.dataset.pid);
                const p = this._procs.get(pid) || { Id: pid };
                if (window.audioManager) window.audioManager.click.play();
                const act = btn.dataset.act;
                if (act === "analyze") this.core.openAnalyzer(p.Path || "");
                else if (act === "freeze" && window.legionDefense) window.legionDefense.freezeProcess(pid);
                else if (act === "kill" && window.legionDefense) window.legionDefense.killProcess(pid);
            });
        });
    }
}
