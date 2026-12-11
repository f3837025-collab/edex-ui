/**
 * LEGION-UI — core station controller.
 *
 * Owns the header, the three central views, the HUD notification stack,
 * the PowerShell bridge, the command deck and the built-in command server.
 * All visuals are driven by the eDEX theme CSS variables.
 */
class LegionCore {
    constructor() {
        this.fs = require("fs");
        this.path = require("path");
        this.os = require("os");
        this.http = require("http");
        this.crypto = require("crypto");
        this.childProcess = require("child_process");
        this.electron = require("electron");
        this.remote = require("@electron/remote");
        this.ipc = this.electron.ipcRenderer;

        this.isWindows = process.platform === "win32";
        this.userData = this.remote.app.getPath("userData");
        this.legionDir = this.path.join(this.userData, "legion");
        try { this.fs.mkdirSync(this.legionDir, { recursive: true }); } catch (e) {}

        this.currentView = "map";
        this.isAdmin = false;
        this.armorEnabled = false;
        this._confirmActions = {};
        this._notifySeq = 0;
        this._terminalInjected = new WeakSet();
        this._controlPort = null;
        this._controlToken = this.crypto.randomBytes(18).toString("hex");
        this._commandFilePath = null;
        this._destroyed = false;

        this._buildHeader();
        this._buildOverlays();

        // Background protection and analyzers (defined in their own files).
        this.radar = new LegionRadar(this);
        this.defense = new LegionSelfDefense(this);
        this.analyzer = new LegionAnalyzer(this);
        this.explorer = new LegionCodeExplorer(this);
        this.deck = new LegionCommandDeck(this);

        this._bindHeader();
        this._bindGlobalKeys();
        this._setupTerminalToolbar();
        this._startControlServer();
        this._startTerminalInjectionLoop();
        this.radar.start();
        this.defense.init();
        this._detectAdmin();
        this._loadArmorState();

        window.legion = this;
        window.legionRadar = this.radar;
        window.legionDefense = this.defense;
        window.legionAnalyzer = this.analyzer;
        window.legionExplorer = this.explorer;
        window.legionCommandDeck = this.deck;
    }

    /* ============================================================
     * Header / views
     * ============================================================ */

    _buildHeader() {
        const center = document.getElementById("ui_center");
        if (!center) return;

        const header = document.createElement("div");
        header.id = "legion_header";
        header.innerHTML = `
            <div id="legion_brand">
                <h1>LEGION<span>-UI</span></h1>
                <i>CYBER DEFENSE STATION</i>
            </div>
            <div id="legion_view_switch">
                <button type="button" data-view="map" class="active">3D КАРТА</button>
                <button type="button" data-view="analyzer">АНАЛИЗАТОР</button>
                <button type="button" data-view="explorer">ПРОВОДНИК / КОД</button>
            </div>
            <div id="legion_header_right">
                <span id="legion_admin_state">ПРАВА: ПРОВЕРКА</span>
                <span id="legion_radar_state">РАДАР: ОЖИДАНИЕ</span>
                <button type="button" id="legion_armor_toggle">БРОНЯ ДАННЫХ: <b>ВЫКЛ</b></button>
            </div>`;
        center.insertBefore(header, center.firstChild);
        this.header = header;
        this.armorButton = document.getElementById("legion_armor_toggle");
        this.adminState = document.getElementById("legion_admin_state");
        this.radarState = document.getElementById("legion_radar_state");
    }

    _bindHeader() {
        this.header.addEventListener("click", e => {
            const btn = e.target.closest("button[data-view]");
            if (btn) {
                this.switchView(btn.getAttribute("data-view"));
                return;
            }
            if (e.target.closest("#legion_armor_toggle")) {
                this.defense.toggleArmor();
            }
        });
    }

    switchView(view) {
        if (!["map", "analyzer", "explorer"].includes(view)) return;
        this.currentView = view;

        const map = document.getElementById("mod_map");
        const analyzer = this.analyzer && this.analyzer.root;
        const explorer = this.explorer && this.explorer.root;

        if (map) map.classList.toggle("legion_view_hidden", view !== "map");
        if (analyzer) analyzer.classList.toggle("legion_view_hidden", view !== "analyzer");
        if (explorer) explorer.classList.toggle("legion_view_hidden", view !== "explorer");

        this.header.querySelectorAll("button[data-view]").forEach(btn => {
            btn.classList.toggle("active", btn.getAttribute("data-view") === view);
        });

        if (window.audioManager) window.audioManager.folder.play();

        if (view === "map" && window.mods && window.mods.globe && typeof window.mods.globe.resizeHandler === "function") {
            setTimeout(() => window.mods.globe.resizeHandler(), 60);
        }
        if (view === "analyzer" && this.analyzer) this.analyzer.onShow();
        if (view === "explorer" && this.explorer) this.explorer.onShow();
    }

    /* ============================================================
     * Notification HUD + critical overlay
     * ============================================================ */

    _buildOverlays() {
        const alerts = document.createElement("div");
        alerts.id = "legion_alerts";
        document.body.appendChild(alerts);
        this.alerts = alerts;

        const critical = document.createElement("div");
        critical.id = "legion_critical";
        critical.hidden = true;
        critical.innerHTML = `<div id="legion_critical_box">
            <h1>КРИТИЧЕСКАЯ ТРЕВОГА</h1>
            <h2 id="legion_critical_title"></h2>
            <p id="legion_critical_text"></p>
            <div id="legion_critical_actions"></div>
            <button type="button" id="legion_critical_close">ПОДТВЕРДИТЬ И ЗАКРЫТЬ</button>
        </div>`;
        document.body.appendChild(critical);
        this.criticalOverlay = critical;
        critical.querySelector("#legion_critical_close").addEventListener("click", () => {
            critical.hidden = true;
        });

        const confirm = document.createElement("div");
        confirm.id = "legion_confirm";
        confirm.hidden = true;
        confirm.innerHTML = `<div id="legion_confirm_box">
            <h1 id="legion_confirm_title">ПОДТВЕРЖДЕНИЕ</h1>
            <p id="legion_confirm_text"></p>
            <div>
                <button type="button" id="legion_confirm_yes">ПОДТВЕРДИТЬ</button>
                <button type="button" id="legion_confirm_no">ОТМЕНА</button>
            </div>
        </div>`;
        document.body.appendChild(confirm);
        this.confirmOverlay = confirm;
        confirm.querySelector("#legion_confirm_no").addEventListener("click", () => {
            confirm.hidden = true;
            this._confirmActions.pending = null;
        });
        confirm.querySelector("#legion_confirm_yes").addEventListener("click", () => {
            const fn = this._confirmActions.pending;
            this._confirmActions.pending = null;
            confirm.hidden = true;
            if (typeof fn === "function") fn();
        });
    }

    confirm(title, text, onYes) {
        this._confirmActions.pending = onYes;
        this.confirmOverlay.querySelector("#legion_confirm_title").textContent = title || "ПОДТВЕРЖДЕНИЕ";
        this.confirmOverlay.querySelector("#legion_confirm_text").textContent = text || "";
        this.confirmOverlay.hidden = false;
        if (window.audioManager) window.audioManager.alarm.play();
    }

    notify(opts) {
        if (!opts) return;
        const id = "legion_alert_" + (++this._notifySeq);
        const card = document.createElement("div");
        card.id = id;
        card.className = "legion_alert" + (opts.critical ? " critical" : "");

        const title = opts.title || "СИСТЕМНОЕ УВЕДОМЛЕНИЕ";
        let details = opts.message ? `<p>${this.escape(opts.message)}</p>` : "";
        if (opts.process) {
            details += `<div class="legion_alert_proc">
                <span><b>ПРОЦЕСС</b> ${this.escape(opts.process.name || "—")}</span>
                <span><b>PID</b> ${this.escape(String(opts.process.pid || "—"))}</span>
                <span class="legion_alert_path"><b>ПУТЬ</b> ${this.escape(opts.process.path || "—")}</span>
            </div>`;
        }

        card.innerHTML = `<button type="button" class="legion_alert_close" title="Закрыть">✕</button>
            <h2>${this.escape(title)}</h2>
            ${details}
            <div class="legion_alert_actions"></div>`;

        const actions = card.querySelector(".legion_alert_actions");
        (opts.actions || []).forEach(action => {
            if (!action || !action.label) return;
            const btn = document.createElement("button");
            btn.type = "button";
            btn.textContent = action.label;
            if (action.danger) btn.classList.add("danger");
            btn.addEventListener("click", () => {
                try {
                    const r = action.fn && action.fn();
                    if (r && typeof r.catch === "function") r.catch(() => {});
                } catch (e) {
                    console.error(e);
                }
                if (action.keepOpen !== true && !opts.persistent) this._removeAlert(card);
            });
            actions.appendChild(btn);
        });

        card.querySelector(".legion_alert_close").addEventListener("click", () => this._removeAlert(card));
        this.alerts.appendChild(card);

        if (opts.sound === false) {
            // silence requested
        } else if (window.audioManager) {
            (opts.critical ? window.audioManager.error : window.audioManager.alarm).play();
        }

        if (!opts.persistent && !opts.critical) {
            setTimeout(() => this._removeAlert(card), opts.timeout || 15000);
        }
        return card;
    }

    _removeAlert(card) {
        if (!card || !card.parentNode) return;
        card.classList.add("closing");
        setTimeout(() => { if (card.parentNode) card.parentNode.removeChild(card); }, 160);
    }

    criticalAlert(title, message, processInfo, actions) {
        const box = this.criticalOverlay;
        box.querySelector("#legion_critical_title").textContent = title || "ОБНАРУЖЕНА УГРОЗА";
        box.querySelector("#legion_critical_text").textContent = message || "";
        const holder = box.querySelector("#legion_critical_actions");
        holder.innerHTML = "";

        if (processInfo) {
            const info = document.createElement("div");
            info.className = "legion_critical_proc";
            info.textContent = `ПРОЦЕСС: ${processInfo.name || "—"}  |  PID: ${processInfo.pid || "—"}  |  ПУТЬ: ${processInfo.path || "—"}`;
            holder.appendChild(info);
        }

        (actions || []).forEach(action => {
            if (!action || !action.label) return;
            const btn = document.createElement("button");
            btn.type = "button";
            btn.textContent = action.label;
            btn.addEventListener("click", () => {
                try {
                    const r = action.fn && action.fn();
                    if (r && typeof r.catch === "function") r.catch(() => {});
                } catch (e) { console.error(e); }
            });
            holder.appendChild(btn);
        });

        box.hidden = false;
        if (window.audioManager) {
            window.audioManager.alarm.play();
            window.audioManager.error.play();
        }
    }

    /* ============================================================
     * Terminal bridge / command duplication
     * ============================================================ */

    _terminal() {
        if (!window.term) return null;
        const t = window.term[window.currentTerm] || window.term[0];
        return (t && t.term) ? t : null;
    }

    termLog(label, lines) {
        const t = this._terminal();
        if (!t) return;
        const c = this.themeRGB();
        const out = Array.isArray(lines) ? lines : [lines];
        try {
            t.term.writeln("");
            t.term.writeln(`\x1b[38;2;${c.r};${c.g};${c.b}m[LEGION-UI] ${label}\x1b[0m`);
            out.forEach(line => {
                if (line === undefined || line === null) return;
                String(line).split("\n").forEach(part => t.term.writeln(`  ${part}`));
            });
        } catch (e) {}
    }

    termCommand(command, result) {
        this.termLog(`> ${command}`, result ? [result] : []);
    }

    insertInTerminal(command) {
        const t = this._terminal();
        if (!t) return false;
        try {
            t.term.focus();
            t.write(command);
            if (window.keyboard && typeof window.keyboard.detach === "function") {
                // keep the on-screen keyboard linked to the terminal
                window.keyboard.attach();
            }
            return true;
        } catch (e) {
            return false;
        }
    }

    runInTerminal(command) {
        const t = this._terminal();
        if (!t) return false;
        try {
            t.term.focus();
            t.writelr(command);
            return true;
        } catch (e) {
            return false;
        }
    }

    _setupTerminalToolbar() {
        const shell = document.getElementById("main_shell");
        if (!shell || document.getElementById("legion_term_toolbar")) return;
        const bar = document.createElement("div");
        bar.id = "legion_term_toolbar";
        bar.innerHTML = `<button type="button" id="legion_cmddeck_button">[ КОМАНДЫ И ШПАРГАЛКА (Ctrl+K / Ctrl+Shift+P) ]</button>
            <span id="legion_term_status">LEGION-UI // МОСТ POWERSHELL</span>`;
        shell.insertBefore(bar, shell.querySelector("#main_shell_tabs"));
        bar.querySelector("#legion_cmddeck_button").addEventListener("click", () => this.deck.toggle());
    }

    _bindGlobalKeys() {
        document.addEventListener("keydown", e => {
            const deckHotkey = (e.ctrlKey && !e.shiftKey && !e.altKey && e.code === "KeyK") ||
                (e.ctrlKey && e.shiftKey && !e.altKey && e.code === "KeyP");
            if (deckHotkey) {
                e.preventDefault();
                this.deck.toggle();
            } else if (e.key === "Escape") {
                if (!this.criticalOverlay.hidden) return;
                if (!this.confirmOverlay.hidden) {
                    this.confirmOverlay.hidden = true;
                    this._confirmActions.pending = null;
                    return;
                }
                if (this.deck.isOpen) this.deck.close();
            }
        }, true);
    }

    /* ============================================================
     * Built-in command server (PowerShell <-> station)
     * ============================================================ */

    _startControlServer() {
        try {
            this.controlServer = this.http.createServer((req, res) => {
                if (req.method !== "POST" || req.url !== "/command") {
                    res.writeHead(404, { "Content-Type": "application/json" });
                    res.end(JSON.stringify({ ok: false, message: "not found" }));
                    return;
                }
                if (req.headers["x-legion-token"] !== this._controlToken) {
                    res.writeHead(403, { "Content-Type": "application/json" });
                    res.end(JSON.stringify({ ok: false, message: "forbidden" }));
                    return;
                }

                let body = "";
                req.on("data", chunk => {
                    body += chunk;
                    if (body.length > 1024 * 1024) req.destroy();
                });
                req.on("end", () => {
                    let payload;
                    try { payload = JSON.parse(body || "{}"); } catch (e) { payload = {}; }
                    Promise.resolve(this.handleCommand(payload.cmd, payload.arg))
                        .then(message => {
                            res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
                            res.end(JSON.stringify({ ok: true, message: message || "ГОТОВО" }));
                        })
                        .catch(e => {
                            res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
                            res.end(JSON.stringify({ ok: false, message: "ОШИБКА: " + (e && e.message ? e.message : e) }));
                        });
                });
            });
            this.controlServer.on("error", e => {
                console.warn("LEGION command server:", e);
            });
            this.controlServer.listen(0, "127.0.0.1", () => {
                this._controlPort = this.controlServer.address().port;
                this._writeCommandFile();
            });
        } catch (e) {
            console.warn("LEGION command server failed:", e);
        }
    }

    _writeCommandFile() {
        if (!this._controlPort) return;
        const dir = this.legionDir;
        const file = this.path.join(dir, "legion-commands.ps1");
        const port = this._controlPort;
        const token = this._controlToken;

        const lines = [];
        lines.push("$LegionControl = 'http://127.0.0.1:" + port + "/command'");
        lines.push("$LegionToken = '" + token + "'");
        lines.push("function Invoke-LegionCommand {");
        lines.push("    param([string]$Command, [string]$Argument)");
        lines.push("    $payload = @{ cmd = $Command; arg = $Argument } | ConvertTo-Json -Compress");
        lines.push("    try {");
        lines.push("        $r = Invoke-RestMethod -Uri $LegionControl -Method Post -ContentType 'application/json; charset=utf-8' -Headers @{ 'X-Legion-Token' = $LegionToken } -Body $payload -TimeoutSec 60");
        lines.push("        if ($r.ok) { Write-Host $r.message -ForegroundColor DarkCyan } else { Write-Host $r.message -ForegroundColor Red }");
        lines.push("    } catch { Write-Host ('LEGION-UI: станция не отвечает: ' + $_.Exception.Message) -ForegroundColor Red }");
        lines.push("}");
        const defs = [
            ["edex-scan", "scan", "Открыть файл в Анализаторе, построить диаграммы и карту путей"],
            ["edex-code", "code", "Открыть файл в 3-колоночном разборщике кода"],
            ["edex-sandbox", "sandbox", "Открыть файл в песочнице с перехватом потоков"],
            ["edex-clean", "clean", "Перекодировать файл в безопасную копию _SAFE / .defanged"],
            ["edex-lock", "lock", "Заморозить файл через icacls и отрезать ему интернет"],
            ["edex-ban", "ban", "Забанить запуск вируса через Image File Execution Options"],
            ["edex-unlock", "unlock", "Снять все блокировки с пути или имени"],
            ["edex-geo", "geo", "Пробить геопозицию IP/домена и кинуть метку на 3D-глобус"],
            ["edex-shield", "shield", "Включить или выключить «Броню данных»"]
        ];
        defs.forEach(([fn, cmd]) => {
            lines.push("function " + fn + " { param([Parameter(ValueFromRemainingArguments=$true)][string[]]$Rest) Invoke-LegionCommand '" + cmd + "' ($Rest -join ' ') }");
        });
        lines.push("function edex-help {");
        lines.push("    Write-Host ''");
        lines.push("    Write-Host '  LEGION-UI // ВСТРОЕННЫЕ КОМАНДЫ' -ForegroundColor Cyan");
        lines.push("    Write-Host '  ----------------------------------------------------------------' -ForegroundColor DarkCyan");
        const helps = [
            ["edex-help", "", "эта таблица"],
            ["edex-scan", "<путь>", "анализ файла: вердикт, PE, строки, карта путей"],
            ["edex-code", "<путь>", "3-колоночный разборщик кода"],
            ["edex-sandbox", "<путь>", "Windows Sandbox / наблюдение и перехват"],
            ["edex-clean", "<путь>", "безопасная копия _SAFE / .defanged"],
            ["edex-lock", "<путь>", "icacls deny + блокировка в брандмауэре"],
            ["edex-ban", "<имя.exe>", "IFEO-бан запуска"],
            ["edex-unlock", "<путь|имя>", "снять блокировки"],
            ["edex-geo", "<IP|домен>", "геолокация и метка на 3D-карте"],
            ["edex-shield", "on|off", "броня данных (браузеры, Telegram, кошельки)"]
        ];
        helps.forEach(([n, a, d]) => {
            lines.push("    Write-Host ('  {0,-16} {1,-12} {2}' -f '" + n + "', '" + a + "', '" + d + "')");
        });
        lines.push("    Write-Host ''");
        lines.push("    Write-Host '  Примеры: edex-scan C:\\Users\\Public\\sample.exe ; edex-geo 8.8.8.8' -ForegroundColor DarkGray");
        lines.push("    Write-Host ''");
        lines.push("}");
        lines.push("Write-Host 'LEGION-UI: встроенные команды загружены. Введите edex-help' -ForegroundColor DarkCyan");

        try {
            this.fs.writeFileSync(file, "\uFEFF" + lines.join("\r\n"), "utf8");
            this._commandFilePath = file;
        } catch (e) {
            console.warn("LEGION command file:", e);
        }
    }

    _startTerminalInjectionLoop() {
        const inject = () => {
            if (!window.term || !this._commandFilePath) return;
            const shell = String((window.settings && window.settings.shell) || "").toLowerCase();
            const isPowerShell = shell.includes("powershell") || shell.includes("pwsh");
            if (!isPowerShell) return;

            Object.keys(window.term).forEach(k => {
                const t = window.term[k];
                if (!t || !t.term || !t.socket || t.socket.readyState !== 1) return;
                if (this._terminalInjected.has(t)) return;
                this._terminalInjected.add(t);
                const p = this._commandFilePath.replace(/\\/g, "/").replace(/"/g, '`"');
                setTimeout(() => {
                    try {
                        t.writelr('Invoke-Expression (Get-Content -Raw -LiteralPath "' + p + '")');
                    } catch (e) {}
                }, 600);
            });
        };
        inject();
        this._injectTimer = setInterval(inject, 2500);
    }

    async handleCommand(cmd, arg) {
        const clean = String(arg || "").trim().replace(/^"|"$/g, "");
        switch (cmd) {
            case "scan":
                if (!clean) throw new Error("укажите путь к файлу");
                this.openAnalyzer(clean);
                return "Анализатор открыт: " + clean;
            case "code":
                if (!clean) throw new Error("укажите путь к файлу");
                this.openCode(clean);
                return "Разборщик кода открыт: " + clean;
            case "sandbox":
                if (!clean) throw new Error("укажите путь к файлу");
                this.switchView("analyzer");
                await this.analyzer.openSandboxFile(clean);
                return "Песочница: " + clean;
            case "clean":
                if (!clean) throw new Error("укажите путь к файлу");
                return await this.analyzer.sanitizeToFile(clean);
            case "lock":
                if (!clean) throw new Error("укажите путь");
                return (await this.defense.lockTarget(clean)).message;
            case "ban":
                if (!clean) throw new Error("укажите имя или путь exe");
                return (await this.defense.banName(clean)).message;
            case "unlock":
                if (!clean) throw new Error("укажите имя или путь");
                return (await this.defense.unlockTarget(clean)).message;
            case "geo":
                if (!clean) throw new Error("укажите IP или домен");
                return await this.geoToGlobe(clean);
            case "shield": {
                const on = clean.toLowerCase() === "on" || clean.toLowerCase() === "вкл";
                const r = await this.defense.setArmor(on);
                return r.message;
            }
            default:
                throw new Error("неизвестная команда: " + cmd);
        }
    }

    /* ============================================================
     * Shared helpers
     * ============================================================ */

    openAnalyzer(file) {
        this.switchView("analyzer");
        return this.analyzer.openFile(file);
    }

    openCode(file) {
        this.switchView("explorer");
        return this.explorer.openPath(file);
    }

    themeRGB() {
        const t = window.theme || {};
        return { r: Number(t.r) || 170, g: Number(t.g) || 207, b: Number(t.b) || 209 };
    }

    escape(text) {
        if (text === null || typeof text === "undefined") return "";
        if (typeof window._escapeHtml === "function") return window._escapeHtml(String(text));
        return String(text).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;" }[c]));
    }

    formatBytes(n) {
        n = Number(n) || 0;
        if (n < 1024) return n + " Б";
        if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " КБ";
        if (n < 1024 * 1024 * 1024) return (n / 1024 / 1024).toFixed(2) + " МБ";
        return (n / 1024 / 1024 / 1024).toFixed(2) + " ГБ";
    }

    copy(text) {
        try {
            this.remote.clipboard.writeText(String(text));
            if (window.audioManager) window.audioManager.info.play();
            return true;
        } catch (e) { return false; }
    }

    async ps(script, timeout) {
        const name = this.isWindows ? "powershell.exe" : "pwsh";
        const args = ["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script];
        return new Promise((resolve, reject) => {
            this.childProcess.execFile(name, args, {
                windowsHide: true,
                timeout: timeout || 30000,
                maxBuffer: 32 * 1024 * 1024,
                encoding: "utf8"
            }, (err, stdout, stderr) => {
                if (err && !stdout) {
                    reject(new Error(String(stderr || err.message || err).trim()));
                    return;
                }
                resolve({ stdout: String(stdout || ""), stderr: String(stderr || ""), error: err || null });
            });
        });
    }

    async psJson(script, timeout) {
        const r = await this.ps(script, timeout);
        const text = r.stdout.trim();
        if (!text) return null;
        try { return JSON.parse(text); } catch (e) {
            const start = text.indexOf("{");
            const arr = text.indexOf("[");
            const pos = (start >= 0 && (arr < 0 || start < arr)) ? start : arr;
            if (pos < 0) throw e;
            return JSON.parse(text.slice(pos));
        }
    }

    async execFileP(file, args, timeout) {
        return new Promise((resolve, reject) => {
            this.childProcess.execFile(file, args, {
                windowsHide: true,
                timeout: timeout || 30000,
                maxBuffer: 8 * 1024 * 1024,
                encoding: "utf8"
            }, (err, stdout, stderr) => {
                if (err) reject(new Error(String(stderr || err.message || err).trim()));
                else resolve(String(stdout || "").trim());
            });
        });
    }

    async _detectAdmin() {
        let admin = false;
        try {
            if (this.isWindows) {
                await this.execFileP("net", ["session"], 5000);
                admin = true;
            } else {
                admin = typeof process.getuid === "function" && process.getuid() === 0;
            }
        } catch (e) { admin = false; }
        this.isAdmin = admin;
        if (this.adminState) {
            this.adminState.textContent = admin ? "ПРАВА: ADMIN" : "ПРАВА: ОГРАНИЧЕНЫ";
            this.adminState.classList.toggle("ok", admin);
        }
        if (!admin) {
            this.armorButton.title = "Для брони данных нужны права Администратора";
        }
        return admin;
    }

    async _loadArmorState() {
        try {
            const st = await this.ipc.invoke("legion-armor-state");
            this.armorEnabled = !!(st && st.enabled);
            this._renderArmor();
        } catch (e) {}
    }

    _renderArmor() {
        if (!this.armorButton) return;
        this.armorButton.innerHTML = "БРОНЯ ДАННЫХ: <b>" + (this.armorEnabled ? "ВКЛ" : "ВЫКЛ") + "</b>";
        this.armorButton.classList.toggle("active", this.armorEnabled);
    }

    async geoToGlobe(query) {
        const dns = require("dns").promises;
        const https = require("https");
        const q = String(query || "").trim();
        if (!q) throw new Error("пустой IP/домен");

        let ip = q;
        if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(q)) {
            const res = await dns.lookup(q);
            ip = res.address;
        }

        const data = await new Promise((resolve, reject) => {
            const req = https.get("https://ipwho.is/" + encodeURIComponent(ip), {
                headers: { "User-Agent": "LEGION-UI/1.0 (+https://github.com/GitSquared/edex-ui)" },
                timeout: 12000
            }, res => {
                let b = "";
                res.on("data", c => b += c);
                res.on("end", () => {
                    try { resolve(JSON.parse(b)); } catch (e) { reject(e); }
                });
            });
            req.on("timeout", () => req.destroy(new Error("TIMEOUT")));
            req.on("error", reject);
        });

        if (!data || data.success === false) throw new Error("геолокация не найдена");
        this.switchView("map");
        if (window.mods && window.mods.globe && typeof window.mods.globe.showThreatArc === "function") {
            window.mods.globe.showThreatArc(Number(data.latitude), Number(data.longitude), {
                label: q + (q !== ip ? " (" + ip + ")" : ""),
                country: data.country || "",
                city: data.city || "",
                isp: data.connection && data.connection.isp ? data.connection.isp : ""
            });
        }
        const msg = `${q}${q !== ip ? " → " + ip : ""}: ${data.country || "—"}, ${data.city || "—"} · ${(data.connection && data.connection.isp) || "—"}`;
        this.termLog("EDEX-GEO", msg);
        this.notify({ title: "ГЕОЛОКАЦИЯ", message: msg });
        return msg;
    }
}
