/**
 * LEGION-UI — static analyzer, live monitor, PE inspector, SAST and decoder.
 *
 * Everything runs locally in the renderer through Node's fs/crypto/zlib. No
 * sample is ever uploaded. Windows-only actions degrade to a notice elsewhere.
 */
var LegionBuffer = (typeof Buffer !== "undefined") ? Buffer : require("buffer").Buffer;

class LegionAnalyzer {
    constructor(core) {
        this.core = core;
        this.fs = require("fs");
        this.path = require("path");
        this.crypto = require("crypto");
        this.zlib = require("zlib");
        this.childProcess = require("child_process");
        this.https = require("https");
        this.http = require("http");

        this.file = null;
        this.buffer = null;
        this.truncated = false;
        this.rawText = null;
        this.state = null;
        this.activeTab = "verdict";
        this.stringFilter = "all";
        this.monitorTimer = null;
        this.watchTimer = null;
        this.watchPid = null;
        this.watchLog = [];
        this.interceptor = null;
        this.interceptEnabled = false;
        this.interceptBody = JSON.stringify({ status: "ok", config: { license: "VALID", expiry: "2099-12-31" } }, null, 2);

        this.root = null;
        this._buildUi();
    }

    /* ============================================================
     * UI shell
     * ============================================================ */

    _buildUi() {
        const root = document.createElement("div");
        root.id = "legion_analyzer";
        root.className = "legion_view legion_view_hidden";
        root.innerHTML =
            '<div id="legion_analyzer_drop" class="legion_dropzone">' +
                '<div class="legion_drop_icon">▚</div>' +
                '<div class="legion_drop_text">' +
                    '<b>ПЕРЕТАЩИТЕ ФАЙЛ СЮДА</b>' +
                    '<span>или выберите через диалог · PE, скрипты, архивы, документы</span>' +
                '</div>' +
                '<button type="button" id="legion_analyzer_pick">ВЫБРАТЬ ФАЙЛ</button>' +
            '</div>' +
            '<div id="legion_analyzer_filebar">' +
                '<div id="legion_file_name">ФАЙЛ НЕ ВЫБРАН</div>' +
                '<div id="legion_file_meta">—</div>' +
                '<div id="legion_file_hashes"></div>' +
            '</div>' +
            '<div id="legion_analyzer_tabs">' +
                '<button data-atab="verdict" class="active">ВЕРДИКТ</button>' +
                '<button data-atab="process">ПРОЦЕССЫ / ПОТОКИ</button>' +
                '<button data-atab="pe">PE / СТРУКТУРА</button>' +
                '<button data-atab="sast">SAST</button>' +
                '<button data-atab="decoder">ДЕКОДЕР</button>' +
            '</div>' +
            '<div id="legion_analyzer_body">' +
                '<section class="legion_apane" data-pane="verdict"><div id="legion_verdict_pane" class="legion_pane_scroll"><div class="legion_empty">Выберите файл для анализа.</div></div></section>' +
                '<section class="legion_apane legion_apane_hidden" data-pane="process"><div id="legion_process_pane" class="legion_pane_scroll"></div></section>' +
                '<section class="legion_apane legion_apane_hidden" data-pane="pe"><div id="legion_pe_pane" class="legion_pane_scroll"></div></section>' +
                '<section class="legion_apane legion_apane_hidden" data-pane="sast"><div id="legion_sast_pane" class="legion_pane_scroll"></div></section>' +
                '<section class="legion_apane legion_apane_hidden" data-pane="decoder"><div id="legion_decoder_pane" class="legion_pane_scroll"></div></section>' +
            '</div>';

        const center = document.getElementById("ui_center");
        const bottom = document.getElementById("ui_center_bottom");
        if (center) center.insertBefore(root, bottom || null);
        else document.body.appendChild(root);
        this.root = root;

        root.querySelectorAll("button[data-atab]").forEach(btn => {
            btn.addEventListener("click", () => {
                this.activeTab = btn.dataset.atab;
                root.querySelectorAll("button[data-atab]").forEach(b => b.classList.toggle("active", b === btn));
                root.querySelectorAll(".legion_apane").forEach(p => {
                    p.classList.toggle("legion_apane_hidden", p.dataset.pane !== this.activeTab);
                });
                if (window.audioManager) window.audioManager.click.play();
                if (this.activeTab === "process") this._startMonitor();
                if (this.activeTab === "decoder") this._renderDecoder();
            });
        });

        const pick = root.querySelector("#legion_analyzer_pick");
        pick.addEventListener("click", async () => {
            try {
                const remote = require("@electron/remote");
                const r = await remote.dialog.showOpenDialog({
                    title: "Выберите файл для анализа",
                    properties: ["openFile"],
                    filters: [
                        { name: "Все файлы", extensions: ["*"] },
                        { name: "Исполняемые", extensions: ["exe", "dll", "sys", "scr", "msi", "bat", "cmd", "ps1", "vbs", "js"] }
                    ]
                });
                if (!r.canceled && r.filePaths[0]) this.openFile(r.filePaths[0]);
            } catch (e) {
                this.core.notify({ title: "ДИАЛОГ", message: "Не удалось открыть диалог: " + e.message, critical: true });
            }
        });

        const drop = root.querySelector("#legion_analyzer_drop");
        drop.addEventListener("dragover", e => {
            e.preventDefault();
            e.stopPropagation();
            drop.classList.add("legion_drop_hot");
        });
        drop.addEventListener("dragleave", () => drop.classList.remove("legion_drop_hot"));
        drop.addEventListener("drop", e => {
            e.preventDefault();
            e.stopPropagation();
            drop.classList.remove("legion_drop_hot");
            const f = e.dataTransfer.files && e.dataTransfer.files[0];
            if (f && f.path) this.openFile(f.path);
            else this.core.notify({ title: "ФАЙЛ", message: "Не удалось получить путь файла." });
        });
        // Prevent the browser from navigating away when a file misses the zone.
        window.addEventListener("dragover", e => e.preventDefault());
        window.addEventListener("drop", e => e.preventDefault());
    }

    onShow() {
        if (!this.file) {
            const drop = this.root && this.root.querySelector("#legion_analyzer_drop");
            if (drop) drop.classList.add("legion_drop_pulse");
            setTimeout(() => drop && drop.classList.remove("legion_drop_pulse"), 1600);
        }
        if (this.activeTab === "process" && this.file) this._startMonitor();
    }

    _switchTab(tab) {
        if (!this.root) return;
        const btn = this.root.querySelector('button[data-atab="' + tab + '"]');
        if (btn) btn.click();
    }

    /* ============================================================
     * Load + orchestration
     * ============================================================ */

    async openFile(file) {
        if (!file) return;
        let p;
        try { p = this.path.resolve(String(file)); } catch (e) { return; }
        let st;
        try {
            st = this.fs.statSync(p);
        } catch (e) {
            this.core.notify({ title: "ФАЙЛ НЕ НАЙДЕН", message: p, critical: true });
            return;
        }
        if (st.isDirectory()) {
            this.core.notify({ title: "ЭТО ПАПКА", message: "Выберите файл. Для папки используйте проводник.", critical: false });
            return;
        }

        this.file = p;
        this.state = null;
        this.rawText = null;
        this.truncated = false;
        this.stringFilter = "all";
        this._setFileBar(st);
        const verdict = this.root.querySelector("#legion_verdict_pane");
        if (verdict) verdict.innerHTML = '<div class="legion_loading">ЧТЕНИЕ ФАЙЛА И СТАТИЧЕСКИЙ АНАЛИЗ…<span></span></div>';
        this._switchTab("verdict");

        try {
            const cap = 64 * 1024 * 1024;
            if (st.size > cap) {
                const fd = this.fs.openSync(p, "r");
                const b = LegionBuffer.alloc(cap);
                this.fs.readSync(fd, b, 0, cap, 0);
                this.fs.closeSync(fd);
                this.buffer = b;
                this.truncated = true;
            } else {
                this.buffer = this.fs.readFileSync(p);
            }
        } catch (e) {
            this.core.notify({ title: "ОШИБКА ЧТЕНИЯ", message: e.message, critical: true });
            return;
        }

        await this._runAnalysis();
    }

    _setFileBar(st) {
        const name = this.root.querySelector("#legion_file_name");
        const meta = this.root.querySelector("#legion_file_meta");
        const hashes = this.root.querySelector("#legion_file_hashes");
        if (name) name.textContent = this.path.basename(this.file).toUpperCase();
        if (meta) {
            meta.textContent = this.core.formatBytes(st.size) + " · " + new Date(st.mtimeMs).toLocaleString("ru-RU") +
                (this.truncated ? " · анализ первых 64 МБ" : "");
        }
        if (hashes) hashes.innerHTML = "";
    }

    async _runAnalysis() {
        const st = this.fs.statSync(this.file);
        const buf = this.buffer;
        const md5 = this.crypto.createHash("md5").update(buf).digest("hex");
        const sha1 = this.crypto.createHash("sha1").update(buf).digest("hex");
        const sha256 = this.crypto.createHash("sha256").update(buf).digest("hex");

        const magic = this._magic(buf, this.file);
        const strings = this._extractStrings(buf);
        const textLike = this._looksTextual(buf);
        const text = textLike ? buf.toString("utf8") : null;
        const pe = this._parsePE(buf);
        const imports = pe ? this._parseImports(buf, pe) : [];
        const sections = pe ? this._parseSections(buf, pe) : [];

        this.rawText = text;
        const s = {
            file: this.file,
            stat: st, md5, sha1, sha256, magic, strings, text, pe, imports, sections,
            entropy: this._entropy(buf),
            urls: this._extractUrls(strings, text),
            ips: this._extractIps(strings, text),
            paths: this._extractPaths(strings, text),
            registry: this._extractRegistry(strings, text),
            commands: this._extractCommands(strings, text),
            tokens: this._extractTokens(strings, text),
            mutexes: this._extractMutexes(strings),
            families: [],
            loader: null,
            exfil: [],
            geo: [],
            dangerImports: [],
            sast: [],
            risk: 0,
            bars: { packing: 0, inject: 0, c2: 0, theft: 0, autorun: 0 },
            signature: "Unknown",
            signatureSigner: "",
            packer: null,
            entryPointOffset: pe ? pe.entryPointOffset : null
        };

        s.families = this._detectFamilies(strings, s.mutexes);
        s.dangerImports = this._groupDangerImports(imports);
        s.packer = this._detectPacker(pe, sections, strings, s.entropy);
        s.loader = this._detectLoader(strings, imports, s);
        s.exfil = this._buildExfil(s);
        s.sast = text ? this._runSast(text) : [];
        this._score(s);
        this.state = s;

        this._renderFileBar(sha256);
        this._renderVerdict();
        this._renderPE();
        this._renderSast();
        this._renderDecoder();
        this._startMonitor();

        if (this.core.isWindows) {
            this._signature(this.file).then(sig => {
                if (!this.state) return;
                this.state.signature = sig.status;
                this.state.signatureSigner = sig.signer;
                this._score(this.state);
                this._renderVerdict();
                this._renderPE();
            }).catch(() => {});
        }

        this._resolveGeo().then(() => {
            if (this.state) this._renderVerdict();
        }).catch(() => {});

        this.core.termLog("АНАЛИЗ " + this.path.basename(this.file), [
            "Размер: " + this.core.formatBytes(st.size),
            "SHA-256: " + sha256,
            "Тип: " + magic.label,
            "Риск: " + s.risk + "%",
            "Семейство: " + (s.families.length ? s.families.map(f => f.name).join(", ") : "не определено")
        ]);
    }

    _renderFileBar(sha256) {
        const hashes = this.root.querySelector("#legion_file_hashes");
        if (!hashes || !this.state) return;
        hashes.innerHTML =
            '<span data-copy="' + this.state.md5 + '">MD5 ' + this.state.md5 + '</span>' +
            '<span data-copy="' + this.state.sha1 + '">SHA-1 ' + this.state.sha1 + '</span>' +
            '<span data-copy="' + sha256 + '">SHA-256 ' + sha256 + '</span>';
        hashes.querySelectorAll("[data-copy]").forEach(el => {
            el.addEventListener("click", () => this.core.copy(el.dataset.copy));
        });
    }

    async _signature(file) {
        try {
            const d = await this.core.psJson(
                "$s=Get-AuthenticodeSignature -FilePath '" + String(file).replace(/'/g, "''") + "' -ErrorAction Stop;" +
                "[PSCustomObject]@{status=$s.Status.ToString();signer=if($s.SignerCertificate){$s.SignerCertificate.Subject}else{''}} | ConvertTo-Json -Compress",
                12000
            );
            return { status: (d && d.status) || "Unknown", signer: (d && d.signer) || "" };
        } catch (e) {
            return { status: "Unknown", signer: "" };
        }
    }

    /* ============================================================
     * Low-level parsing
     * ============================================================ */

    _looksTextual(buf) {
        const n = Math.min(buf.length, 8192);
        if (!n) return false;
        let bad = 0;
        for (let i = 0; i < n; i++) {
            const b = buf[i];
            if (b === 0) return false;
            if (b < 9 || (b > 13 && b < 32)) bad++;
        }
        return bad / n < 0.03;
    }

    _magic(buf, file) {
        const hex = buf.slice(0, 16).toString("hex").toUpperCase();
        const ascii = buf.slice(0, 16).toString("latin1");
        if (buf.length > 2 && buf[0] === 0x4d && buf[1] === 0x5a) {
            return { label: "PE / MZ (Windows executable)", kind: "pe" };
        }
        if (hex.startsWith("7F454C46")) return { label: "ELF", kind: "elf" };
        if (hex.startsWith("504B0304") || hex.startsWith("504B0506")) return { label: "ZIP / JAR / DOCX", kind: "zip" };
        if (hex.startsWith("52617221")) return { label: "RAR", kind: "rar" };
        if (hex.startsWith("377ABCAF271C")) return { label: "7-Zip", kind: "7z" };
        if (ascii.startsWith("%PDF")) return { label: "PDF", kind: "pdf" };
        if (hex.startsWith("D0CF11E0A1B11AE1")) return { label: "OLE (DOC/XLS/MSI)", kind: "ole" };
        if (hex.startsWith("1F8B")) return { label: "GZIP", kind: "gzip" };
        if (hex.startsWith("4D5A")) return { label: "MZ", kind: "mz" };
        if (this._looksTextual(buf)) {
            const head = buf.slice(0, 200).toString("utf8").trim();
            if (head.startsWith("#!")) return { label: "Скрипт (" + head.split(/\s+/)[0] + ")", kind: "script" };
            return { label: "Текст / скрипт", kind: "text" };
        }
        return { label: "Неизвестный бинарный формат", kind: "bin" };
    }

    _entropy(buf) {
        if (!buf.length) return 0;
        const counts = new Array(256).fill(0);
        const n = Math.min(buf.length, 2 * 1024 * 1024);
        for (let i = 0; i < n; i++) counts[buf[i]]++;
        let e = 0;
        for (let i = 0; i < 256; i++) {
            const p = counts[i] / n;
            if (p > 0) e -= p * Math.log2(p);
        }
        return e;
    }

    _extractStrings(buf) {
        const out = new Set();
        const max = Math.min(buf.length, 8 * 1024 * 1024);
        // ASCII
        let cur = "";
        for (let i = 0; i < max; i++) {
            const c = buf[i];
            if (c >= 32 && c <= 126) {
                cur += String.fromCharCode(c);
            } else {
                if (cur.length >= 4) out.add(cur);
                cur = "";
            }
            if (out.size > 40000) break;
        }
        if (cur.length >= 4) out.add(cur);

        // UTF-16LE
        cur = "";
        for (let i = 0; i + 1 < max; i += 2) {
            const lo = buf[i], hi = buf[i + 1];
            if (hi === 0 && lo >= 32 && lo <= 126) {
                cur += String.fromCharCode(lo);
            } else {
                if (cur.length >= 4) out.add(cur);
                cur = "";
            }
            if (out.size > 70000) break;
        }
        if (cur.length >= 4) out.add(cur);
        return Array.from(out);
    }

    _rvaToOffset(rva, pe) {
        if (!pe) return null;
        for (const sec of pe.sectionHeaders) {
            if (rva >= sec.virtualAddress && rva < sec.virtualAddress + Math.max(sec.virtualSize, sec.rawSize)) {
                return sec.rawPtr + (rva - sec.virtualAddress);
            }
        }
        if (rva < pe.sizeOfHeaders) return rva;
        return null;
    }

    _parsePE(buf) {
        if (buf.length < 0x40 || buf[0] !== 0x4d || buf[1] !== 0x5a) return null;
        try {
            const e_lfanew = buf.readUInt32LE(0x3c);
            if (e_lfanew + 24 > buf.length || buf.toString("latin1", e_lfanew, e_lfanew + 4) !== "PE\u0000\u0000") return null;
            const machine = buf.readUInt16LE(e_lfanew + 4);
            const numberOfSections = buf.readUInt16LE(e_lfanew + 6);
            const timestamp = buf.readUInt32LE(e_lfanew + 8);
            const sizeOfOptionalHeader = buf.readUInt16LE(e_lfanew + 20);
            const characteristics = buf.readUInt16LE(e_lfanew + 22);
            const opt = e_lfanew + 24;
            const magic = buf.readUInt16LE(opt);
            const pe32plus = magic === 0x20b;
            const addressOfEntryPoint = buf.readUInt32LE(opt + 16);
            const imageBase = pe32plus ? Number(buf.readBigUInt64LE(opt + 24)) : buf.readUInt32LE(opt + 28);
            const sizeOfHeaders = buf.readUInt32LE(opt + 60);
            const subsystem = buf.readUInt16LE(opt + 68);
            const dllCharacteristics = buf.readUInt16LE(opt + 70);
            const dataDirOff = opt + (pe32plus ? 112 : 96);
            const importRva = dataDirOff + 8 <= buf.length ? buf.readUInt32LE(dataDirOff + 8) : 0;

            const machineName = {
                0x14c: "x86 (32-bit)", 0x8664: "x64 (64-bit)", 0xaa64: "ARM64", 0x1c0: "ARM"
            }[machine] || ("0x" + machine.toString(16));

            const sectionHeaders = [];
            const secOff = opt + sizeOfOptionalHeader;
            for (let i = 0; i < numberOfSections; i++) {
                const o = secOff + i * 40;
                if (o + 40 > buf.length) break;
                const name = buf.toString("latin1", o, o + 8).replace(/\0+$/, "");
                const virtualSize = buf.readUInt32LE(o + 8);
                const virtualAddress = buf.readUInt32LE(o + 12);
                const rawSize = buf.readUInt32LE(o + 16);
                const rawPtr = buf.readUInt32LE(o + 20);
                const chars = buf.readUInt32LE(o + 36);
                sectionHeaders.push({
                    name: name || "(без имени)", virtualSize, virtualAddress, rawSize, rawPtr, chars,
                    read: !!(chars & 0x40000000), write: !!(chars & 0x80000000), execute: !!(chars & 0x20000000)
                });
            }

            const pe = {
                e_lfanew, machine: machineName, numberOfSections, timestamp, characteristics,
                magic: pe32plus ? "PE32+" : "PE32", addressOfEntryPoint, imageBase, sizeOfHeaders,
                subsystem: { 1: "NATIVE", 2: "WINDOWS GUI", 3: "WINDOWS CONSOLE", 9: "WINDOWS CE", 10: "EFI" }[subsystem] || subsystem,
                dllCharacteristics, sectionHeaders, importRva, sizeOfOptionalHeader,
                entryPointOffset: this._rvaToOffset(addressOfEntryPoint, { sectionHeaders, sizeOfHeaders })
            };
            return pe;
        } catch (e) {
            return null;
        }
    }

    _parseSections(buf, pe) {
        return pe.sectionHeaders.map(sec => {
            const start = sec.rawPtr;
            const end = Math.min(buf.length, sec.rawPtr + sec.rawSize);
            const chunk = start < end ? buf.slice(start, end) : LegionBuffer.alloc(0);
            return Object.assign({}, sec, {
                entropy: chunk.length ? this._entropy(chunk) : 0,
                readable: start < buf.length && sec.rawSize > 0
            });
        });
    }

    _parseImports(buf, pe) {
        const out = [];
        if (!pe || !pe.importRva) return out;
        let off = this._rvaToOffset(pe.importRva, pe);
        if (off === null) return out;
        const pe32plus = pe.magic === "PE32+";
        try {
            for (let d = 0; d < 128; d++) {
                const o = off + d * 20;
                if (o + 20 > buf.length) break;
                const originalFirstThunk = buf.readUInt32LE(o);
                const nameRva = buf.readUInt32LE(o + 12);
                const firstThunk = buf.readUInt32LE(o + 16);
                if (!nameRva && !firstThunk) break;
                const nameOff = this._rvaToOffset(nameRva, pe);
                if (nameOff === null || nameOff >= buf.length) continue;
                let endName = nameOff;
                while (endName < buf.length && buf[endName] !== 0 && endName - nameOff < 256) endName++;
                const dll = buf.toString("latin1", nameOff, endName);
                const thunkRva = originalFirstThunk || firstThunk;
                let thunkOff = this._rvaToOffset(thunkRva, pe);
                const funcs = [];
                if (thunkOff !== null) {
                    for (let t = 0; t < 512; t++) {
                        const to = thunkOff + t * (pe32plus ? 8 : 4);
                        if (to + (pe32plus ? 8 : 4) > buf.length) break;
                        const val = pe32plus ? Number(buf.readBigUInt64LE(to)) : buf.readUInt32LE(to);
                        if (!val) break;
                        const ordinal = pe32plus ? !!(val & 0x8000000000000000) : !!(val & 0x80000000);
                        if (ordinal) {
                            funcs.push("Ordinal_" + (val & 0xffff));
                            continue;
                        }
                        const fOff = this._rvaToOffset(val, pe);
                        if (fOff === null || fOff + 2 > buf.length) continue;
                        let fe = fOff + 2;
                        while (fe < buf.length && buf[fe] !== 0 && fe - fOff < 256) fe++;
                        funcs.push(buf.toString("latin1", fOff + 2, fe));
                    }
                }
                out.push({ dll, functions: funcs });
            }
        } catch (e) {}
        return out;
    }

    _groupDangerImports(imports) {
        const groups = {
            "Инжект / память": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection", "QueueUserAPC", "SetThreadContext", "NtCreateThreadEx", "RtlCreateUserThread", "VirtualProtectEx"],
            "Кража данных": ["GetAsyncKeyState", "GetKeyboardState", "OpenProcess", "ReadProcessMemory", "MiniDumpWriteDump", "CryptUnprotectData", "GetClipboardData", "SetWindowsHookEx"],
            "Сеть / C2": ["InternetOpen", "InternetOpenUrl", "HttpSendRequest", "WinHttpOpen", "WinHttpSendRequest", "URLDownloadToFile", "WSAStartup", "connect", "send", "recv", "WSASocket"],
            "Обход защиты": ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "GetTickCount", "Sleep", "VirtualProtect", "LoadLibrary", "GetProcAddress"],
            "Запуск / персистентность": ["CreateProcess", "ShellExecute", "WinExec", "RegSetValue", "RegCreateKey", "CreateService", "StartService", "SetWindowsHookEx"]
        };
        const flat = [];
        imports.forEach(imp => imp.functions.forEach(fn => flat.push({ dll: imp.dll, fn })));
        return Object.keys(groups).map(name => {
            const hits = flat.filter(x => groups[name].some(d => x.fn.toLowerCase() === d.toLowerCase()));
            return { name, hits };
        }).filter(g => g.hits.length);
    }

    _detectPacker(pe, sections, strings, entropy) {
        if (!pe) return null;
        const names = sections.map(s => s.name.toLowerCase());
        const signals = [];
        if (names.some(n => n.startsWith("upx"))) signals.push("UPX");
        if (names.some(n => n.includes("vmp") || n === ".vmp0" || n === ".vmp1")) signals.push("VMProtect");
        if (names.some(n => n.includes("themida") || n.includes("winlice"))) signals.push("Themida");
        if (names.some(n => n.includes("mpress"))) signals.push("MPRESS");
        if (names.some(n => n.includes("petite") || n.includes("aspack") || n.includes("fsg"))) signals.push("ASPack/Petite");
        if (strings.some(s => s.includes("PyInstaller") || s.includes("MEIPASS"))) signals.push("PyInstaller");
        if (strings.some(s => s.includes("Go build ID") || s.includes("go1.2"))) signals.push("Go");
        if (strings.some(s => s.includes("rustc") || s.includes("core::panicking"))) signals.push("Rust");
        if (strings.some(s => s.includes("mscoree.dll") || s.includes("_CorExeMain"))) signals.push(".NET");
        if (entropy > 7.2 && !signals.length) signals.push("Высокая энтропия (упаковано?)");
        const maxSecEntropy = sections.reduce((m, s) => Math.max(m, s.entropy), 0);
        if (maxSecEntropy > 7.2 && !signals.includes("Высокая энтропия (упаковано?)")) signals.push("Энтропия секции " + maxSecEntropy.toFixed(2));
        return signals.length ? signals : null;
    }
}

Object.assign(LegionAnalyzer.prototype, {
    /* ============================================================
     * Indicator extraction
     * ============================================================ */

    _uniq(arr, n) {
        return Array.from(new Set(arr.filter(Boolean))).slice(0, n || 300);
    },

    _extractUrls(strings, text) {
        const src = (text || "") + "\n" + strings.join("\n");
        const out = [];
        const re = /https?:\/\/[^\s"'<>\]\)}]{4,300}/gi;
        let m;
        while ((m = re.exec(src)) && out.length < 400) {
            let u = m[0].replace(/[.,;:]+$/, "");
            if (!/^https?:\/\/[a-z0-9.-]+/i.test(u)) continue;
            out.push(u);
        }
        return this._uniq(out, 300);
    },

    _extractIps(strings, text) {
        const src = (text || "") + "\n" + strings.join("\n");
        const out = [];
        const re = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
        let m;
        while ((m = re.exec(src)) && out.length < 400) {
            const ip = m[0];
            if (ip.split(".").some(x => Number(x) > 255)) continue;
            out.push(ip);
        }
        return this._uniq(out, 200);
    },

    _extractPaths(strings, text) {
        const src = (text || "") + "\n" + strings.join("\n");
        const out = [];
        const re = /(?:[A-Za-z]:\\|%[A-Za-z_]+%\\|\\\\)[^\s"'<>|*?\r\n]{2,260}/g;
        let m;
        while ((m = re.exec(src)) && out.length < 500) {
            let p = m[0].replace(/[.,;:]+$/, "").replace(/\\\\/g, "\\");
            if (p.length < 4) continue;
            const low = p.toLowerCase();
            let action = "ДОСТУП";
            if (/login data|cookies|web data|wallet|seed|tdata|local state|key4\.db|logins\.json/.test(low)) action = "КРАЖА";
            else if (/\\temp\\|\\appdata\\|\\downloads\\|\\programdata\\/.test(low)) action = "ЗАПИСЬ / ЗАПУСК";
            else if (/\\startup\\|\\tasks\\|\\run\\b/.test(low)) action = "АВТОЗАПУСК";
            else if (/\.(exe|dll|scr|bat|cmd|ps1|vbs|js)$/.test(low)) action = "ЗАПУСК";
            else if (/\.(doc|docx|xls|xlsx|pdf|jpg|png|zip|rar|7z)$/.test(low)) action = "ШИФРОВАНИЕ";
            out.push({ value: p, action, line: this._lineOf(src, p) });
        }
        const seen = new Set();
        return out.filter(x => {
            const k = x.value.toLowerCase();
            if (seen.has(k)) return false;
            seen.add(k);
            return true;
        }).slice(0, 200);
    },

    _extractRegistry(strings, text) {
        const src = (text || "") + "\n" + strings.join("\n");
        const out = [];
        const re = /HK(?:LM|CU|CR|U|EY_CLASSES_ROOT|EY_CURRENT_USER|EY_LOCAL_MACHINE)\\[^\s"'<>|]{3,260}/g;
        let m;
        while ((m = re.exec(src)) && out.length < 300) {
            let key = m[0].replace(/[.,;:]+$/, "");
            let action = "ЗАПИСЬ";
            if (/\\run\b|\\runonce\b|startup/i.test(key)) action = "АВТОЗАПУСК";
            else if (/\\services\\|winlogon|image file execution/i.test(key)) action = "ЗАКРЕПЛЕНИЕ";
            else if (/\\currentversion\\explorer\\/i.test(key)) action = "ИЗМЕНЕНИЕ";
            out.push({ value: key, action, line: this._lineOf(src, key) });
        }
        return this._uniq(out.map(x => x.value), 150).map(v => out.find(x => x.value === v));
    },

    _extractCommands(strings, text) {
        const src = (text || "") + "\n" + strings.join("\n");
        const patterns = [
            { re: /powershell(?:\.exe)?[^\r\n"'<>]{0,220}/gi, label: "PowerShell" },
            { re: /cmd(?:\.exe)?\s+\/c[^\r\n"'<>]{0,220}/gi, label: "CMD /C" },
            { re: /(?:wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin)(?:\.exe)?[^\r\n"'<>]{0,180}/gi, label: "LOLBin" },
            { re: /schtasks(?:\.exe)?[^\r\n"'<>]{0,180}/gi, label: "Планировщик" },
            { re: /reg\s+add[^\r\n"'<>]{0,180}/gi, label: "Реестр" },
            { re: /vssadmin(?:\.exe)?\s+delete\s+shadows[^\r\n"'<>]{0,120}/gi, label: "Удаление теней" },
            { re: /(?:wbadmin|bcdedit)[^\r\n"'<>]{0,180}/gi, label: "Отключение восстановления" },
            { re: /net\s+(?:user|localgroup)[^\r\n"'<>]{0,160}/gi, label: "Учётные записи" },
            { re: /netsh\s+advfirewall[^\r\n"'<>]{0,180}/gi, label: "Брандмауэр" }
        ];
        const out = [];
        patterns.forEach(pt => {
            let m;
            while ((m = pt.re.exec(src)) && out.length < 160) {
                const value = m[0].trim().slice(0, 260);
                if (value.length < 4) continue;
                out.push({ value, label: pt.label, line: this._lineOf(src, value) });
            }
        });
        const seen = new Set();
        return out.filter(x => {
            const k = x.value.toLowerCase();
            if (seen.has(k)) return false;
            seen.add(k);
            return true;
        }).slice(0, 120);
    },

    _extractTokens(strings, text) {
        const src = (text || "") + "\n" + strings.join("\n");
        const patterns = [
            { type: "Discord webhook", re: /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/[^\s"'<>]{20,200}/gi },
            { type: "Telegram bot", re: /\b\d{8,10}:[A-Za-z0-9_-]{35}\b/g },
            { type: "AWS key", re: /\bAKIA[0-9A-Z]{16}\b/g },
            { type: "Google API", re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
            { type: "Private key", re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
            { type: "JWT", re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
            { type: "Пароль в коде", re: /(?:password|passwd|pwd)\s*[:=]\s*["'][^"']{4,80}["']/gi }
        ];
        const out = [];
        patterns.forEach(pt => {
            let m;
            while ((m = pt.re.exec(src)) && out.length < 120) {
                const v = m[0];
                out.push({
                    type: pt.type,
                    value: v,
                    masked: v.length > 22 ? v.slice(0, 10) + "…" + v.slice(-6) : v,
                    line: this._lineOf(src, v)
                });
            }
        });
        return out;
    },

    _extractMutexes(strings) {
        const out = strings.filter(s => {
            if (s.length < 5 || s.length > 220) return false;
            return /^(Global|Local)\\/i.test(s) || /mutex/i.test(s) || /^[{(]?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}[})]?$/i.test(s);
        });
        return this._uniq(out, 60);
    },

    _lineOf(src, needle) {
        if (!src || !needle) return null;
        const idx = src.indexOf(needle);
        if (idx < 0) return null;
        return src.slice(0, idx).split("\n").length;
    },

    /* ============================================================
     * Malware family / loader / exfil
     * ============================================================ */

    _detectFamilies(strings, mutexes) {
        const all = strings.join("\n").toLowerCase();
        const defs = [
            { name: "RedLine Stealer", markers: ["redline stealer", "redline", "scanning for wallets", "browser cookies", "\\login data", "getcookies", "discord tokens"], strong: "redline" },
            { name: "LummaC2", markers: ["lumma", "lummac2", "lumma stealer", "browser_stealer", "getkeylogger"], strong: "lumma" },
            { name: "Stealc", markers: ["stealc", "stealc stealer", "stealcpanel"], strong: "stealc" },
            { name: "Vidar", markers: ["vidar", "vidar stealer", "vidarpanel"], strong: "vidar" },
            { name: "Raccoon", markers: ["raccoon", "raccoon stealer", "raccoonpanel"], strong: "raccoon" },
            { name: "MetaStealer", markers: ["metastealer", "meta stealer", "meta_stealer"], strong: "metastealer" },
            { name: "AsyncRAT", markers: ["asyncrat", "asyncclient", "async server", "asyncrat-c-"], strong: "asyncrat" },
            { name: "NjRAT", markers: ["njrat", "nj rat", "bladepolice", "njratclient"], strong: "njrat" },
            { name: "DcRat", markers: ["dcrat", "dcratclient", "dc rat"], strong: "dcrat" },
            { name: "XWorm", markers: ["xworm", "xwormclient", "x-worm"], strong: "xworm" },
            { name: "Quasar RAT", markers: ["quasar", "quasarclient", "quasar server"], strong: "quasar" },
            { name: "AgentTesla", markers: ["agenttesla", "agent tesla", "agent_tesla"], strong: "agenttesla" }
        ];
        const found = [];
        defs.forEach(def => {
            const hits = def.markers.filter(m => all.includes(m));
            const strong = def.strong && all.includes(def.strong);
            if (hits.length >= 2 || strong) {
                let confidence = Math.min(98, 35 + hits.length * 18 + (strong ? 20 : 0));
                found.push({
                    name: def.name,
                    confidence,
                    evidence: hits.slice(0, 5),
                    mutex: mutexes.find(m => m.toLowerCase().includes(def.strong)) || null
                });
            }
        });
        return found.sort((a, b) => b.confidence - a.confidence).slice(0, 4);
    },

    _detectLoader(strings, imports, s) {
        const all = strings.join("\n").toLowerCase();
        const importNames = imports.reduce((a, i) => a.concat(i.functions.map(f => f.toLowerCase())), []);
        const download = [];
        const overwrite = [];
        const exec = [];

        ["urldownloadtofile", "winhttpopen", "winhttpsendrequest", "internetopenurl", "httpsendrequest", "webclient.downloadfile", "invoke-webrequest", "downloadstring", "certutil -urlcache", "bitsadmin /transfer"].forEach(k => {
            if (all.includes(k)) download.push(k);
        });
        ["getmodulefilename", "movefileex", "copyfile", "createfile", "setfileattributes", "_wfopen", "self-update", "selfupdate"].forEach(k => {
            if (all.includes(k)) overwrite.push(k);
        });
        ["shellexecute", "createprocess", "winexec", "start-process", "cmd.exe /c", "invoke-expression"].forEach(k => {
            if (all.includes(k)) exec.push(k);
        });

        const dlImports = importNames.filter(n => ["urldownloadtofilea", "urldownloadtofilew", "winhttpopen", "winhttpsendrequest", "internetopenurla", "internetopenurlw", "httpsendrequesta", "httpsendrequestw"].includes(n));
        const owImports = importNames.filter(n => ["getmodulefilenamea", "getmodulefilenamew", "movefileexa", "movefileexw", "copyfilea", "copyfilew"].includes(n));
        const exImports = importNames.filter(n => ["shellexecutea", "shellexecutew", "createprocessa", "createprocessw", "winexec"].includes(n));
        dlImports.forEach(x => download.push("IAT:" + x));
        owImports.forEach(x => overwrite.push("IAT:" + x));
        exImports.forEach(x => exec.push("IAT:" + x));

        const downloadUniq = this._uniq(download);
        const overwriteUniq = this._uniq(overwrite);
        const execUniq = this._uniq(exec);
        const active = downloadUniq.length > 0 && (overwriteUniq.length > 0 || execUniq.length > 0);
        return {
            active,
            selfUpdate: overwriteUniq.length > 0 && execUniq.length > 0 && downloadUniq.length > 0,
            download: downloadUniq,
            overwrite: overwriteUniq,
            exec: execUniq
        };
    },

    _buildExfil(s) {
        const rows = [];
        const endpointSeen = new Set();
        const add = (indicator, type, note) => {
            const key = type + "|" + indicator;
            if (endpointSeen.has(key)) return;
            endpointSeen.add(key);
            rows.push({ indicator, type, note: note || "" });
        };

        const webhook = s.tokens.filter(t => t.type === "Discord webhook" || t.type === "Telegram bot");
        webhook.forEach(t => add(t.value, t.type, "Приём stolen-данных"));

        s.urls.slice(0, 40).forEach(u => {
            let host = "";
            try { host = new URL(u).hostname; } catch (e) {}
            const lower = u.toLowerCase();
            let note = "Сетевой запрос";
            if (/gate|panel|c2|api|bot|webhook|upload|send|log/.test(lower)) note = "Похоже на C2 / приёмник";
            if (/discord|telegram/.test(lower)) note = "Эксфильтрация в мессенджер";
            add(u, "URL", note + (host ? " · " + host : ""));
        });
        s.ips.slice(0, 30).forEach(ip => {
            const priv = /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.|169\.254\.)/.test(ip);
            if (priv) return;
            add(ip, "IP", "Внешний адрес");
        });
        return rows.slice(0, 80);
    },

    async _resolveGeo() {
        if (!this.state) return;
        const dns = require("dns").promises;
        const targets = [];
        const hosts = [];
        this.state.urls.forEach(u => {
            try { hosts.push(new URL(u).hostname); } catch (e) {}
        });
        hosts.forEach(h => {
            if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h) && !targets.includes(h)) targets.push(h);
        });
        this.state.ips.forEach(ip => {
            if (!/^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.|169\.254\.)/.test(ip) && !targets.includes(ip)) targets.push(ip);
        });
        const domains = Array.from(new Set(hosts.filter(h =>
            !/^\d{1,3}(\.\d{1,3}){3}$/.test(h) && !/^(localhost|\.)/i.test(h)
        ))).slice(0, 5);
        for (const domain of domains) {
            try {
                const r = await dns.lookup(domain);
                if (r && r.address && !targets.includes(r.address)) targets.push(r.address);
            } catch (e) {}
        }
        const list = targets.slice(0, 6);
        const geo = await Promise.all(list.map(ip => this._geoLookup(ip)));
        if (this.state) this.state.geo = geo.filter(Boolean);
    },

    _geoLookup(ip) {
        return new Promise(resolve => {
            const req = this.https.get("https://ipwho.is/" + encodeURIComponent(ip) + "?lang=ru", { timeout: 7000 }, res => {
                let body = "";
                res.on("data", d => { body += d; if (body.length > 200000) req.destroy(); });
                res.on("end", () => {
                    try {
                        const j = JSON.parse(body);
                        if (j && j.success) {
                            resolve({ ip, country: j.country || "—", city: j.city || "—", org: (j.connection && j.connection.isp) || "—", lat: j.latitude, lon: j.longitude });
                        } else resolve(null);
                    } catch (e) { resolve(null); }
                });
            });
            req.on("timeout", () => { req.destroy(); resolve(null); });
            req.on("error", () => resolve(null));
        });
    },

    _score(s) {
        let risk = 0;
        if (s.pe) risk += 10;
        if (s.signature !== "Valid") risk += s.pe ? 12 : 4;
        if (s.entropy > 7.2) risk += 15;
        if (s.packer) risk += Math.min(20, 8 + s.packer.length * 6);
        if (s.sections.some(x => x.write && x.execute)) risk += 14;
        if (s.dangerImports.length) risk += Math.min(20, s.dangerImports.reduce((a, g) => a + g.hits.length, 0) * 2);
        if (s.families.length) risk += 30;
        if (s.tokens.length) risk += 12;
        if (s.registry.some(r => r.action === "АВТОЗАПУСК")) risk += 10;
        if (s.commands.some(c => /vssadmin|bcdedit|wbadmin/.test(c.value))) risk += 18;
        if (s.exfil.length) risk += 8;
        if (s.sast.some(x => x.severity === "critical")) risk += 15;
        if (s.loader && s.loader.active) risk += 12;
        risk = Math.max(0, Math.min(100, Math.round(risk)));
        s.risk = risk;

        const theftWords = ["login data", "cookies", "wallet", "seed", "tdata", "password", "token", "keylog", "clipboard"];
        const theftHits = theftWords.filter(w => s.strings.some(x => x.toLowerCase().includes(w))).length;

        s.bars = {
            packing: Math.min(100, (s.entropy > 7.2 ? 40 : 0) + (s.packer ? 35 : 0) + (s.sections.some(x => x.write && x.execute) ? 25 : 0) + (s.pe && s.signature !== "Valid" ? 10 : 0)),
            inject: Math.min(100, s.dangerImports.filter(g => /Инжект|Обход/.test(g.name)).reduce((a, g) => a + g.hits.length * 14, 0)),
            c2: Math.min(100, (s.urls.length ? 25 : 0) + (s.exfil.length ? 25 : 0) + (s.dangerImports.some(g => /Сеть/.test(g.name)) ? 30 : 0) + (s.commands.some(c => /PowerShell|CMD|LOLBin/i.test(c.label)) ? 20 : 0)),
            theft: Math.min(100, theftHits * 14 + (s.tokens.length ? 25 : 0) + (s.dangerImports.some(g => /Кража/.test(g.name)) ? 30 : 0) + (s.families.length ? 25 : 0)),
            autorun: Math.min(100, (s.registry.some(r => r.action === "АВТОЗАПУСК") ? 40 : 0) + (s.commands.some(c => /Планировщик|Реестр/.test(c.label)) ? 30 : 0) + (s.paths.some(p => p.action === "АВТОЗАПУСК") ? 20 : 0))
        };
    },
});

Object.assign(LegionAnalyzer.prototype, {
    /* ============================================================
     * VERDICT
     * ============================================================ */

    _sigRu(status) {
        return {
            Valid: "ДЕЙСТВИТЕЛЬНА",
            NotSigned: "НЕ ПОДПИСАН",
            Unknown: "НЕ ПРОВЕРЕНО",
            HashMismatch: "ХЕШ НЕ СОВПАЛ",
            NotTrusted: "НЕ ДОВЕРЕН",
            Incompatible: "НЕСОВМЕСТИМА"
        }[status] || String(status || "НЕ ПРОВЕРЕНО");
    },

    _riskColor(risk) {
        if (risk > 55) return "#ff2a5f";
        if (risk > 20) return "#ffd23f";
        const t = this.core.themeRGB();
        return "rgb(" + t.r + "," + t.g + "," + t.b + ")";
    },

    _renderVerdict() {
        const pane = this.root && this.root.querySelector("#legion_verdict_pane");
        const s = this.state;
        if (!pane) return;
        if (!s) {
            pane.innerHTML = '<div class="legion_empty">Выберите файл для анализа.</div>';
            return;
        }
        const esc = this.core.escape.bind(this.core);
        const color = this._riskColor(s.risk);
        const sigText = this._sigRu(s.signature);
        const sigDanger = s.signature !== "Valid";

        const bars = [
            ["УПАКОВКА / СКРЫТНОСТЬ", s.bars.packing],
            ["ИНЖЕКТ / ПАМЯТЬ", s.bars.inject],
            ["C2 / СЕТЬ", s.bars.c2],
            ["КРАЖА ДАННЫХ", s.bars.theft],
            ["АВТОЗАПУСК", s.bars.autorun]
        ].map(([label, val]) =>
            '<div class="legion_bar_row">' +
                '<div class="legion_bar_head"><span>' + label + '</span><b style="color:' + this._riskColor(val) + '">' + Math.round(val) + '%</b></div>' +
                '<div class="legion_bar"><i style="width:' + Math.max(2, Math.min(100, val)) + '%;background:' + this._riskColor(val) + '"></i></div>' +
            '</div>'
        ).join("");

        const familyHtml = s.families.length
            ? s.families.map(f =>
                '<div class="legion_family">' +
                    '<div class="legion_family_name">' + esc(f.name) + '<b>' + f.confidence + '%</b></div>' +
                    '<div class="legion_family_ev">' + esc(f.evidence.join(" · ")) + '</div>' +
                    (f.mutex ? '<div class="legion_family_mutex">Мьютекс: ' + esc(f.mutex) + '</div>' : '') +
                '</div>').join("")
            : '<div class="legion_ok">Семейство не определено. Сигнатуры RAT/стилеров не найдены.</div>';

        const loader = s.loader && s.loader.active
            ? '<div class="legion_warnbox">ОБНАРУЖЕН LOADER / SELF-UPDATE' +
                '<div class="legion_chips">' +
                    s.loader.download.slice(0, 4).map(x => '<span>ЗАГРУЗКА: ' + esc(x) + '</span>').join("") +
                    s.loader.overwrite.slice(0, 3).map(x => '<span>ПЕРЕЗАПИСЬ: ' + esc(x) + '</span>').join("") +
                    s.loader.exec.slice(0, 3).map(x => '<span>ЗАПУСК: ' + esc(x) + '</span>').join("") +
                '</div>' +
                (s.urls.length ? '<button class="legion_mini" data-head="' + esc(s.urls[0]) + '">ПРОВЕРИТЬ ДОСТУПНОСТЬ C2 (HEAD)</button>' : '') +
                '<div class="legion_head_result"></div>' +
              '</div>'
            : '<div class="legion_ok">Признаков загрузчика и самообновления нет.</div>';

        const exfilHtml = s.exfil.length
            ? s.exfil.slice(0, 24).map(e => {
                const host = (() => { try { return new URL(e.indicator).hostname; } catch (x) { return e.indicator; } })();
                const geo = (s.geo || []).find(g => g.ip === host || g.ip === e.indicator);
                return '<div class="legion_exfil_row">' +
                    '<div class="legion_exfil_main"><b>' + esc(e.type) + '</b><span>' + esc(e.indicator) + '</span>' +
                    '<i>' + esc(e.note) + '</i>' +
                    (geo ? '<em>' + esc(geo.country + " · " + geo.city + " · " + geo.org) + '</em>' : '<em>гео не определено</em>') +
                    '</div>' +
                    '<div class="legion_exfil_actions">' +
                        '<button class="legion_mini" data-geo="' + esc(host) + '">НА 3D ГЛОБУСЕ</button>' +
                        '<button class="legion_mini legion_danger" data-cut-remote="' + esc(host) + '">ОТРЕЗАТЬ</button>' +
                    '</div>' +
                '</div>';
            }).join("")
            : '<div class="legion_ok">Внешних приёмников не найдено.</div>';

        const zone = (title, items, cls) =>
            '<div class="legion_zone ' + cls + '">' +
                '<h5>' + title + '<span>' + items.length + '</span></h5>' +
                '<div class="legion_zone_items">' + (items.length ? items.join("") : '<div class="legion_zone_empty">пусто</div>') + '</div>' +
            '</div>';

        const fsItems = s.paths.slice(0, 18).map(p =>
            '<button class="legion_route" data-jump="' + esc(p.value) + '" data-line="' + (p.line || "") + '">' +
                '<span class="legion_badge">' + esc(p.action) + '</span>' +
                '<span class="legion_route_val">' + esc(p.value) + '</span>' +
                (p.line ? '<em>:' + p.line + '</em>' : '') +
            '</button>');
        const regItems = s.registry.slice(0, 18).map(r =>
            '<button class="legion_route" data-jump="' + esc(r.value) + '" data-line="' + (r.line || "") + '">' +
                '<span class="legion_badge">' + esc(r.action) + '</span>' +
                '<span class="legion_route_val">' + esc(r.value) + '</span>' +
                (r.line ? '<em>:' + r.line + '</em>' : '') +
            '</button>');
        const procItems = s.commands.slice(0, 18).map(c =>
            '<button class="legion_route" data-jump="' + esc(c.value) + '" data-line="' + (c.line || "") + '">' +
                '<span class="legion_badge">' + esc(c.label) + '</span>' +
                '<span class="legion_route_val">' + esc(c.value) + '</span>' +
                (c.line ? '<em>:' + c.line + '</em>' : '') +
            '</button>');
        const netItems = s.exfil.slice(0, 14).map(e =>
            '<button class="legion_route" data-geo="' + esc((() => { try { return new URL(e.indicator).hostname; } catch (x) { return e.indicator; } })()) + '">' +
                '<span class="legion_badge">' + esc(e.type) + '</span>' +
                '<span class="legion_route_val">' + esc(e.indicator) + '</span>' +
            '</button>');

        const locks = (window.legionDefense && window.legionDefense.targets) || { locks: [], bans: [], firewall: [] };
        const blockedRows = [].concat(
            locks.locks.map(l => '<div class="legion_blocked_row"><span>ACL ' + esc(l.path) + '</span><button class="legion_mini" data-unlock="' + esc(l.path) + '">СНЯТЬ</button></div>'),
            locks.bans.map(b => '<div class="legion_blocked_row"><span>IFEO ' + esc(b.name) + '</span><button class="legion_mini" data-unlock="' + esc(b.name) + '">СНЯТЬ</button></div>'),
            locks.firewall.map(f => '<div class="legion_blocked_row"><span>FIREWALL ' + esc(f.rule) + '</span><button class="legion_mini" data-unlock="' + esc(f.target) + '">СНЯТЬ</button></div>')
        ).slice(0, 30).join("");

        pane.innerHTML =
            '<div class="legion_verdict_top">' +
                '<div class="legion_panel legion_dial_panel">' +
                    '<div class="legion_panel_title">ИНДЕКС РИСКА</div>' +
                    '<canvas id="legion_dial" width="300" height="190"></canvas>' +
                    '<div class="legion_dial_caption" style="color:' + color + '">' +
                        (s.risk > 55 ? "ВЫСОКАЯ УГРОЗА" : s.risk > 20 ? "ПОДОЗРИТЕЛЬНО" : "ОТНОСИТЕЛЬНО ЧИСТО") +
                    '</div>' +
                    '<div class="legion_sigline ' + (sigDanger ? "legion_bad" : "legion_good") + '">ПОДПИСЬ: ' + esc(sigText) + '</div>' +
                    (s.signatureSigner ? '<div class="legion_signer">' + esc(s.signatureSigner) + '</div>' : '') +
                    '<div class="legion_file_kind">' + esc(s.magic.label) + ' · энтропия ' + s.entropy.toFixed(2) + '</div>' +
                '</div>' +
                '<div class="legion_panel legion_bars_panel">' +
                    '<div class="legion_panel_title">ПОВЕДЕНЧЕСКИЕ ШКАЛЫ</div>' + bars +
                    '<div class="legion_packinfo">Упаковщик: ' + esc(s.packer ? s.packer.join(", ") : "не обнаружен") + '</div>' +
                '</div>' +
                '<div class="legion_panel legion_family_panel">' +
                    '<div class="legion_panel_title">СЕМЕЙСТВО / МЬЮТЕКСЫ</div>' + familyHtml +
                '</div>' +
            '</div>' +
            '<div class="legion_panel legion_loader_panel"><div class="legion_panel_title">ЗАГРУЗЧИК / САМООБНОВЛЕНИЕ</div>' + loader + '</div>' +
            '<div class="legion_panel legion_exfil_panel"><div class="legion_panel_title">ТРЕКЕР ЭКСФИЛЬТРАЦИИ</div>' + exfilHtml + '</div>' +
            '<div class="legion_panel legion_route_panel">' +
                '<div class="legion_panel_title">КАРТА МАРШРУТА · 4 ЗОНЫ</div>' +
                '<div class="legion_zones">' +
                    zone("ФАЙЛОВАЯ СИСТЕМА", fsItems, "legion_zone_fs") +
                    zone("РЕЕСТР", regItems, "legion_zone_reg") +
                    zone("ПРОЦЕССЫ / КОМАНДЫ", procItems, "legion_zone_proc") +
                    zone("СЕТЬ / ЦЕПОЧКИ", netItems, "legion_zone_net") +
                '</div>' +
                '<div class="legion_route_hint">Клик по элементу открывает код на нужной строке, если путь ведёт в анализируемый скрипт.</div>' +
            '</div>' +
            '<div class="legion_panel legion_hardblock">' +
                '<div class="legion_panel_title">ЖЁСТКАЯ БЛОКИРОВКА</div>' +
                '<div class="legion_hard_actions">' +
                    '<button data-hard="net" class="legion_danger">ОТРЕЗАТЬ ИНЕТ</button>' +
                    '<button data-hard="freeze">ЗАМОРОЗИТЬ ФАЙЛ И ПАПКУ</button>' +
                    '<button data-hard="ban" class="legion_danger">БАН НА ЗАПУСК</button>' +
                    '<button data-hard="sanitize">ПЕРЕКОДИРОВАТЬ В БЕЗОПАСНЫЙ ФАЙЛ</button>' +
                '</div>' +
                '<div class="legion_blocked_list">' + (blockedRows || '<div class="legion_ok">Активных блокировок нет.</div>') + '</div>' +
            '</div>';

        this._drawDial(s.risk, color);
        this._bindVerdict(pane, s);
    },

    _drawDial(risk, color) {
        const canvas = this.root.querySelector("#legion_dial");
        if (!canvas) return;
        let ctx;
        try { ctx = canvas.getContext("2d"); } catch (e) { return; }
        if (!ctx) return;
        const w = canvas.width, h = canvas.height;
        ctx.clearRect(0, 0, w, h);
        const cx = w / 2, cy = h * 0.78, r = Math.min(w, h) * 0.62;
        const start = Math.PI * 0.78, end = Math.PI * 2.22;
        ctx.lineWidth = 14;
        ctx.lineCap = "butt";
        const t = this.core.themeRGB();
        ctx.strokeStyle = "rgba(" + t.r + "," + t.g + "," + t.b + ",0.14)";
        ctx.beginPath();
        ctx.arc(cx, cy, r, start, end);
        ctx.stroke();

        ctx.strokeStyle = color;
        ctx.shadowColor = color;
        ctx.shadowBlur = 14;
        ctx.beginPath();
        ctx.arc(cx, cy, r, start, start + (end - start) * (Math.max(0, Math.min(100, risk)) / 100));
        ctx.stroke();
        ctx.shadowBlur = 0;

        ctx.fillStyle = color;
        ctx.font = "bold 42px 'Fira Mono', monospace";
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText(risk + "%", cx, cy - 8);
        ctx.font = "10px 'Fira Mono', monospace";
        ctx.fillStyle = "rgba(" + t.r + "," + t.g + "," + t.b + ",0.7)";
        ctx.fillText("РИСК", cx, cy + 22);
    },

    _bindVerdict(pane, s) {
        pane.querySelectorAll("[data-geo]").forEach(btn => {
            btn.addEventListener("click", () => {
                if (btn.dataset.geo) this.core.geoToGlobe(btn.dataset.geo);
            });
        });
        pane.querySelectorAll("[data-jump]").forEach(btn => {
            btn.addEventListener("click", () => {
                const line = Number(btn.dataset.line) || null;
                this.core.openCode(this.file);
                if (line && this.core.explorer && typeof this.core.explorer.openPath === "function") {
                    setTimeout(() => this.core.explorer.openPath(this.file, line), 60);
                }
            });
        });
        pane.querySelectorAll("[data-head]").forEach(btn => {
            btn.addEventListener("click", () => {
                const box = pane.querySelector(".legion_head_result");
                this._headCheck(btn.dataset.head, box, 0);
            });
        });
        pane.querySelectorAll("[data-cut-remote]").forEach(btn => {
            btn.addEventListener("click", () => {
                this.core.confirm("ОТРЕЗАТЬ C2", "Заблокировать исходящие соединения с " + btn.dataset.cutRemote + " через брандмауэр Windows?", async () => {
                    const r = await this.core.defense.firewallBlockRemote(btn.dataset.cutRemote);
                    this.core.notify({ title: "C2", message: r.message, critical: !r.ok });
                });
            });
        });
        pane.querySelectorAll("[data-unlock]").forEach(btn => {
            btn.addEventListener("click", async () => {
                const r = await this.core.defense.unlockTarget(btn.dataset.unlock);
                this.core.notify({ title: "БЛОКИРОВКА СНЯТА", message: r.message });
                this._renderVerdict();
            });
        });
        pane.querySelectorAll("[data-hard]").forEach(btn => {
            btn.addEventListener("click", () => this._hardAction(btn.dataset.hard));
        });
    },

    async _hardAction(kind) {
        if (!this.file) return;
        if (kind === "net") {
            this.core.confirm("ОТРЕЗАТЬ ИНТЕРНЕТ", "Все входящие и исходящие соединения будут заблокированы политикой брандмауэра. Связь с сетью пропадёт до ручного восстановления.", async () => {
                if (!this.core.isAdmin) {
                    this.core.notify({ title: "НУЖЕН АДМИНИСТРАТОР", message: "Политику брандмауэра меняет только администратор.", critical: true });
                    return;
                }
                try {
                    await this.core.execFileP("netsh", ["advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,blockoutbound"], 20000);
                    this.core.termLog("netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound", "Сеть отрезана. Восстановление: netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound");
                    this.core.notify({ title: "ИНТЕРНЕТ ОТРЕЗАН", message: "Восстановить: netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound", critical: true, persistent: true });
                } catch (e) {
                    this.core.notify({ title: "ОШИБКА БРАНДМАУЭРА", message: e.message, critical: true });
                }
            });
            return;
        }
        if (kind === "freeze") {
            this.core.confirm("ЗАМОРОЗИТЬ ФАЙЛ", "icacls запретит запись, изменение и удаление для «Все». Системные каталоги пропускаются. Снять позже можно в списке блокировок.", async () => {
                const results = [];
                const r1 = await this.core.defense.lockPath(this.file, true);
                results.push(r1.message);
                const parent = this.path.dirname(this.file);
                if (parent && parent !== this.path.parse(parent).root) {
                    const r2 = await this.core.defense.lockPath(parent, true);
                    results.push(r2.message);
                }
                this.core.notify({ title: "ЗАМОРОЗКА", message: results.join(" · "), critical: !r1.ok });
                this._renderVerdict();
            });
            return;
        }
        if (kind === "ban") {
            this.core.confirm("БАН НА ЗАПУСК", "Процесс будет убит, путь заблокирован в брандмауэре, а имя внесено в IFEO Debugger. Снять — кнопкой в списке блокировок.", async () => {
                const name = this.path.basename(this.file);
                try {
                    const pids = await this.core.psJson(
                        "$p=Get-CimInstance Win32_Process -Filter \"Name='" + name.replace(/'/g, "''") + "'\";" +
                        "@($p | Where-Object { $_.ExecutablePath -eq '" + this.file.replace(/'/g, "''") + "' } | Select-Object -ExpandProperty ProcessId) | ConvertTo-Json -Compress",
                        12000
                    );
                    const arr = Array.isArray(pids) ? pids : (pids ? [pids] : []);
                    for (const pid of arr) await this.core.defense.killProcess(pid, true);
                } catch (e) {}
                const ban = await this.core.defense.banName(this.file);
                const fw = await this.core.defense.firewallBlockFile(this.file, true);
                this.core.notify({ title: "БАН НА ЗАПУСК", message: ban.message + " · " + fw.message, critical: !ban.ok });
                this._renderVerdict();
            });
            return;
        }
        if (kind === "sanitize") {
            this.core.confirm("ПЕРЕКОДИРОВАТЬ ФАЙЛ", "Будет создана безопасная копия: опасные вызовы заменены на [BLOCKED], ссылки — на hxxp, PE-заголовок обезврежен. Оригинал не изменяется.", async () => {
                const msg = await this.sanitizeToFile(this.file);
                this.core.notify({ title: "БЕЗОПАСНАЯ КОПИЯ", message: msg, persistent: true });
            });
        }
    },

    _headCheck(url, box, depth) {
        if (!box) return;
        if (depth > 2) {
            box.textContent = "Слишком много перенаправлений.";
            return;
        }
        let parsed;
        try { parsed = new URL(url); } catch (e) {
            box.textContent = "Некорректный URL.";
            return;
        }
        if (!/^https?:$/.test(parsed.protocol) || /^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(parsed.hostname)) {
            box.textContent = "HEAD-проверка разрешена только для внешних http(s)-адресов.";
            return;
        }
        box.textContent = "HEAD " + parsed.host + "…";
        const mod = parsed.protocol === "https:" ? this.https : this.http;
        const req = mod.request(parsed, { method: "HEAD", timeout: 8000, headers: { "User-Agent": "LEGION-UI/1.0" } }, res => {
            if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
                const next = new URL(res.headers.location, parsed).toString();
                box.textContent = "Редирект " + res.statusCode + " → " + next + "\n";
                this._headCheck(next, box, depth + 1);
                return;
            }
            box.textContent = "HTTP " + res.statusCode + " · " + (res.headers.server || "сервер не указан") +
                " · " + (res.headers["content-length"] || "?") + " байт\nC2 " + (res.statusCode < 400 ? "ДОСТУПЕН" : "недоступен / закрыт");
        });
        req.on("timeout", () => { req.destroy(); box.textContent = "Таймаут: " + parsed.host; });
        req.on("error", e => { box.textContent = "Ошибка: " + e.message; });
        req.end();
    },

    /* ============================================================
     * Sanitizer
     * ============================================================ */

    async sanitizeToFile(file) {
        if (!file) return "Файл не выбран.";
        const p = this.path.resolve(file);
        let buf;
        try { buf = this.fs.readFileSync(p); } catch (e) { return "Не удалось прочитать файл: " + e.message; }
        const dir = this.path.dirname(p);
        const base = this.path.basename(p, this.path.extname(p));
        const textual = this._looksTextual(buf);
        const safePath = this.path.join(dir, base + "_SAFE.txt");

        if (textual) {
            let text = buf.toString("utf8");
            let decoded = 0;
            const notes = [];
            const b64 = /[A-Za-z0-9+/]{60,}={0,2}/g;
            let m;
            while ((m = b64.exec(text)) && decoded < 6) {
                try {
                    const dec = LegionBuffer.from(m[0], "base64").toString("utf8");
                    const printable = dec.replace(/[^\x20-\x7E\u0400-\u04FF\r\n\t]/g, "");
                    if (printable.length > 12 && printable.length / dec.length > 0.7) {
                        notes.push("# РАСШИФРОВАННЫЙ ФРАГМЕНТ " + (decoded + 1) + ":\r\n# " + printable.slice(0, 800).replace(/\r?\n/g, "\r\n# "));
                        decoded++;
                    }
                } catch (e) {}
            }
            const before = text;
            text = text.replace(/\b(?:eval|exec|Invoke-Expression|IEX|loadstring|FromBase64String|DownloadString|Start-Process)\s*(?:\(|$)/gim, "[BLOCKED] ");
            text = text.replace(/\b(?:os\.system|subprocess\.(?:call|run|Popen)|child_process\.exec|shell\s*=\s*True)\b/gim, "[BLOCKED]");
            text = text.replace(/(-enc(?:odedcommand)?\s+)[A-Za-z0-9+/=]{20,}/gim, "$1[BLOCKED]");
            text = text.replace(/\b(cmd(?:\.exe)?\s+\/c)\b/gim, "[BLOCKED] $1");
            text = text.replace(/https?:\/\//gim, "hxxp://");
            const blockedCount = (before.length - text.length > 0 ? 1 : 0) + (before.match(/\b(?:eval|exec|IEX|Invoke-Expression|loadstring|DownloadString|os\.system|subprocess)\b/gim) || []).length;
            const header = "# LEGION-UI — БЕЗОПАСНАЯ КОПИЯ\r\n# Оригинал: " + p + "\r\n# Создано: " + new Date().toLocaleString("ru-RU") + "\r\n" +
                "# Опасные вызовы заменены на [BLOCKED], URL переписаны на hxxp, base64-фрагменты расшифрованы в комментарии.\r\n" +
                "# Файл не исполнять. Для изучения используйте проводник / код.\r\n\r\n";
            const tail = notes.length ? "\r\n\r\n# ==== РАСШИФРОВАННЫЕ ФРАГМЕНТЫ ====\r\n" + notes.join("\r\n\r\n") : "";
            try {
                this.fs.writeFileSync(safePath, header + text + tail, "utf8");
            } catch (e) {
                return "Не удалось записать безопасную копию: " + e.message;
            }
            this.core.termLog("EDEX-CLEAN " + p, ["Создано: " + safePath, "Заменено опасных вызовов: ~" + blockedCount, "Расшифровано base64-блоков: " + decoded]);
            return "Безопасная копия: " + safePath + " (опасных вызовов заменено: ~" + blockedCount + ", base64 расшифровано: " + decoded + ")";
        }

        const defangedPath = this.path.join(dir, base + ".defanged");
        const out = LegionBuffer.from(buf);
        if (out.length >= 2) {
            out[0] = 0x44; // D
            out[1] = 0x46; // F
        }
        const pe = this._parsePE(buf);
        if (pe && pe.entryPointOffset !== null && pe.entryPointOffset + 4 <= out.length) {
            out.writeUInt32LE(0, pe.entryPointOffset);
        }
        const strings = this._extractStrings(buf);
        const stringsPath = this.path.join(dir, base + "_STRINGS.txt");
        try {
            this.fs.writeFileSync(defangedPath, out);
            this.fs.writeFileSync(stringsPath,
                "LEGION-UI — строки обезвреженного файла\r\nОригинал: " + p + "\r\nSHA-256: " +
                this.crypto.createHash("sha256").update(buf).digest("hex") + "\r\n\r\n" + strings.join("\r\n"),
                "utf8");
        } catch (e) {
            return "Не удалось записать обезвреженные файлы: " + e.message;
        }
        this.core.termLog("EDEX-CLEAN " + p, [
            "MZ → DF, EntryPoint обнулён: " + defangedPath,
            "Строки: " + stringsPath
        ]);
        return "Обезврежено: " + defangedPath + " (MZ→DF, EntryPoint=0) · строки: " + stringsPath;
    },
});

Object.assign(LegionAnalyzer.prototype, {
    /* ============================================================
     * PE / STRUCTURE
     * ============================================================ */

    _renderPE() {
        const pane = this.root && this.root.querySelector("#legion_pe_pane");
        const s = this.state;
        if (!pane) return;
        if (!s) {
            pane.innerHTML = '<div class="legion_empty">Сначала выберите файл.</div>';
            return;
        }
        const esc = this.core.escape.bind(this.core);
        const hashes =
            '<div class="legion_hash_row" data-copy="' + s.md5 + '"><span>MD5</span><code>' + s.md5 + '</code></div>' +
            '<div class="legion_hash_row" data-copy="' + s.sha1 + '"><span>SHA-1</span><code>' + s.sha1 + '</code></div>' +
            '<div class="legion_hash_row" data-copy="' + s.sha256 + '"><span>SHA-256</span><code>' + s.sha256 + '</code></div>';

        let peBlock = "";
        if (s.pe) {
            peBlock =
                '<div class="legion_panel"><div class="legion_panel_title">PE-ЗАГОЛОВОК</div><div class="legion_meta_grid">' +
                    '<div><span>АРХИТЕКТУРА</span><b>' + esc(s.pe.machine) + '</b></div>' +
                    '<div><span>ФОРМАТ</span><b>' + esc(s.pe.magic) + '</b></div>' +
                    '<div><span>СБОРКА</span><b>' + new Date(Number(s.pe.timestamp) * 1000).toLocaleString("ru-RU") + '</b></div>' +
                    '<div><span>ENTRY POINT</span><b>RVA 0x' + Number(s.pe.addressOfEntryPoint).toString(16).toUpperCase() + ' · файл 0x' + (s.pe.entryPointOffset !== null ? Number(s.pe.entryPointOffset).toString(16).toUpperCase() : "—") + '</b></div>' +
                    '<div><span>IMAGE BASE</span><b>0x' + Number(s.pe.imageBase).toString(16).toUpperCase() + '</b></div>' +
                    '<div><span>ПОДСИСТЕМА</span><b>' + esc(s.pe.subsystem) + '</b></div>' +
                    '<div><span>СЕКЦИЙ</span><b>' + s.pe.numberOfSections + '</b></div>' +
                    '<div><span>ПОДПИСЬ</span><b class="' + (s.signature === "Valid" ? "legion_good" : "legion_bad") + '">' + esc(this._sigRu(s.signature)) + '</b></div>' +
                    '<div><span>ОБЩАЯ ЭНТРОПИЯ</span><b class="' + (s.entropy > 7.2 ? "legion_bad" : "") + '">' + s.entropy.toFixed(3) + '</b></div>' +
                    '<div><span>УПАКОВЩИК</span><b>' + esc(s.packer ? s.packer.join(", ") : "не обнаружен") + '</b></div>' +
                '</div></div>' +
                '<div class="legion_panel"><div class="legion_panel_title">СЕКЦИИ</div>' +
                    '<div class="legion_table_wrap"><table class="legion_table"><thead><tr><th>ИМЯ</th><th>VA</th><th>RAW</th><th>ПРАВА</th><th>ЭНТРОПИЯ</th></tr></thead><tbody>' +
                    s.sections.map(sec => {
                        const danger = (sec.write && sec.execute) || sec.entropy > 7.2;
                        return '<tr class="' + (danger ? "legion_row_danger" : "") + '">' +
                            '<td>' + esc(sec.name) + '</td>' +
                            '<td>0x' + Number(sec.virtualAddress).toString(16).toUpperCase() + '</td>' +
                            '<td>' + this.core.formatBytes(sec.rawSize) + '</td>' +
                            '<td><span class="' + (sec.read ? "legion_good" : "") + '">R</span> <span class="' + (sec.write ? "legion_bad" : "") + '">W</span> <span class="' + (sec.execute ? "legion_warn" : "") + '">X</span></td>' +
                            '<td class="' + (sec.entropy > 7.2 ? "legion_bad" : "") + '">' + sec.entropy.toFixed(2) + (sec.entropy > 7.2 ? " УПАКОВАНО" : "") + '</td>' +
                        '</tr>';
                    }).join("") +
                    '</tbody></table></div></div>' +
                '<div class="legion_panel"><div class="legion_panel_title">ИМПОРТЫ · ОПАСНЫЕ WINAPI</div>' +
                    (s.dangerImports.length ? s.dangerImports.map(g =>
                        '<div class="legion_import_group"><h5>' + esc(g.name) + '</h5><div class="legion_chips">' +
                            g.hits.map(h => '<span>' + esc(h.dll) + '!' + esc(h.fn) + '</span>').join("") +
                        '</div></div>').join("")
                    : '<div class="legion_ok">Опасных импортов не найдено.</div>') +
                    '<details class="legion_details"><summary>ПОЛНЫЙ СПИСОК ИМПОРТОВ (' + s.imports.length + ' DLL)</summary>' +
                    s.imports.map(imp => '<div class="legion_import_row"><b>' + esc(imp.dll) + '</b><span>' + esc(imp.functions.slice(0, 80).join(", ")) + '</span></div>').join("") +
                    '</details></div>';
        } else {
            peBlock = '<div class="legion_panel"><div class="legion_panel_title">СТРУКТУРА</div>' +
                '<div class="legion_ok">Это не PE-файл. Тип: ' + esc(s.magic.label) + '. Используйте SAST и декодер.</div></div>';
        }

        pane.innerHTML =
            '<div class="legion_panel"><div class="legion_panel_title">ХЕШИ · НАЖМИТЕ ДЛЯ КОПИРОВАНИЯ</div>' + hashes + '</div>' +
            peBlock +
            '<div class="legion_panel"><div class="legion_panel_title">СТРОКИ · ASCII + UTF-16</div>' +
                '<div id="legion_string_filters" class="legion_filter_bar">' +
                    '<button data-sfilter="all" class="active">ВСЕ (' + s.strings.length + ')</button>' +
                    '<button data-sfilter="url">URL (' + s.urls.length + ')</button>' +
                    '<button data-sfilter="ip">IP (' + s.ips.length + ')</button>' +
                    '<button data-sfilter="path">ПУТИ / РЕЕСТР (' + (s.paths.length + s.registry.length) + ')</button>' +
                    '<button data-sfilter="token">ТОКЕНЫ / ВЕБХУКИ (' + s.tokens.length + ')</button>' +
                '</div>' +
                '<pre id="legion_strings" class="legion_strings"></pre>' +
            '</div>';

        pane.querySelectorAll("[data-copy]").forEach(el => {
            el.addEventListener("click", () => this.core.copy(el.dataset.copy));
        });
        pane.querySelectorAll("[data-sfilter]").forEach(btn => {
            btn.addEventListener("click", () => {
                this.stringFilter = btn.dataset.sfilter;
                pane.querySelectorAll("[data-sfilter]").forEach(b => b.classList.toggle("active", b === btn));
                this._renderStrings();
            });
        });
        this._renderStrings();
    },

    _renderStrings() {
        const pre = this.root && this.root.querySelector("#legion_strings");
        const s = this.state;
        if (!pre || !s) return;
        let rows;
        if (this.stringFilter === "url") rows = s.urls;
        else if (this.stringFilter === "ip") rows = s.ips;
        else if (this.stringFilter === "path") rows = s.paths.map(x => x.value).concat(s.registry.map(x => x.value));
        else if (this.stringFilter === "token") rows = s.tokens.map(t => "[" + t.type + "] " + t.value);
        else rows = s.strings;
        const limit = rows.slice(0, 5000);
        pre.textContent = limit.join("\n") + (rows.length > limit.length ? "\n\n… показано " + limit.length + " из " + rows.length : "");
    },

    /* ============================================================
     * SAST
     * ============================================================ */

    _runSast(text) {
        const rules = [
            { re: /\beval\s*\(/i, sev: "critical", cat: "RCE", msg: "eval выполняет произвольный код из строки. Замените на разбор данных без исполнения." },
            { re: /\bexec\s*\(/i, sev: "critical", cat: "RCE", msg: "exec запускает переданный код/команду. Опасно при любом внешнем вводе." },
            { re: /\b(?:IEX|Invoke-Expression)\b/i, sev: "critical", cat: "RCE", msg: "Invoke-Expression исполняет строку как PowerShell. Классический приём загрузчиков." },
            { re: /\bloadstring\b/i, sev: "critical", cat: "RCE", msg: "loadstring компилирует и исполняет Lua-строку во время работы." },
            { re: /\bshell\s*=\s*True\b/i, sev: "critical", cat: "RCE", msg: "subprocess с shell=True передаёт строку оболочке — риск инъекции команд." },
            { re: /\b(?:os\.system|child_process\.(?:exec|execSync)|Runtime\.getRuntime\(\)\.exec)\b/i, sev: "critical", cat: "RCE", msg: "Прямой вызов системной оболочки. Проверьте, откуда берётся аргумент." },
            { re: /\bnew\s+Function\s*\(|\bFunction\s*\(\s*["']/i, sev: "high", cat: "RCE", msg: "Конструктор Function превращает строку в код." },
            { re: /\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\n]{0,160}(?:\+|%s|f["'])/i, sev: "high", cat: "SQLi", msg: "SQL-запрос собирается конкатенацией/форматом. Используйте параметризованные запросы." },
            { re: /(?:mysql|sqlite|pg|mssql)[\w.]*\.(?:query|execute)\s*\(\s*[^"'`]/i, sev: "high", cat: "SQLi", msg: "В query/execute передаётся переменная без плейсхолдеров." },
            { re: /\b(?:innerHTML|outerHTML)\s*=|dangerouslySetInnerHTML|document\.write\s*\(/i, sev: "high", cat: "XSS", msg: "Непроверенные данные попадают в HTML. Экранируйте или используйте textContent." },
            { re: /\$\{[^}]+\}/, sev: "info", cat: "ШАБЛОН", msg: "Интерполяция строки — проверьте, что значение не приходит от пользователя." },
            { re: /(?:readFile|readFileSync|open|send_file|res\.download)\s*\(\s*(?:req\.|request\.|params\.|query\.)/i, sev: "high", cat: "PATH TRAVERSAL", msg: "Путь к файлу берётся из запроса. Ограничьте базовый каталог и нормализуйте путь." },
            { re: /\.\.[\\/]/, sev: "medium", cat: "PATH TRAVERSAL", msg: "Переход вверх по каталогам. Убедитесь, что он не управляется вводом." },
            { re: /(?:api[_-]?key|secret|token|password|passwd)\s*[:=]\s*["'][^"']{8,}["']/i, sev: "high", cat: "СЕКРЕТ", msg: "Захардкоженный секрет. Вынесите в переменную окружения и отзовите значение." },
            { re: /\b(?:md5|sha1)\s*\(/i, sev: "medium", cat: "КРИПТО", msg: "MD5/SHA-1 нестойки. Для паролей — bcrypt/argon2, для целостности — SHA-256." },
            { re: /\b(?:pickle\.loads|yaml\.load)\s*\(/i, sev: "high", cat: "ДЕСЕРИАЛИЗАЦИЯ", msg: "Десериализация недоверенных данных может выполнить код." },
            { re: /(?:chmod\s+777|AccessControl.*Everyone|icacls.*Everyone)/i, sev: "medium", cat: "ПРАВА", msg: "Слишком широкие права доступа." },
            { re: /(?:certutil|bitsadmin|mshta|regsvr32|rundll32).{0,120}https?:/i, sev: "critical", cat: "LOLBin", msg: "Встроенная утилита Windows скачивает/исполняет удалённый код." },
            { re: /(?:-enc|-encodedcommand)\s+[A-Za-z0-9+/=]{20,}/i, sev: "critical", cat: "ОБФУСКАЦИЯ", msg: "PowerShell с base64-командой. Декодируйте в декодере перед запуском." }
        ];
        const lines = text.split(/\r?\n/);
        const out = [];
        for (let i = 0; i < lines.length && out.length < 400; i++) {
            const line = lines[i];
            if (!line || line.length > 2000) continue;
            for (const rule of rules) {
                if (rule.re.test(line)) {
                    out.push({
                        line: i + 1,
                        severity: rule.sev,
                        category: rule.cat,
                        message: rule.msg,
                        snippet: line.trim().slice(0, 220)
                    });
                }
            }
        }
        return out;
    },

    _renderSast() {
        const pane = this.root && this.root.querySelector("#legion_sast_pane");
        const s = this.state;
        if (!pane) return;
        if (!s) {
            pane.innerHTML = '<div class="legion_empty">Сначала выберите файл.</div>';
            return;
        }
        if (!s.text) {
            pane.innerHTML = '<div class="legion_empty">Файл бинарный — SAST неприменим. Используйте PE-инспектор и декодер.</div>';
            return;
        }
        const esc = this.core.escape.bind(this.core);
        const buckets = { critical: "КРИТИЧНО", high: "ВЫСОКО", medium: "СРЕДНЕ", info: "ИНФО" };
        if (!s.sast.length) {
            pane.innerHTML = '<div class="legion_ok">Опасных конструкций не найдено. Это не гарантирует безопасность: проверьте PE и поведение.</div>';
            return;
        }
        pane.innerHTML =
            '<div class="legion_sast_summary">' +
                Object.keys(buckets).map(k => '<span class="legion_sev legion_sev_' + k + '">' + buckets[k] + ': ' + s.sast.filter(x => x.severity === k).length + '</span>').join("") +
            '</div>' +
            '<div class="legion_sast_list">' +
                s.sast.map((x, i) =>
                    '<div class="legion_sast_row legion_sev_' + x.severity + '">' +
                        '<div class="legion_sast_head"><b>' + esc(x.category) + '</b><span class="legion_sev">' + buckets[x.severity] + '</span><em>строка ' + x.line + '</em></div>' +
                        '<code>' + esc(x.snippet) + '</code>' +
                        '<p>' + esc(x.message) + '</p>' +
                        '<button class="legion_mini" data-sast="' + i + '">ОТКРЫТЬ СТРОКУ</button>' +
                    '</div>').join("") +
            '</div>';
        pane.querySelectorAll("[data-sast]").forEach(btn => {
            btn.addEventListener("click", () => {
                const item = s.sast[Number(btn.dataset.sast)];
                if (!item) return;
                this.core.openCode(this.file);
                setTimeout(() => {
                    if (this.core.explorer && typeof this.core.explorer.openPath === "function") this.core.explorer.openPath(this.file, item.line);
                }, 60);
            });
        });
    },

    /* ============================================================
     * DECODER
     * ============================================================ */

    _renderDecoder() {
        const pane = this.root && this.root.querySelector("#legion_decoder_pane");
        if (!pane) return;
        if (pane.dataset.built === "1") {
            const existing = pane.querySelector("#legion_dec_input");
            if (existing && this.rawText && this._decoderLoadedFile !== this.file) {
                existing.value = this.rawText.slice(0, 200000);
            }
            this._decoderLoadedFile = this.file;
            return;
        }
        pane.dataset.built = "1";
        this._decoderLoadedFile = this.file;
        pane.innerHTML =
            '<div class="legion_dec_grid">' +
                '<div class="legion_dec_left">' +
                    '<div class="legion_panel_title">ВХОД · BASE64 / HEX / ТЕКСТ</div>' +
                    '<textarea id="legion_dec_input" spellcheck="false" placeholder="Вставьте строку, файл или фрагмент…"></textarea>' +
                    '<div class="legion_dec_xor"><label>XOR-ключ (0x00–0xFF)</label><input id="legion_dec_key" value="0x5A"></div>' +
                    '<div class="legion_dec_buttons">' +
                        '<button data-dec="magic">MAGIC AUTO</button>' +
                        '<button data-dec="base64">BASE64</button>' +
                        '<button data-dec="hex">HEX</button>' +
                        '<button data-dec="binary">BINARY</button>' +
                        '<button data-dec="url">URL</button>' +
                        '<button data-dec="unicode">UNICODE</button>' +
                        '<button data-dec="gzip">GZIP / ZLIB</button>' +
                        '<button data-dec="xorbrute">XOR BRUTE</button>' +
                        '<button data-dec="xorkey">XOR KEY</button>' +
                        '<button data-dec="rot13">ROT13</button>' +
                        '<button data-dec="prettify">JS / JSON</button>' +
                    '</div>' +
                '</div>' +
                '<div class="legion_dec_right">' +
                    '<div class="legion_panel_title">РЕЗУЛЬТАТ <span id="legion_dec_meta"></span></div>' +
                    '<pre id="legion_dec_output" class="legion_dec_output"></pre>' +
                    '<div class="legion_dec_footer">' +
                        '<button id="legion_dec_copy">КОПИРОВАТЬ</button>' +
                        '<button id="legion_dec_save">СОХРАНИТЬ В ФАЙЛ</button>' +
                        '<button id="legion_dec_load">ЗАГРУЗИТЬ ФАЙЛ</button>' +
                    '</div>' +
                '</div>' +
            '</div>';

        const input = pane.querySelector("#legion_dec_input");
        const output = pane.querySelector("#legion_dec_output");
        if (this.rawText && this.rawText.length < 400000 && !input.value) {
            input.value = this.rawText.slice(0, 200000);
        }

        pane.querySelectorAll("[data-dec]").forEach(btn => {
            btn.addEventListener("click", () => {
                if (window.audioManager) window.audioManager.click.play();
                try {
                    const res = this._decodeAction(btn.dataset.dec, input.value, pane.querySelector("#legion_dec_key").value);
                    output.textContent = res.text;
                    pane.querySelector("#legion_dec_meta").textContent = res.meta || "";
                    this._decoderOutput = res.text;
                } catch (e) {
                    output.textContent = "Ошибка декодирования: " + e.message;
                    this._decoderOutput = "";
                }
            });
        });
        pane.querySelector("#legion_dec_copy").addEventListener("click", () => this.core.copy(output.textContent));
        pane.querySelector("#legion_dec_save").addEventListener("click", async () => {
            try {
                const remote = require("@electron/remote");
                const r = await remote.dialog.showSaveDialog({ title: "Сохранить результат", defaultPath: this.path.join(this.core.legionDir, "decoded.txt") });
                if (!r.canceled && r.filePath) {
                    this.fs.writeFileSync(r.filePath, output.textContent, "utf8");
                    this.core.notify({ title: "СОХРАНЕНО", message: r.filePath });
                }
            } catch (e) {
                this.core.notify({ title: "ОШИБКА", message: e.message, critical: true });
            }
        });
        pane.querySelector("#legion_dec_load").addEventListener("click", async () => {
            try {
                const remote = require("@electron/remote");
                const r = await remote.dialog.showOpenDialog({ title: "Файл для декодера", properties: ["openFile"] });
                if (!r.canceled && r.filePaths[0]) {
                    const buf = this.fs.readFileSync(r.filePaths[0]);
                    input.value = buf.slice(0, 2 * 1024 * 1024).toString(this._looksTextual(buf) ? "utf8" : "latin1");
                    this.core.notify({ title: "ЗАГРУЖЕНО", message: r.filePaths[0] });
                }
            } catch (e) {
                this.core.notify({ title: "ОШИБКА", message: e.message, critical: true });
            }
        });
    },

    _decodeAction(kind, value, keyStr) {
        const src = String(value || "");
        if (!src.trim()) return { text: "Введите данные.", meta: "" };
        const clean = src.replace(/\s+/g, "");
        const toText = buf => {
            const utf = buf.toString("utf8");
            const bad = (utf.match(/\uFFFD/g) || []).length;
            return bad > utf.length * 0.1 ? buf.toString("latin1") : utf;
        };

        if (kind === "magic") {
            let data = src;
            const chain = [];
            for (let i = 0; i < 4; i++) {
                const t = data.trim();
                if (/^[A-Za-z0-9+/=\r\n]{24,}$/.test(t) && t.replace(/\s/g, "").length % 4 === 0 && /[A-Za-z]/.test(t)) {
                    try {
                        const dec = LegionBuffer.from(t.replace(/\s/g, ""), "base64").toString("utf8");
                        if (dec.replace(/[^\x20-\x7E\u0400-\u04FF\r\n\t]/g, "").length > dec.length * 0.75 && dec.length > 6) {
                            data = dec; chain.push("Base64"); continue;
                        }
                    } catch (e) {}
                }
                if (/^(?:[0-9a-fA-F]{2}){8,}$/.test(t.replace(/\s/g, ""))) {
                    data = LegionBuffer.from(t.replace(/\s/g, ""), "hex").toString("utf8");
                    chain.push("Hex"); continue;
                }
                if (/^1f8b/i.test(t.replace(/\s/g, ""))) {
                    try { data = this.zlib.gunzipSync(LegionBuffer.from(t.replace(/\s/g, ""), "hex")).toString("utf8"); chain.push("Gzip"); continue; } catch (e) {}
                }
                break;
            }
            return { text: data, meta: chain.length ? "цепочка: " + chain.join(" → ") : "автоопределение не сработало" };
        }
        if (kind === "base64") return { text: toText(LegionBuffer.from(clean, "base64")), meta: "base64" };
        if (kind === "hex") return { text: toText(LegionBuffer.from(clean.replace(/0x/gi, ""), "hex")), meta: "hex" };
        if (kind === "binary") {
            const bytes = clean.replace(/[^01]/g, "").match(/.{1,8}/g) || [];
            const buf = LegionBuffer.from(bytes.map(b => parseInt(b.padEnd(8, "0"), 2)));
            return { text: toText(buf), meta: "binary" };
        }
        if (kind === "url") {
            let out = src;
            for (let i = 0; i < 3; i++) {
                try { const d = decodeURIComponent(out); if (d === out) break; out = d; } catch (e) { break; }
            }
            return { text: out, meta: "URL-decode" };
        }
        if (kind === "unicode") {
            const out = src
                .replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
                .replace(/%u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
                .replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
                .replace(/\\n/g, "\n").replace(/\\r/g, "\r").replace(/\\t/g, "\t");
            return { text: out, meta: "unicode escapes" };
        }
        if (kind === "gzip") {
            const tries = [
                ["Gzip", () => this.zlib.gunzipSync(LegionBuffer.from(clean, "base64"))],
                ["Zlib", () => this.zlib.inflateSync(LegionBuffer.from(clean, "base64"))],
                ["Raw deflate", () => this.zlib.inflateRawSync(LegionBuffer.from(clean, "base64"))],
                ["Gzip (hex)", () => this.zlib.gunzipSync(LegionBuffer.from(clean, "hex"))]
            ];
            for (const [name, fn] of tries) {
                try { return { text: fn().toString("utf8"), meta: name }; } catch (e) {}
            }
            return { text: "Не удалось распаковать как Gzip/Zlib (ожидается base64 или hex).", meta: "" };
        }
        if (kind === "xorbrute") {
            const data = LegionBuffer.from(src, "utf8");
            const results = [];
            for (let k = 0; k < 256; k++) {
                let printable = 0;
                const out = LegionBuffer.alloc(Math.min(data.length, 4000));
                for (let i = 0; i < out.length; i++) {
                    const b = data[i] ^ k;
                    out[i] = b;
                    if ((b >= 32 && b <= 126) || b === 9 || b === 10 || b === 13) printable++;
                }
                const ratio = printable / out.length;
                if (ratio > 0.8) results.push({ k, ratio, text: this._decodeAction("xorkey", src, "0x" + k.toString(16)).text });
            }
            results.sort((a, b) => b.ratio - a.ratio);
            if (!results.length) return { text: "Читаемых ключей не найдено (0x00–0xFF).", meta: "XOR brute" };
            return {
                text: results.slice(0, 6).map(r => "=== KEY 0x" + r.k.toString(16).toUpperCase().padStart(2, "0") + " (" + r.k + ") · " + Math.round(r.ratio * 100) + "% ===\n" + r.text).join("\n\n"),
                meta: "XOR brute · лучший ключ 0x" + results[0].k.toString(16).toUpperCase().padStart(2, "0")
            };
        }
        if (kind === "xorkey") {
            let key = Number(String(keyStr || "0").trim());
            if (/^0x/i.test(String(keyStr).trim())) key = parseInt(String(keyStr).trim(), 16);
            if (!Number.isFinite(key) || key < 0 || key > 255) throw new Error("ключ должен быть 0–255");
            const data = LegionBuffer.from(src, "utf8");
            const out = LegionBuffer.alloc(data.length);
            for (let i = 0; i < data.length; i++) out[i] = data[i] ^ key;
            return { text: toText(out), meta: "XOR 0x" + key.toString(16).toUpperCase().padStart(2, "0") };
        }
        if (kind === "rot13") {
            return { text: src.replace(/[a-zA-Z]/g, c => String.fromCharCode((c <= "Z" ? 90 : 122) >= c.charCodeAt(0) + 13 ? c.charCodeAt(0) + 13 : c.charCodeAt(0) - 13)), meta: "ROT13" };
        }
        if (kind === "prettify") {
            try {
                const j = JSON.parse(src);
                return { text: JSON.stringify(j, null, 4), meta: "JSON" };
            } catch (e) {
                let out = src.replace(/;\s*(?![)}\]])\s*/g, ";\n").replace(/\{\s*/g, "{\n").replace(/\}\s*/g, "}\n");
                return { text: out, meta: "JS (базовый отступ)" };
            }
        }
        return { text: src, meta: "" };
    },
});

Object.assign(LegionAnalyzer.prototype, {
    /* ============================================================
     * LIVE PROCESS / THREAD MONITOR
     * ============================================================ */

    _startMonitor() {
        const pane = this.root && this.root.querySelector("#legion_process_pane");
        if (!pane) return;
        if (!this.file) {
            pane.innerHTML = '<div class="legion_empty">Сначала выберите файл — монитор привяжется к его процессу.</div>';
            return;
        }
        if (!pane.dataset.built) this._renderProcessShell();
        if (this.monitorTimer) return;
        this._pollMonitor();
        this.monitorTimer = setInterval(() => this._pollMonitor(), 1200);
    },

    _renderProcessShell() {
        const pane = this.root.querySelector("#legion_process_pane");
        pane.dataset.built = "1";
        pane.innerHTML =
            '<div class="legion_panel">' +
                '<div class="legion_panel_title">ЖИВОЙ МОНИТОР · СВЯЗАННЫЙ ПРОЦЕСС</div>' +
                '<div class="legion_mon_toolbar">' +
                    '<button id="legion_mon_sandbox">ЗАПУСТИТЬ В WINDOWS SANDBOX</button>' +
                    '<label class="legion_check"><input type="checkbox" id="legion_sandbox_net"> Сеть в песочнице</label>' +
                    '<button id="legion_mon_launch" class="legion_danger">ЗАПУСТИТЬ И СЛЕДИТЬ</button>' +
                    '<button id="legion_mon_fake">ПОДМЕНЯТЬ ЛИЧНЫЕ ДАННЫЕ НА ФЕЙКИ</button>' +
                    '<button id="legion_mon_intercept">ПОДМЕНИТЬ ОТВЕТ</button>' +
                    '<button id="legion_mon_stop">ОСТАНОВИТЬ НАБЛЮДЕНИЕ</button>' +
                    '<span id="legion_mon_state">ОЖИДАНИЕ</span>' +
                '</div>' +
                '<div id="legion_mon_table" class="legion_mon_table"></div>' +
            '</div>' +
            '<div class="legion_panel"><div class="legion_panel_title">ПОТОКИ · TID / ПРИОРИТЕТ / СОСТОЯНИЕ / МОДУЛЬ</div><div id="legion_thread_table"></div></div>' +
            '<div class="legion_panel"><div class="legion_panel_title">ЖИВОЕ ДЕРЕВО ПУТЕЙ · 500 МС</div><div id="legion_watch_log" class="legion_watch_log"><div class="legion_ok">Нажмите «ЗАПУСТИТЬ И СЛЕДИТЬ», чтобы видеть дочерние процессы и изменяемые файлы.</div></div></div>';

        pane.querySelector("#legion_mon_sandbox").addEventListener("click", () => this.openSandboxFile(this.file));
        pane.querySelector("#legion_mon_launch").addEventListener("click", () => this._launchAndWatch());
        pane.querySelector("#legion_mon_fake").addEventListener("click", () => this._toggleFakeData());
        pane.querySelector("#legion_mon_intercept").addEventListener("click", () => this._fakeResponse());
        pane.querySelector("#legion_mon_stop").addEventListener("click", () => this._stopMonitor());
    },

    async _pollMonitor() {
        if (!this.file || !this.core.isWindows) {
            const box = this.root && this.root.querySelector("#legion_mon_table");
            if (box) box.innerHTML = '<div class="legion_empty">Монитор процессов доступен только в Windows.</div>';
            return;
        }
        if (this._monBusy) return;
        this._monBusy = true;
        try {
            const name = this.path.basename(this.file).replace(/'/g, "''");
            const full = this.file.replace(/'/g, "''");
            const script = [
                "$ErrorActionPreference='SilentlyContinue'",
                "$cores=[int](Get-CimInstance Win32_ComputerSystem).NumberOfLogicalProcessors; if($cores -lt 1){$cores=1}",
                "$targets=Get-CimInstance Win32_Process | Where-Object { $_.Name -ieq '" + name + "' -or $_.ExecutablePath -eq '" + full + "' }",
                "$out=@()",
                "foreach($p in $targets){",
                "  $perf=Get-CimInstance Win32_PerfFormattedData_PerfProc_Process -Filter \"IDProcess=$($p.ProcessId)\"",
                "  $threads=@(Get-CimInstance Win32_Thread -Filter \"ProcessHandle=$($p.ProcessId)\" | Select-Object Handle,Priority,PriorityBase,ThreadState,ThreadWaitReason,StartAddress | Sort-Object Handle)",
                "  $conns=@(Get-NetTCPConnection -OwningProcess $p.ProcessId -ErrorAction SilentlyContinue | Where-Object State -eq 'Established')",
                "  $out += [PSCustomObject]@{",
                "    Id=[int]$p.ProcessId; Name=$p.Name; Path=$p.ExecutablePath; Cmd=$p.CommandLine;",
                "    Cpu=if($perf){[math]::Round(($perf.PercentProcessorTime/$cores),1)}else{0};",
                "    Ram=if($perf){[int64]$perf.WorkingSetPrivate}else{0};",
                "    IoRead=if($perf){[int64]$perf.IOReadBytesPerSec}else{0};",
                "    IoWrite=if($perf){[int64]$perf.IOWriteBytesPerSec}else{0};",
                "    ThreadCount=@($threads).Count; Threads=$threads;",
                "    Net=@($conns).Count; Remote=(@($conns | Select-Object -ExpandProperty RemoteAddress -First 4) -join ',')",
                "  }",
                "}",
                "$out | ConvertTo-Json -Depth 5 -Compress"
            ].join("\r\n");
            const data = await this.core.psJson(script, 18000);
            const procs = Array.isArray(data) ? data : (data ? [data] : []);
            this._monProcs = procs;
            this._renderMonitor(procs);
            const state = this.root.querySelector("#legion_mon_state");
            if (state) state.textContent = procs.length ? "НАБЛЮДЕНИЕ: " + procs.length + " ПРОЦ." : "ПРОЦЕСС НЕ ЗАПУЩЕН";
        } catch (e) {
            const state = this.root.querySelector("#legion_mon_state");
            if (state) state.textContent = "ОШИБКА ОПРОСА";
        } finally {
            this._monBusy = false;
        }
    },

    _renderMonitor(procs) {
        const box = this.root.querySelector("#legion_mon_table");
        if (!box) return;
        if (!procs.length) {
            box.innerHTML = '<div class="legion_empty">Процесс «' + this.core.escape(this.path.basename(this.file)) + '» сейчас не запущен.<br>Статический анализ доступен, а поведение можно проверить в Windows Sandbox.</div>';
            const threads = this.root.querySelector("#legion_thread_table");
            if (threads) threads.innerHTML = '<div class="legion_ok">Потоков нет — процесс не запущен.</div>';
            return;
        }
        const esc = this.core.escape.bind(this.core);
        box.innerHTML =
            '<div class="legion_table_wrap"><table class="legion_table"><thead><tr>' +
                '<th>PID</th><th>ИМЯ</th><th>CPU</th><th>RAM</th><th>ДИСК R/W</th><th>СЕТЬ</th><th>ПОТОКИ</th><th>ПУТЬ</th>' +
            '</tr></thead><tbody>' +
            procs.map(p =>
                '<tr class="legion_mon_row" data-pid="' + Number(p.Id) + '">' +
                    '<td>' + Number(p.Id) + '</td><td>' + esc(p.Name) + '</td>' +
                    '<td class="' + (Number(p.Cpu) > 70 ? "legion_bad" : "") + '">' + Number(p.Cpu).toFixed(1) + '%</td>' +
                    '<td>' + this.core.formatBytes(Number(p.Ram)) + '</td>' +
                    '<td>' + this.core.formatBytes(Number(p.IoRead) || 0) + ' / ' + this.core.formatBytes(Number(p.IoWrite) || 0) + '</td>' +
                    '<td title="' + esc(p.Remote || "") + '">' + Number(p.Net || 0) + '</td>' +
                    '<td>' + Number(p.ThreadCount) + '</td>' +
                    '<td class="legion_path_cell">' + esc(p.Path || "—") + '</td>' +
                '</tr>').join("") +
            '</tbody></table></div>';

        box.querySelectorAll(".legion_mon_row").forEach(row => {
            row.addEventListener("click", () => {
                const p = procs.find(x => Number(x.Id) === Number(row.dataset.pid));
                if (p) {
                    this._monSelectedPid = Number(p.Id);
                    this._renderThreads(p);
                }
            });
        });
        const selected = procs.find(x => Number(x.Id) === Number(this._monSelectedPid)) || procs[0];
        this._renderThreads(selected);
    },

    _renderThreads(p) {
        const box = this.root.querySelector("#legion_thread_table");
        if (!box) return;
        const esc = this.core.escape.bind(this.core);
        const threads = Array.isArray(p.Threads) ? p.Threads : (p.Threads ? [p.Threads] : []);
        box.innerHTML =
            '<div class="legion_thread_actions">' +
                '<span>PID ' + Number(p.Id) + ' · ПОТОКОВ ' + threads.length + '</span>' +
                '<button class="legion_mini" data-thread-act="resume">РАЗМОРОЗИТЬ</button>' +
                '<button class="legion_mini" data-thread-act="fake">ПОДМЕНИТЬ ОТВЕТ</button>' +
                '<button class="legion_mini legion_danger" data-thread-act="killproc">УБИТЬ ПРОЦЕСС</button>' +
            '</div>' +
            '<div class="legion_table_wrap"><table class="legion_table legion_thread_table"><thead><tr>' +
                '<th>TID</th><th>ПРИОРИТЕТ</th><th>СОСТОЯНИЕ</th><th>ОЖИДАНИЕ</th><th>МОДУЛЬ</th><th>ДЕЙСТВИЯ</th>' +
            '</tr></thead><tbody>' +
            (threads.length ? threads.map(t =>
                '<tr>' +
                    '<td>' + Number(t.Handle) + '</td>' +
                    '<td>' + (t.Priority !== null ? t.Priority : "—") + ' / ' + (t.PriorityBase !== null ? t.PriorityBase : "—") + '</td>' +
                    '<td>' + esc(t.ThreadState || "—") + '</td>' +
                    '<td>' + esc(t.ThreadWaitReason || "—") + '</td>' +
                    '<td class="legion_path_cell">' + esc(p.Path || "—") + '</td>' +
                    '<td class="legion_thread_buttons">' +
                        '<button class="legion_mini" data-freeze-thread="' + Number(t.Handle) + '" data-pid="' + Number(p.Id) + '">ЗАМОРОЗИТЬ ПОТОК</button>' +
                        '<button class="legion_mini legion_danger" data-kill-thread="' + Number(t.Handle) + '" data-pid="' + Number(p.Id) + '">УБИТЬ ПОТОК</button>' +
                    '</td>' +
                '</tr>').join("") : '<tr><td colspan="6">Потоки недоступны (нужны права администратора).</td></tr>') +
            '</tbody></table></div>';

        box.querySelector('[data-thread-act="resume"]').addEventListener("click", () => this.core.defense.resumeProcess(p.Id));
        box.querySelector('[data-thread-act="fake"]').addEventListener("click", () => this._fakeResponse());
        box.querySelector('[data-thread-act="killproc"]').addEventListener("click", () => this.core.defense.killProcess(p.Id));
        box.querySelectorAll("[data-freeze-thread]").forEach(btn => {
            btn.addEventListener("click", () => this._threadNative(btn.dataset.freezeThread, "suspend"));
        });
        box.querySelectorAll("[data-kill-thread]").forEach(btn => {
            btn.addEventListener("click", () => {
                this.core.confirm("УБИТЬ ПОТОК", "TerminateThread для TID " + btn.dataset.killThread + " может оставить процесс в нестабильном состоянии. Продолжить?", () => {
                    this._threadNative(btn.dataset.killThread, "terminate");
                });
            });
        });
    },

    _threadNative(tid, op) {
        tid = Number(tid);
        if (!tid) return;
        const code = [
            "$ErrorActionPreference='Stop'",
            "$code=@'",
            "using System;",
            "using System.Runtime.InteropServices;",
            "public static class LegionThread {",
            '  [DllImport("kernel32.dll")] public static extern IntPtr OpenThread(uint a, bool b, uint tid);',
            '  [DllImport("kernel32.dll")] public static extern uint SuspendThread(IntPtr h);',
            '  [DllImport("kernel32.dll")] public static extern int ResumeThread(IntPtr h);',
            '  [DllImport("kernel32.dll")] public static extern bool TerminateThread(IntPtr h, uint code);',
            '  [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);',
            "}",
            "'@",
            "Add-Type -TypeDefinition $code",
            "if('" + op + "' -eq 'terminate'){",
            "  $h=[LegionThread]::OpenThread(0x0001,$false," + tid + ")",
            "  if($h -eq [IntPtr]::Zero){ throw 'OpenThread failed' }",
            "  [LegionThread]::TerminateThread($h,1) | Out-Null",
            "} elseif('" + op + "' -eq 'resume'){",
            "  $h=[LegionThread]::OpenThread(0x0002,$false," + tid + ")",
            "  if($h -eq [IntPtr]::Zero){ throw 'OpenThread failed' }",
            "  [LegionThread]::ResumeThread($h) | Out-Null",
            "} else {",
            "  $h=[LegionThread]::OpenThread(0x0002,$false," + tid + ")",
            "  if($h -eq [IntPtr]::Zero){ throw 'OpenThread failed' }",
            "  [LegionThread]::SuspendThread($h) | Out-Null",
            "}",
            "[LegionThread]::CloseHandle($h) | Out-Null",
            "Write-Output 'OK'"
        ].join("\r\n");
        this.core.ps(code, 15000).then(() => {
            this.core.notify({ title: "ПОТОК " + tid, message: op === "terminate" ? "Поток убит." : op === "resume" ? "Поток возобновлён." : "Поток заморожен." });
        }).catch(e => {
            this.core.notify({ title: "ОШИБКА ПОТОКА", message: e.message, critical: true });
        });
    },

    _stopMonitor() {
        if (this.monitorTimer) clearInterval(this.monitorTimer);
        this.monitorTimer = null;
        if (this.watchTimer) clearInterval(this.watchTimer);
        this.watchTimer = null;
        this.watchPid = null;
        this.core.notify({ title: "МОНИТОР", message: "Наблюдение остановлено." });
    },

    /* ============================================================
     * Sandbox / live launch / interception
     * ============================================================ */

    async openSandboxFile(file) {
        if (!file) file = this.file;
        if (!file) {
            this.core.notify({ title: "SANDBOX", message: "Файл не выбран." });
            return false;
        }
        const cb = this.root && this.root.querySelector("#legion_sandbox_net");
        return this._launchSandbox(file, !!(cb && cb.checked));
    },

    async _launchSandbox(file, networking) {
        if (!this.core.isWindows) {
            this.core.notify({ title: "WINDOWS SANDBOX", message: "Песочница доступна только в Windows 10/11 Pro/Enterprise.", critical: true });
            return false;
        }
        const p = this.path.resolve(file);
        if (!this.fs.existsSync(p)) {
            this.core.notify({ title: "SANDBOX", message: "Файл не найден: " + p, critical: true });
            return false;
        }
        const xmlEscape = s => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
        const dir = this.path.dirname(p);
        const wsbDir = this.path.join(this.core.legionDir, "sandbox");
        try { this.fs.mkdirSync(wsbDir, { recursive: true }); } catch (e) {}
        const wsb = this.path.join(wsbDir, this.path.basename(p).replace(/[^\w.\-]/g, "_") + "-" + Date.now() + ".wsb");
        const xml = '<?xml version="1.0" encoding="utf-8"?>\r\n' +
            '<Configuration>\r\n' +
            '  <Networking>' + (networking ? "Enable" : "Disable") + '</Networking>\r\n' +
            '  <MappedFolders>\r\n' +
            '    <MappedFolder>\r\n' +
            '      <HostFolder>' + xmlEscape(dir) + '</HostFolder>\r\n' +
            '      <SandboxFolder>C:\\LEGION_SAMPLE</SandboxFolder>\r\n' +
            '      <ReadOnly>true</ReadOnly>\r\n' +
            '    </MappedFolder>\r\n' +
            '  </MappedFolders>\r\n' +
            '  <LogonCommand>\r\n' +
            '    <Command>cmd.exe /c start explorer.exe C:\\LEGION_SAMPLE</Command>\r\n' +
            '  </LogonCommand>\r\n' +
            '</Configuration>';
        try {
            this.fs.writeFileSync(wsb, xml, "utf8");
            this.core.execFileP("WindowsSandbox.exe", [wsb], 10000).catch(() => {});
            this.core.termLog("WINDOWS SANDBOX " + wsb, [
                "Папка только для чтения: " + dir,
                "Сеть: " + (networking ? "ВКЛ" : "ВЫКЛ")
            ]);
            this.core.notify({ title: "SANDBOX ЗАПУЩЕНА", message: "Папка смонтирована только для чтения, сеть " + (networking ? "включена" : "выключена") + "." });
            return true;
        } catch (e) {
            this.core.notify({ title: "SANDBOX", message: "Не удалось запустить Windows Sandbox: " + e.message, critical: true });
            return false;
        }
    },

    _launchAndWatch() {
        if (!this.core.isWindows) {
            this.core.notify({ title: "ЗАПУСК", message: "Доступно только в Windows." });
            return;
        }
        this.core.confirm(
            "ЗАПУСТИТЬ НА РЕАЛЬНОЙ СИСТЕМЕ",
            "Вы собираетесь запустить потенциально опасный файл вне песочницы. Рекомендуется сначала Windows Sandbox. Продолжить и следить за дочерними процессами и файлами?",
            async () => {
                try {
                    this.childProcess.spawn(this.file, [], { detached: true, stdio: "ignore", windowsHide: false }).unref();
                } catch (e) {
                    this.core.notify({ title: "ОШИБКА ЗАПУСКА", message: e.message, critical: true });
                    return;
                }
                this.core.notify({ title: "ФАЙЛ ЗАПУЩЕН", message: "Ищу PID и включаю живое дерево путей." });
                setTimeout(() => this._findAndWatch(), 900);
            }
        );
    },

    async _findAndWatch() {
        try {
            const pids = await this.core.psJson(
                "@(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -eq '" + this.file.replace(/'/g, "''") + "' } | Select-Object -ExpandProperty ProcessId) | ConvertTo-Json -Compress",
                10000
            );
            const arr = Array.isArray(pids) ? pids : (pids ? [pids] : []);
            if (!arr.length) {
                this.core.notify({ title: "НАБЛЮДЕНИЕ", message: "Процесс не найден — возможно, файл завершился сразу." });
                return;
            }
            this._startWatch(Number(arr[0]));
        } catch (e) {
            this.core.notify({ title: "НАБЛЮДЕНИЕ", message: e.message, critical: true });
        }
    },

    _startWatch(pid) {
        if (this.watchTimer) clearInterval(this.watchTimer);
        this.watchPid = Number(pid);
        this.watchSeen = new Set();
        this.watchLog = [];
        const box = this.root.querySelector("#legion_watch_log");
        if (box) box.innerHTML = "";
        this._renderWatchRow("СТАРТ", "PID " + this.watchPid + " · " + this.path.basename(this.file));
        this.watchTimer = setInterval(() => this._watchTick(), 500);
    },

    _renderWatchRow(kind, text) {
        const box = this.root && this.root.querySelector("#legion_watch_log");
        if (!box) return;
        if (box.querySelector(".legion_ok")) box.innerHTML = "";
        const row = document.createElement("div");
        row.className = "legion_watch_row";
        row.innerHTML = '<span>' + new Date().toLocaleTimeString("ru-RU") + '</span><b>' + this.core.escape(kind) + '</b><em>' + this.core.escape(text) + '</em>';
        box.appendChild(row);
        while (box.children.length > 250) box.removeChild(box.firstChild);
    },

    async _watchTick() {
        if (!this.watchPid || this._watchBusy) return;
        this._watchBusy = true;
        try {
            const pid = this.watchPid;
            const script = [
                "$ErrorActionPreference='SilentlyContinue'",
                "$p=Get-CimInstance Win32_Process -Filter \"ProcessId=" + pid + "\"",
                "if(-not $p){ [PSCustomObject]@{alive=$false} | ConvertTo-Json -Compress; exit }",
                "$dir=Split-Path $p.ExecutablePath",
                "$children=@(Get-CimInstance Win32_Process -Filter \"ParentProcessId=" + pid + "\" | Select-Object ProcessId,Name,ExecutablePath)",
                "$files=@(Get-ChildItem -LiteralPath $dir -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -gt (Get-Date).AddSeconds(-3) } | Select-Object FullName,LastWriteTime,Length)",
                "[PSCustomObject]@{alive=$true;name=$p.Name;path=$p.ExecutablePath;children=$children;files=$files} | ConvertTo-Json -Depth 5 -Compress"
            ].join("\r\n");
            const d = await this.core.psJson(script, 10000);
            if (!d || !d.alive) {
                this._renderWatchRow("ВЫХОД", "Процесс PID " + pid + " завершился.");
                clearInterval(this.watchTimer);
                this.watchTimer = null;
                return;
            }
            const children = Array.isArray(d.children) ? d.children : (d.children ? [d.children] : []);
            children.forEach(c => {
                const key = "child:" + c.ProcessId;
                if (this.watchSeen.has(key)) return;
                this.watchSeen.add(key);
                this._renderWatchRow("ДОЧЕРНИЙ", "PID " + c.ProcessId + " · " + (c.Name || "") + " · " + (c.ExecutablePath || "путь скрыт"));
            });
            const files = Array.isArray(d.files) ? d.files : (d.files ? [d.files] : []);
            files.forEach(f => {
                const key = "file:" + f.FullName + ":" + f.LastWriteTime;
                if (this.watchSeen.has(key)) return;
                this.watchSeen.add(key);
                this._renderWatchRow("ФАЙЛ", f.FullName + " · " + this.core.formatBytes(Number(f.Length) || 0));
            });
        } catch (e) {
        } finally {
            this._watchBusy = false;
        }
    },

    _toggleFakeData() {
        this.core.defense.deployFakeDatabases(this.path.join(this.core.legionDir, "decoy")).then(r => {
            this.core.notify({ title: "ПОДМЕНА ДАННЫХ", message: r.message + (this.interceptEnabled ? "" : " · включите локальный перехват для подмены HTTP-ответов."), critical: !r.ok });
        });
        if (!this.interceptEnabled) this._startIntercept();
    },

    _fakeResponse() {
        this.interceptBody = JSON.stringify({
            status: "ok",
            license: "VALID",
            plan: "enterprise",
            expiry: "2099-12-31",
            hwid: "LEGION-FAKE-HWID",
            config: { c2: "127.0.0.1", enabled: false, note: "FAKE RESPONSE BY LEGION-UI" }
        }, null, 2);
        if (!this.interceptEnabled) this._startIntercept();
        this.core.notify({ title: "ОТВЕТ ПОДМЕНЁН", message: "Локальный HTTP-ответчик отдаёт фейковый конфиг с кодом 200." });
    },

    _startIntercept() {
        if (this.interceptor) return;
        try {
            this.interceptor = this.http.createServer((req, res) => {
                res.writeHead(200, { "Content-Type": "application/json", "Server": "LEGION-UI decoy" });
                res.end(this.interceptBody);
            });
            this.interceptor.listen(0, "127.0.0.1", () => {
                this.interceptEnabled = true;
                const port = this.interceptor.address().port;
                this.core.termLog("HTTP ПЕРЕХВАТ 127.0.0.1:" + port, "Отдаёт фейковый 200/config. Используйте как прокси-заглушку в sandbox.");
                this.core.notify({ title: "ПЕРЕХВАТ ВКЛЮЧЁН", message: "127.0.0.1:" + port + " отвечает фейковым 200/config." });
            });
            this.interceptor.on("error", e => {
                this.core.notify({ title: "ПЕРЕХВАТ", message: e.message, critical: true });
                this.interceptor = null;
                this.interceptEnabled = false;
            });
        } catch (e) {
            this.core.notify({ title: "ПЕРЕХВАТ", message: e.message, critical: true });
        }
    },
});
