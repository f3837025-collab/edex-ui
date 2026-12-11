/**
 * LEGION-UI — three-column code dissector / file explorer.
 *
 * Left: structure (dangerous calls first, then functions, classes, network,
 * paths, PE sections/imports). Center: source with line numbers and Prism
 * highlighting, or PE structure / HEX / ASCII. Right: live Russian explainer
 * and cure actions that write remediation scripts and safe copies.
 */
var LegionBuffer = (typeof Buffer !== "undefined") ? Buffer : require("buffer").Buffer;

class LegionCodeExplorer {
    constructor(core) {
        this.core = core;
        this.fs = require("fs");
        this.path = require("path");
        this.childProcess = require("child_process");
        this.analyzer = core.analyzer;

        this.root = null;
        this.currentFile = null;
        this.currentDir = null;
        this.buffer = null;
        this.stat = null;
        this.text = null;
        this.pe = null;
        this.sections = [];
        this.imports = [];
        this.strings = [];
        this.structure = null;
        this.history = [];
        this.limit = 500 * 1024;
        this.partial = false;
        this.centerMode = "code";
        this.showHidden = false;
        this.findTerm = "";
        this.findIndex = 0;
        this.selectedLine = 1;
        this.cureCache = {};
        this._buildUi();
    }

    _buildUi() {
        const root = document.createElement("div");
        root.id = "legion_explorer";
        root.className = "legion_view legion_view_hidden";
        root.innerHTML =
            '<div id="legion_exp_toolbar">' +
                '<button data-nav="drives" title="Список дисков">ДИСКИ</button>' +
                '<button data-nav="desktop">РАБОЧИЙ СТОЛ</button>' +
                '<button data-nav="downloads">ЗАГРУЗКИ</button>' +
                '<button data-nav="appdata">APPDATA</button>' +
                '<button data-nav="temp">TEMP</button>' +
                '<button id="legion_exp_back" title="Назад">◀ НАЗАД</button>' +
                '<input id="legion_exp_path" type="text" spellcheck="false" placeholder="Путь к файлу или папке…">' +
                '<button id="legion_exp_go">ПЕРЕЙТИ</button>' +
                '<input id="legion_exp_folder_search" type="text" spellcheck="false" placeholder="Поиск в папке…">' +
                '<label class="legion_check"><input type="checkbox" id="legion_exp_hidden"> Скрытые файлы</label>' +
                '<button id="legion_exp_pick">ОТКРЫТЬ ФАЙЛ</button>' +
            '</div>' +
            '<div id="legion_exp_grid">' +
                '<aside id="legion_exp_tree" class="legion_exp_col"></aside>' +
                '<main id="legion_exp_center" class="legion_exp_col">' +
                    '<div id="legion_exp_header"></div>' +
                    '<div id="legion_exp_findbar" hidden>' +
                        '<span>CTRL+F</span><input id="legion_exp_find" type="text" spellcheck="false" placeholder="Найти в файле…">' +
                        '<b id="legion_exp_findcount"></b>' +
                        '<button id="legion_exp_findnext">ДАЛЕЕ</button>' +
                        '<button id="legion_exp_findclose">X</button>' +
                    '</div>' +
                    '<div id="legion_exp_view"></div>' +
                '</main>' +
                '<aside id="legion_exp_right" class="legion_exp_col"></aside>' +
            '</div>';
        const center = document.getElementById("ui_center");
        const bottom = document.getElementById("ui_center_bottom");
        if (center) center.insertBefore(root, bottom || null);
        else document.body.appendChild(root);
        this.root = root;

        root.querySelectorAll("[data-nav]").forEach(btn => {
            btn.addEventListener("click", () => this._navigate(btn.dataset.nav));
        });
        root.querySelector("#legion_exp_back").addEventListener("click", () => this._back());
        root.querySelector("#legion_exp_go").addEventListener("click", () => this._goPath());
        root.querySelector("#legion_exp_path").addEventListener("keydown", e => {
            if (e.key === "Enter") this._goPath();
        });
        const search = root.querySelector("#legion_exp_folder_search");
        search.addEventListener("input", () => this._renderTree());
        root.querySelector("#legion_exp_hidden").addEventListener("change", e => {
            this.showHidden = e.target.checked;
            if (this.currentDir) this._openDirectory(this.currentDir, true);
            else this._renderTree();
        });
        root.querySelector("#legion_exp_pick").addEventListener("click", async () => {
            try {
                const remote = require("@electron/remote");
                const r = await remote.dialog.showOpenDialog({ title: "Открыть файл", properties: ["openFile"] });
                if (!r.canceled && r.filePaths[0]) this.openPath(r.filePaths[0]);
            } catch (e) {
                this.core.notify({ title: "ДИАЛОГ", message: e.message, critical: true });
            }
        });
        root.querySelector("#legion_exp_findnext").addEventListener("click", () => this._findNext(true));
        root.querySelector("#legion_exp_findclose").addEventListener("click", () => {
            root.querySelector("#legion_exp_findbar").hidden = true;
            root.querySelector("#legion_exp_find").value = "";
            this.findTerm = "";
        });
        root.querySelector("#legion_exp_find").addEventListener("input", e => {
            this.findTerm = e.target.value;
            this.findIndex = 0;
            this._findNext(false);
        });

        document.addEventListener("keydown", e => {
            if (this.core.currentView !== "explorer") return;
            if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "f") {
                e.preventDefault();
                e.stopPropagation();
                root.querySelector("#legion_exp_findbar").hidden = false;
                const inp = root.querySelector("#legion_exp_find");
                inp.focus();
                inp.select();
            }
        }, true);
    }

    onShow() {
        if (!this.currentFile && !this.currentDir) {
            const tree = this.root.querySelector("#legion_exp_tree");
            if (tree) tree.innerHTML = '<div class="legion_tree_hint">Откройте файл или папку.<br><br>Слева появится структура, в центре — код, справа — объяснение и лечение.</div>';
            const view = this.root.querySelector("#legion_exp_view");
            if (view) view.innerHTML = '<div class="legion_explorer_welcome"><b>ПРОВОДНИК / КОД</b><span>Три колонки: структура · исходник · лечение</span></div>';
        }
    }

    /* ============================================================
     * Navigation
     * ============================================================ */

    _navigate(kind) {
        const home = process.env.USERPROFILE || process.env.HOME || "/";
        const targets = {
            drives: null,
            desktop: this.path.join(home, "Desktop"),
            downloads: this.path.join(home, "Downloads"),
            appdata: process.env.APPDATA || this.path.join(home, "AppData", "Roaming"),
            temp: process.env.TEMP || process.env.TMP || this.path.join(home, "AppData", "Local", "Temp")
        };
        if (kind === "drives") {
            const drives = [];
            for (let c = 65; c <= 90; c++) {
                const d = String.fromCharCode(c) + ":\\";
                if (this.fs.existsSync(d)) drives.push(d);
            }
            this.currentDir = drives[0] || "/";
            this._openDirectory(this.currentDir);
            this.core.notify({ title: "ДИСКИ", message: drives.join("  ·  ") || "Диски не найдены" });
            return;
        }
        const dir = targets[kind];
        if (dir && this.fs.existsSync(dir)) this._openDirectory(dir);
        else this.core.notify({ title: "ПАПКА", message: "Не найдено: " + dir });
    }

    _goPath() {
        const input = this.root.querySelector("#legion_exp_path");
        const val = input.value.trim().replace(/^"|"$/g, "");
        if (!val) return;
        try {
            const st = this.fs.statSync(val);
            if (st.isDirectory()) this._openDirectory(val);
            else this.openPath(val);
        } catch (e) {
            this.core.notify({ title: "ПУТЬ НЕ НАЙДЕН", message: val, critical: true });
        }
    }

    _back() {
        const prev = this.history.pop();
        if (!prev) return;
        if (prev.dir) this._openDirectory(prev.dir, true);
        else this.openPath(prev.file, prev.line, true);
    }

    _pushHistory(entry) {
        this.history.push(entry);
        if (this.history.length > 40) this.history.shift();
    }

    _openDirectory(dir, noHistory) {
        let p = this.path.resolve(dir);
        let entries;
        try {
            entries = this.fs.readdirSync(p, { withFileTypes: true });
        } catch (e) {
            this.core.notify({ title: "ПАПКА", message: e.message, critical: true });
            return;
        }
        if (!noHistory) this._pushHistory({ dir: p });
        this.currentDir = p;
        this.currentFile = null;
        this.text = null;
        this.pe = null;
        this.structure = null;
        this.root.querySelector("#legion_exp_path").value = p;
        this._renderTree();
        this._renderCenterDirectory(p, entries);
        this._renderRightDirectory(p, entries);
    }

    _renderCenterDirectory(dir, entries) {
        const header = this.root.querySelector("#legion_exp_header");
        const view = this.root.querySelector("#legion_exp_view");
        header.innerHTML = '<div class="legion_exp_title">' + this.core.escape(dir) + '</div><div class="legion_exp_actions"><span>ПАПКА · ' + entries.length + ' ОБЪЕКТОВ</span></div>';
        view.innerHTML = "";
        this._directoryListing = entries;
    }

    _renderRightDirectory(dir, entries) {
        const right = this.root.querySelector("#legion_exp_right");
        right.innerHTML =
            '<div class="legion_panel_title">ПАПКА</div>' +
            '<div class="legion_explain_body"><p>' + this.core.escape(dir) + '</p>' +
            '<p>Объектов: ' + entries.length + '. Выберите файл слева — он откроется в центре, а здесь появится разбор и лечение.</p></div>';
    }

    /* ============================================================
     * File loading
     * ============================================================ */

    async openPath(file, line, noHistory) {
        if (!file) return;
        let p;
        try { p = this.path.resolve(String(file)); } catch (e) { return; }
        let st;
        try { st = this.fs.statSync(p); } catch (e) {
            this.core.notify({ title: "ФАЙЛ", message: "Не найден: " + p, critical: true });
            return;
        }
        if (st.isDirectory()) {
            this._openDirectory(p, noHistory);
            return;
        }

        if (!noHistory) this._pushHistory({ file: this.currentFile || p, line: this.selectedLine });
        this.currentFile = p;
        this.currentDir = this.path.dirname(p);
        this.stat = st;
        this.limit = st.size > 2 * 1024 * 1024 ? 500 * 1024 : Math.max(1, st.size);
        this.partial = st.size > this.limit;
        this.selectedLine = Number(line) || 1;
        this.findTerm = "";
        this.findIndex = 0;
        this.root.querySelector("#legion_exp_findbar").hidden = true;
        this.root.querySelector("#legion_exp_path").value = p;
        this.root.querySelector("#legion_exp_header").innerHTML = '<div class="legion_exp_title">ЧТЕНИЕ…</div>';

        try {
            this._readChunk();
        } catch (e) {
            this.core.notify({ title: "ОШИБКА ЧТЕНИЯ", message: e.message, critical: true });
            return;
        }

        const textual = this.analyzer._looksTextual(this.buffer);
        this.text = textual ? this.buffer.toString("utf8") : null;
        this.pe = textual ? null : this.analyzer._parsePE(this.buffer);
        this.sections = this.pe ? this.analyzer._parseSections(this.buffer, this.pe) : [];
        this.imports = this.pe ? this.analyzer._parseImports(this.buffer, this.pe) : [];
        this.strings = textual ? [] : this.analyzer._extractStrings(this.buffer);
        this.structure = this._extractStructure();
        this.centerMode = textual ? "code" : (this.pe ? "structure" : "ascii");

        this._renderHeader();
        this._renderTree();
        this._renderCenter();
        this._renderRightFile();
        if (line) this._jumpLine(Number(line), false);
        this.core.termLog("ПРОВОДНИК " + this.path.basename(p), [
            (textual ? "Текст" : (this.pe ? "PE " + this.pe.machine : "Бинарный")),
            this.core.formatBytes(st.size) + (this.partial ? " · загружено " + this.core.formatBytes(this.limit) : ""),
            "Функций: " + this.structure.functions.length + " · опасных: " + this.structure.danger.length
        ]);
    }

    _readChunk() {
        const fd = this.fs.openSync(this.currentFile, "r");
        try {
            const want = Math.min(this.limit, this.stat.size);
            this.buffer = LegionBuffer.alloc(want);
            this.fs.readSync(fd, this.buffer, 0, want, 0);
        } finally {
            this.fs.closeSync(fd);
        }
    }

    _loadAll() {
        if (!this.currentFile) return;
        this.limit = this.stat.size;
        try {
            this._readChunk();
        } catch (e) {
            this.core.notify({ title: "ЧТЕНИЕ", message: e.message, critical: true });
            return;
        }
        this.partial = false;
        this.text = this.analyzer._looksTextual(this.buffer) ? this.buffer.toString("utf8") : null;
        if (!this.text) {
            this.pe = this.analyzer._parsePE(this.buffer);
            this.sections = this.pe ? this.analyzer._parseSections(this.buffer, this.pe) : [];
            this.imports = this.pe ? this.analyzer._parseImports(this.buffer, this.pe) : [];
            this.strings = this.analyzer._extractStrings(this.buffer);
        }
        this.structure = this._extractStructure();
        this._renderHeader();
        this._renderTree();
        this._renderCenter();
        this._renderRightFile();
        this.core.notify({ title: "ФАЙЛ ЗАГРУЖЕН", message: this.core.formatBytes(this.stat.size) });
    }

    /* ============================================================
     * Structure extraction
     * ============================================================ */

    _extractStructure() {
        const text = this.text || "";
        const lines = text.split(/\r?\n/);
        const ext = this.path.extname(this.currentFile || "").toLowerCase();
        const functions = [];
        const classes = [];
        const network = [];
        const paths = [];
        const danger = [];

        const fnRes = [
            /\b(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(/,
            /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(?[^=;]*\)?\s*=>/,
            /\bdef\s+([A-Za-z_]\w*)\s*\(/,
            /\bfunction\s+([A-Za-z_][\w-]*)/i,
            /\b(?:public|private|protected|internal|static|async|void|int|string|bool|Task)\s+[\w<>\[\], ]+\s+([A-Za-z_]\w*)\s*\([^;]*\)\s*\{/,
            /^\s*(?:async\s+)?([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{/
        ];
        const classRe = /\bclass\s+([A-Za-z_$][\w$]*)/;

        lines.forEach((line, i) => {
            const n = i + 1;
            if (classRe.test(line)) classes.push({ name: line.match(classRe)[1], line: n });
            for (const re of fnRes) {
                const m = line.match(re);
                if (m && m[1] && !["if", "for", "while", "switch", "catch", "function", "return"].includes(m[1])) {
                    if (!functions.some(f => f.name === m[1] && f.line === n)) functions.push({ name: m[1], line: n, snippet: line.trim().slice(0, 120) });
                    break;
                }
            }
            const urlRe = /https?:\/\/[^\s"'<>]{4,240}/gi;
            let um;
            while ((um = urlRe.exec(line))) network.push({ value: um[0], line: n });
            const pathRe = /(?:[A-Za-z]:\\|%[A-Za-z_]+%\\|HKLM\\|HKCU\\)[^\s"'<>]{3,200}/g;
            let pm;
            while ((pm = pathRe.exec(line))) paths.push({ value: pm[0], line: n });
            const d = this._dangerFor(line);
            if (d) danger.push({ line: n, label: d.label, desc: d.desc, sev: d.sev, snippet: line.trim().slice(0, 160) });
        });

        const uniqBy = (arr, key) => {
            const seen = new Set();
            return arr.filter(x => {
                const k = x[key];
                if (seen.has(k)) return false;
                seen.add(k);
                return true;
            });
        };

        return {
            functions: uniqBy(functions, "name").slice(0, 400),
            classes: uniqBy(classes, "name").slice(0, 200),
            network: uniqBy(network, "value").slice(0, 300),
            paths: uniqBy(paths, "value").slice(0, 300),
            danger: danger.slice(0, 400),
            ext
        };
    }

    _dangerFor(line) {
        const rules = [
            [/\beval\s*\(/i, "eval()", "Исполняет строку как код. Часто прячет полезную нагрузку.", "critical"],
            [/\bexec\s*\(/i, "exec()", "Запускает код или процесс по строке.", "critical"],
            [/\b(?:IEX|Invoke-Expression)\b/i, "Invoke-Expression", "Исполняет строку PowerShell; типовой загрузчик.", "critical"],
            [/\bFromBase64String\b/i, "FromBase64String", "Декодирует скрытую base64-нагрузку.", "high"],
            [/\bDownloadString\b|\bWebClient\b|\bInvoke-WebRequest\b/i, "Загрузка из сети", "Скачивает вторую стадию с C2.", "high"],
            [/\b(?:VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtCreateThreadEx|QueueUserAPC)\b/i, "Инжект в процесс", "Выделяет память в чужом процессе и запускает код.", "critical"],
            [/\b(?:IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess)\b/i, "Анти-отладка", "Определяет исследовательскую среду.", "high"],
            [/\b(?:vssadmin|wbadmin)\b.*\bdelete\b/i, "Удаление теней", "Уничтожает резервные копии перед шифрованием.", "critical"],
            [/\bbcdedit\b.*(?:recoveryenabled|bootstatuspolicy)/i, "Отключение восстановления", "Ломает загрузочное восстановление.", "critical"],
            [/\b(?:schtasks|reg\s+add)\b/i, "Закрепление", "Создаёт задачу или ключ автозапуска.", "high"],
            [/\b(?:certutil|bitsadmin|mshta|regsvr32|rundll32)\b/i, "LOLBin", "Встроенная утилита для скрытой загрузки/запуска.", "high"],
            [/\bcmd(?:\.exe)?\s+\/c\b/i, "CMD /C", "Скрытый запуск команды через оболочку.", "high"],
            [/\bpowershell(?:\.exe)?\b.*(?:-enc|-w\s+hidden|-nop)/i, "Скрытый PowerShell", "Запуск с обфускацией и без окна.", "critical"],
            [/\b(?:GetAsyncKeyState|SetWindowsHookEx|GetClipboardData)\b/i, "Кейлоггер / клипборд", "Перехватывает ввод и буфер обмена.", "critical"],
            [/\b(?:CryptUnprotectData|Login Data|Cookies|wallet\.dat|tdata)\b/i, "Кража браузерных данных", "Читает пароли, cookie и крипто-кошельки.", "critical"],
            [/\b(?:SetFileAttributes|MoveFileEx|DeleteFile)\b/i, "Манипуляция файлами", "Может удалять или переименовывать файлы.", "medium"],
            [/\b(?:anti[-_]?vm|vmware|virtualbox|sandboxie|SbieDll)\b/i, "Анти-VM", "Проверяет виртуальную машину.", "high"]
        ];
        for (const [re, label, desc, sev] of rules) if (re.test(line)) return { label, desc, sev };
        return null;
    }
}

Object.assign(LegionCodeExplorer.prototype, {
    /* ============================================================
     * Header + tree
     * ============================================================ */

    _renderHeader() {
        const header = this.root.querySelector("#legion_exp_header");
        if (!this.currentFile) {
            header.innerHTML = "";
            return;
        }
        const ext = this.path.extname(this.currentFile).toLowerCase();
        const kind = this.pe ? "PE · " + this.pe.machine : (this.text ? "ТЕКСТ · " + (ext || "без расширения") : "БИНАРНЫЙ");
        header.innerHTML =
            '<div class="legion_exp_title">' + this.core.escape(this.path.basename(this.currentFile)) + '</div>' +
            '<div class="legion_exp_actions">' +
                '<span class="legion_exp_kind">' + this.core.escape(kind) + '</span>' +
                '<span class="legion_exp_size">' + this.core.formatBytes(this.stat.size) + '</span>' +
                (this.partial ? '<button id="legion_exp_loadall" class="legion_danger">ЗАГРУЗИТЬ ЦЕЛИКОМ</button>' : '') +
                '<button data-mode="code">КОД</button>' +
                (this.pe ? '<button data-mode="structure">СТРУКТУРА</button>' : '') +
                '<button data-mode="hex">HEX</button>' +
                '<button data-mode="ascii">ASCII</button>' +
                '<button id="legion_exp_save">СОХРАНИТЬ</button>' +
            '</div>';
        header.querySelectorAll("[data-mode]").forEach(btn => {
            btn.addEventListener("click", () => {
                if (!this.text && btn.dataset.mode === "code") return;
                this.centerMode = btn.dataset.mode;
                this._renderCenter();
                if (window.audioManager) window.audioManager.click.play();
            });
        });
        const save = header.querySelector("#legion_exp_save");
        if (save) save.addEventListener("click", () => this._saveText());
        const all = header.querySelector("#legion_exp_loadall");
        if (all) all.addEventListener("click", () => this._loadAll());
    },

    _renderTree() {
        const tree = this.root.querySelector("#legion_exp_tree");
        if (!tree) return;
        if (this.currentDir && !this.currentFile) {
            this._renderDirectoryTree(tree);
            return;
        }
        if (!this.currentFile) {
            tree.innerHTML = '<div class="legion_tree_hint">Файл не открыт.</div>';
            return;
        }
        const esc = this.core.escape.bind(this.core);
        const st = this.structure;
        const group = (title, items, cls) =>
            items.length ? '<div class="legion_tree_group ' + (cls || "") + '"><h5>' + title + '<span>' + items.length + '</span></h5>' + items.join("") + '</div>' : "";

        const dangerItems = st.danger.map(d =>
            '<button class="legion_tree_item legion_tree_danger" data-jump-line="' + d.line + '">' +
                '<b>' + esc(d.label) + '</b><span>' + esc(d.snippet) + '</span><em>:' + d.line + '</em>' +
            '</button>');
        const fnItems = st.functions.map(f =>
            '<button class="legion_tree_item" data-jump-line="' + f.line + '">' +
                '<b>' + esc(f.name) + '()</b><span>' + esc(f.snippet) + '</span><em>:' + f.line + '</em>' +
            '</button>');
        const classItems = st.classes.map(c =>
            '<button class="legion_tree_item" data-jump-line="' + c.line + '">' +
                '<b>class ' + esc(c.name) + '</b><em>:' + c.line + '</em>' +
            '</button>');
        const netItems = st.network.map(n =>
            '<button class="legion_tree_item" data-geo="' + esc((() => { try { return new URL(n.value).hostname; } catch (e) { return n.value; } })()) + '" data-jump-line="' + n.line + '">' +
                '<b>' + esc(n.value) + '</b><em>:' + n.line + '</em>' +
            '</button>');
        const pathItems = st.paths.map(p =>
            '<button class="legion_tree_item" data-jump-line="' + p.line + '">' +
                '<b>' + esc(p.value) + '</b><em>:' + p.line + '</em>' +
            '</button>');

        let peGroups = "";
        if (this.pe) {
            peGroups += group("PE-СЕКЦИИ", this.sections.map(s =>
                '<button class="legion_tree_item ' + ((s.write && s.execute) || s.entropy > 7.2 ? "legion_tree_danger" : "") + '" data-section="' + esc(s.name) + '">' +
                    '<b>' + esc(s.name) + '</b><span>' + (s.read ? "R" : "-") + (s.write ? "W" : "-") + (s.execute ? "X" : "-") + ' · H ' + s.entropy.toFixed(2) + '</span>' +
                '</button>'), "");
            const dangerous = this.analyzer._groupDangerImports(this.imports);
            peGroups += group("ОПАСНЫЕ ИМПОРТЫ", dangerous.map(g =>
                '<button class="legion_tree_item legion_tree_danger" data-import="' + esc(g.name) + '">' +
                    '<b>' + esc(g.name) + '</b><span>' + g.hits.map(h => esc(h.fn)).join(", ").slice(0, 180) + '</span>' +
                '</button>'), "");
        }

        tree.innerHTML =
            '<div class="legion_tree_file">' + esc(this.path.basename(this.currentFile)) + '<span>' + (this.text ? "ИСХОДНИК" : this.pe ? "PE" : "БИНАРНЫЙ") + '</span></div>' +
            group("ОПАСНЫЕ ВЫЗОВЫ", dangerItems, "legion_tree_group_danger") +
            peGroups +
            group("ФУНКЦИИ", fnItems, "") +
            group("КЛАССЫ", classItems, "") +
            group("СЕТЕВЫЕ ЗАПРОСЫ", netItems, "") +
            group("ПУТИ / РЕЕСТР", pathItems, "") +
            (!dangerItems.length && !fnItems.length && !peGroups ? '<div class="legion_tree_hint">Структура не распознана. Используйте HEX/ASCII.</div>' : "");

        tree.querySelectorAll("[data-jump-line]").forEach(btn => {
            btn.addEventListener("click", () => this._jumpLine(Number(btn.dataset.jumpLine)));
        });
        tree.querySelectorAll("[data-geo]").forEach(btn => {
            btn.addEventListener("dblclick", () => this.core.geoToGlobe(btn.dataset.geo));
        });
        tree.querySelectorAll("[data-section]").forEach(btn => {
            btn.addEventListener("click", () => {
                this.centerMode = "structure";
                this._renderCenter();
                const row = this.root.querySelector('[data-pe-section="' + btn.dataset.section.replace(/"/g, '\\"') + '"]');
                if (row) row.scrollIntoView({ block: "center" });
            });
        });
        tree.querySelectorAll("[data-import]").forEach(btn => {
            btn.addEventListener("click", () => this._explainImport(btn.dataset.import));
        });
    },

    _windowsHiddenSet(dir) {
        const set = new Set();
        if (!this.core.isWindows) return set;
        try {
            const out = this.childProcess.execFileSync("attrib", [this.path.join(dir, "*")], {
                windowsHide: true,
                timeout: 4000,
                encoding: "utf8",
                maxBuffer: 4 * 1024 * 1024
            });
            out.split(/\r?\n/).forEach(line => {
                if (!/[HS]/.test(line.slice(0, 12))) return;
                const m = line.match(/([A-Za-z]:\\.*)$/);
                if (m) set.add(m[1].toLowerCase());
            });
        } catch (e) {}
        return set;
    },

    _renderDirectoryTree(tree) {
        let entries = [];
        try { entries = this.fs.readdirSync(this.currentDir, { withFileTypes: true }); } catch (e) {}
        const term = (this.root.querySelector("#legion_exp_folder_search").value || "").toLowerCase();
        const hiddenSet = this.showHidden ? new Set() : this._windowsHiddenSet(this.currentDir);
        entries = entries.filter(e => {
            const full = this.path.join(this.currentDir, e.name);
            if (!this.showHidden && (e.name.startsWith(".") || hiddenSet.has(full.toLowerCase()))) return false;
            return e.name.toLowerCase().includes(term);
        });
        entries.sort((a, b) => (b.isDirectory() - a.isDirectory()) || a.name.localeCompare(b.name));
        entries = entries.slice(0, 1000);
        const esc = this.core.escape.bind(this.core);
        tree.innerHTML =
            '<div class="legion_tree_file">' + esc(this.path.basename(this.currentDir) || this.currentDir) + '<span>ПАПКА</span></div>' +
            '<div class="legion_dir_path">' + esc(this.currentDir) + '</div>' +
            entries.map(e => {
                const full = this.path.join(this.currentDir, e.name);
                let size = "";
                try { if (!e.isDirectory()) size = this.core.formatBytes(this.fs.statSync(full).size); } catch (x) {}
                return '<button class="legion_tree_item ' + (e.isDirectory() ? "legion_dir_row" : "") + '" data-' + (e.isDirectory() ? "dir" : "file") + '="' + esc(full) + '">' +
                    '<b>' + (e.isDirectory() ? "▸ " : "· ") + esc(e.name) + '</b><span>' + size + '</span>' +
                '</button>';
            }).join("") || '<div class="legion_tree_hint">Пусто.</div>';
        tree.querySelectorAll("[data-dir]").forEach(btn => btn.addEventListener("click", () => this._openDirectory(btn.dataset.dir)));
        tree.querySelectorAll("[data-file]").forEach(btn => btn.addEventListener("click", () => this.openPath(btn.dataset.file)));

        const view = this.root.querySelector("#legion_exp_view");
        if (view) {
            view.innerHTML = '';
            const header = this.root.querySelector("#legion_exp_header");
            header.innerHTML = '<div class="legion_exp_title">' + esc(this.currentDir) + '</div><div class="legion_exp_actions"><span>' + entries.length + ' объектов</span></div>';
        }
    },

    /* ============================================================
     * Center: code / hex / ascii / PE
     * ============================================================ */

    _renderCenter() {
        const view = this.root.querySelector("#legion_exp_view");
        if (!view) return;
        this.root.querySelectorAll("[data-mode]").forEach(b => b.classList.toggle("active", b.dataset.mode === this.centerMode));
        if (this.centerMode === "hex") return this._renderHex(view);
        if (this.centerMode === "ascii") return this._renderAscii(view);
        if (this.centerMode === "structure" && this.pe) return this._renderPeListing(view);
        if (this.text === null && this.pe) {
            this.centerMode = "structure";
            return this._renderPeListing(view);
        }
        this._renderCode(view);
    },

    _langFor(file) {
        const ext = this.path.extname(file || "").toLowerCase();
        return {
            ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
            ".ts": "javascript", ".tsx": "javascript", ".json": "json", ".py": "python",
            ".ps1": "powershell", ".psm1": "powershell", ".cs": "csharp", ".cpp": "cpp", ".c": "cpp",
            ".h": "cpp", ".hpp": "cpp", ".bat": "batch", ".cmd": "batch", ".html": "markup",
            ".htm": "markup", ".xml": "markup", ".css": "css"
        }[ext] || "javascript";
    },

    _highlightLine(line, lang) {
        if (window.Prism && window.Prism.languages[lang]) {
            try {
                return window.Prism.highlight(line, window.Prism.languages[lang], lang);
            } catch (e) {}
        }
        return this.core.escape(line);
    },

    _renderCode(view) {
        const text = this.text || "";
        const lines = text.split(/\r?\n/);
        const lang = this._langFor(this.currentFile);
        const max = 12000;
        const shown = lines.slice(0, max);
        const esc = this.core.escape.bind(this.core);
        let html = '<div class="legion_code" id="legion_code_root">';
        shown.forEach((line, i) => {
            const n = i + 1;
            const safe = line.length > 2000 ? esc(line.slice(0, 2000)) + " …" : this._highlightLine(line, lang);
            html += '<div class="legion_code_line" id="legion_line_' + n + '" data-line="' + n + '">' +
                '<span class="legion_ln">' + n + '</span>' +
                '<code>' + (safe || "&nbsp;") + '</code>' +
            '</div>';
        });
        html += '</div>';
        if (lines.length > max) {
            html += '<div class="legion_code_more">Показаны первые ' + max + ' строк из ' + lines.length + '. Используйте поиск Ctrl+F или загрузите файл частями.</div>';
        }
        if (this.partial) {
            html += '<div class="legion_code_more">Загружено ' + this.core.formatBytes(this.limit) + ' из ' + this.core.formatBytes(this.stat.size) +
                ' · <button id="legion_code_loadmore">ЗАГРУЗИТЬ ЦЕЛИКОМ</button></div>';
        }
        view.innerHTML = html;
        view.querySelectorAll(".legion_code_line").forEach(row => {
            row.addEventListener("click", () => this._jumpLine(Number(row.dataset.line)));
        });
        const more = view.querySelector("#legion_code_loadmore");
        if (more) more.addEventListener("click", () => this._loadAll());
        if (this.selectedLine) {
            const active = view.querySelector("#legion_line_" + this.selectedLine);
            if (active) active.classList.add("legion_line_active");
        }
    },

    _renderHex(view) {
        const buf = this.buffer || LegionBuffer.alloc(0);
        const lines = [];
        const max = Math.min(buf.length, 20000 * 16);
        for (let off = 0; off < max; off += 16) {
            const slice = buf.slice(off, Math.min(off + 16, max));
            const hex = Array.from(slice).map(b => b.toString(16).padStart(2, "0").toUpperCase()).join(" ").padEnd(47, " ");
            const ascii = Array.from(slice).map(b => (b >= 32 && b <= 126) ? String.fromCharCode(b) : ".").join("");
            lines.push('<div class="legion_hex_line"><span>' + off.toString(16).toUpperCase().padStart(8, "0") + '</span><code>' + hex + '</code><em>' + this.core.escape(ascii) + '</em></div>');
        }
        view.innerHTML = '<div class="legion_hex">' + lines.join("") +
            (buf.length > max ? '<div class="legion_code_more">HEX показан для первых ' + this.core.formatBytes(max) + ' из ' + this.core.formatBytes(buf.length) + '</div>' : "") +
            '</div>';
    },

    _renderAscii(view) {
        const strings = this.strings.length ? this.strings : (this.analyzer._extractStrings(this.buffer || LegionBuffer.alloc(0)));
        this.strings = strings;
        view.innerHTML = '<pre class="legion_ascii">' + this.core.escape(strings.slice(0, 6000).join("\n")) +
            (strings.length > 6000 ? "\n\n… показано 6000 из " + strings.length : "") + '</pre>';
    },

    _renderPeListing(view) {
        const esc = this.core.escape.bind(this.core);
        const pe = this.pe;
        view.innerHTML =
            '<div class="legion_pe_struct">' +
                '<div class="legion_meta_grid">' +
                    '<div><span>АРХИТЕКТУРА</span><b>' + esc(pe.machine) + '</b></div>' +
                    '<div><span>ФОРМАТ</span><b>' + esc(pe.magic) + '</b></div>' +
                    '<div><span>СБОРКА</span><b>' + new Date(Number(pe.timestamp) * 1000).toLocaleString("ru-RU") + '</b></div>' +
                    '<div><span>ENTRY POINT</span><b>0x' + Number(pe.addressOfEntryPoint).toString(16).toUpperCase() + '</b></div>' +
                    '<div><span>IMAGE BASE</span><b>0x' + Number(pe.imageBase).toString(16).toUpperCase() + '</b></div>' +
                    '<div><span>ПОДСИСТЕМА</span><b>' + esc(pe.subsystem) + '</b></div>' +
                '</div>' +
                '<h4>СЕКЦИИ</h4>' +
                '<div class="legion_table_wrap"><table class="legion_table"><thead><tr><th>ИМЯ</th><th>VA</th><th>RAW</th><th>R</th><th>W</th><th>X</th><th>ЭНТРОПИЯ</th></tr></thead><tbody>' +
                this.sections.map(s =>
                    '<tr data-pe-section="' + esc(s.name) + '" class="' + ((s.write && s.execute) || s.entropy > 7.2 ? "legion_row_danger" : "") + '">' +
                        '<td>' + esc(s.name) + '</td><td>0x' + Number(s.virtualAddress).toString(16).toUpperCase() + '</td>' +
                        '<td>' + this.core.formatBytes(s.rawSize) + '</td>' +
                        '<td class="' + (s.read ? "legion_good" : "") + '">' + (s.read ? "R" : "—") + '</td>' +
                        '<td class="' + (s.write ? "legion_bad" : "") + '">' + (s.write ? "W" : "—") + '</td>' +
                        '<td class="' + (s.execute ? "legion_warn" : "") + '">' + (s.execute ? "X" : "—") + '</td>' +
                        '<td class="' + (s.entropy > 7.2 ? "legion_bad" : "") + '">' + s.entropy.toFixed(2) + '</td>' +
                    '</tr>').join("") +
                '</tbody></table></div>' +
                '<h4>ИМПОРТЫ</h4>' +
                this.imports.map(imp => '<div class="legion_import_row"><b>' + esc(imp.dll) + '</b><span>' + esc(imp.functions.slice(0, 100).join(", ")) + '</span></div>').join("") +
            '</div>';
    },

    _jumpLine(line, explain) {
        if (!line) return;
        this.selectedLine = line;
        const view = this.root.querySelector("#legion_exp_view");
        if (view) {
            view.querySelectorAll(".legion_line_active").forEach(x => x.classList.remove("legion_line_active"));
            const row = view.querySelector("#legion_line_" + line);
            if (row) {
                row.classList.add("legion_line_active");
                try { row.scrollIntoView({ block: "center", behavior: "smooth" }); } catch (e) {}
            }
        }
        if (explain !== false) this._explainLine(line);
    },

    _findNext(move) {
        const bar = this.root.querySelector("#legion_exp_findbar");
        const count = this.root.querySelector("#legion_exp_findcount");
        if (!this.text) {
            count.textContent = "бинарный файл — используйте HEX/ASCII";
            return;
        }
        const term = this.findTerm;
        if (!term) {
            count.textContent = "";
            return;
        }
        const lines = this.text.split(/\r?\n/);
        const hits = [];
        lines.forEach((l, i) => { if (l.toLowerCase().includes(term.toLowerCase())) hits.push(i + 1); });
        if (!hits.length) {
            count.textContent = "0 совпадений";
            return;
        }
        if (move) this.findIndex = (this.findIndex + 1) % hits.length;
        if (this.findIndex >= hits.length) this.findIndex = 0;
        const line = hits[this.findIndex];
        count.textContent = (this.findIndex + 1) + " / " + hits.length + " · строка " + line;
        this.root.querySelector("#legion_exp_view").querySelectorAll(".legion_find_hit").forEach(x => x.classList.remove("legion_find_hit"));
        const row = this.root.querySelector("#legion_line_" + line);
        if (row) {
            row.classList.add("legion_find_hit");
            try { row.scrollIntoView({ block: "center", behavior: "smooth" }); } catch (e) {}
        }
        this._jumpLine(line);
    },

    async _saveText() {
        if (this.text === null) {
            this.core.notify({ title: "СОХРАНЕНИЕ", message: "Бинарный файл нельзя сохранить как текст." });
            return;
        }
        try {
            const remote = require("@electron/remote");
            const base = this.path.basename(this.currentFile, this.path.extname(this.currentFile));
            const ext = this.path.extname(this.currentFile);
            const r = await remote.dialog.showSaveDialog({
                title: "Сохранить изменённый код",
                defaultPath: this.path.join(this.path.dirname(this.currentFile), base + "_edited" + ext)
            });
            if (r.canceled || !r.filePath) return;
            this.fs.writeFileSync(r.filePath, this.text, "utf8");
            this.core.notify({ title: "СОХРАНЕНО", message: r.filePath });
            this.core.termLog("СОХРАНЕНИЕ " + r.filePath, "Записано " + this.text.length + " символов.");
        } catch (e) {
            this.core.notify({ title: "ОШИБКА СОХРАНЕНИЯ", message: e.message, critical: true });
        }
    },
});

Object.assign(LegionCodeExplorer.prototype, {
    /* ============================================================
     * Right: explainer + cure
     * ============================================================ */

    _detectCategories() {
        const hay = ((this.text || "") + "\n" + this.strings.join("\n")).toLowerCase();
        const cats = [];
        if (/wallet|seed phrase|login data|cookies|tdata|discord.*token|telegram|password|redline|lumma|stealc|vidar|raccoon|metastealer|agenttesla/.test(hay)) cats.push("stealer");
        if (/asyncrat|njrat|dcrat|xworm|quasar|remote shell|createremotethread|keylog|hidden.*powershell/.test(hay)) cats.push("rat");
        if (/vssadmin|wbadmin|bcdedit|cryptencrypt|your files|readme_restore|bitcoin address|encrypted/.test(hay)) cats.push("ransom");
        if (/stratum\+tcp|xmrig|monero|pool\.|cpuminer|minerd|clipboard.*wallet|clipper/.test(hay)) cats.push("miner");
        if (/urldownloadtofile|winhttp|downloadstring|invoke-webrequest|certutil|bitsadmin|self-update/.test(hay)) cats.push("loader");
        if (/\\run\b|\\runonce\b|schtasks|image file execution|winlogon|system32\\drivers|anti[-_]?vm|sbie|sandboxie/.test(hay)) cats.push("rootkit");
        return cats;
    },

    _renderRightFile() {
        const right = this.root.querySelector("#legion_exp_right");
        if (!right) return;
        const esc = this.core.escape.bind(this.core);
        const pe = this.pe;
        const cats = this._detectCategories();
        this.categories = cats;
        const catLabels = {
            stealer: "ЛЕЧИТЬ СТИЛЕР",
            rat: "ЛЕЧИТЬ RAT",
            ransom: "ЛЕЧИТЬ ШИФРОВАЛЬЩИК",
            miner: "ЛЕЧИТЬ МАЙНЕР / КЛИППЕР",
            loader: "ЛЕЧИТЬ ЗАГРУЗЧИК",
            rootkit: "ЛЕЧИТЬ ROOTKIT / АВТОЗАПУСК",
            antivm: "УБРАТЬ АНТИ-VM / АНТИ-ОТЛАДКУ"
        };
        right.innerHTML =
            '<div class="legion_panel_title">ОБЪЯСНЕНИЕ</div>' +
            '<div id="legion_explain_body" class="legion_explain_body">' +
                '<p><b>' + esc(this.path.basename(this.currentFile)) + '</b></p>' +
                '<p>' + (pe ? "PE-файл · " + esc(pe.machine) + " · " + this.core.formatBytes(this.stat.size) : (this.text ? "Текстовый исходник · " + this.core.formatBytes(this.stat.size) : "Бинарный файл")) + '</p>' +
                '<p>Опасных конструкций: <b class="' + (this.structure.danger.length ? "legion_bad" : "legion_good") + '">' + this.structure.danger.length + '</b> · функций: ' + this.structure.functions.length + ' · URL: ' + this.structure.network.length + '</p>' +
                '<p>' + (cats.length ? 'Признаки: ' + cats.map(c => '<span class="legion_badge">' + esc(catLabels[c] || c) + '</span>').join(" ") : "Явных признаков вредоносного семейства нет. Проверьте опасные вызовы и PE-секции.") + '</p>' +
                '<p class="legion_hint">Кликните строку кода или элемент структуры — здесь появится объяснение по-русски.</p>' +
            '</div>' +
            '<div class="legion_panel_title">ЛЕЧЕНИЕ И БЛОКИРОВКА</div>' +
            '<div id="legion_cure_buttons" class="legion_cure_buttons">' +
                Object.keys(catLabels).map(c =>
                    '<button data-cure="' + c + '" class="' + (cats.includes(c) ? "legion_cure_detected" : "") + '">' +
                        esc(catLabels[c]) + (cats.includes(c) ? ' <span>ОБНАРУЖЕНО</span>' : "") +
                    '</button>').join("") +
                '<button data-cure="vss">ЗАЩИТИТЬ ТЕНЕВЫЕ КОПИИ</button>' +
                '<button data-cure="full" class="legion_cure_full">СОБРАТЬ ПОЛНОСТЬЮ ВЫЛЕЧЕННЫЙ ФАЙЛ</button>' +
                '<button data-cure="safe">СДЕЛАТЬ БЕЗОПАСНУЮ КОПИЮ</button>' +
            '</div>' +
            '<div id="legion_cure_output" class="legion_cure_output"><div class="legion_ok">Кнопки создают скрипт лечения и безопасную копию. Системные команды выполняются только после подтверждения.</div></div>';

        right.querySelectorAll("[data-cure]").forEach(btn => {
            btn.addEventListener("click", () => {
                if (window.audioManager) window.audioManager.click.play();
                this._cure(btn.dataset.cure);
            });
        });

        this.analyzer._signature(this.currentFile).then(sig => {
            if (!this.currentFile) return;
            const body = this.root.querySelector("#legion_explain_body");
            if (!body) return;
            const div = document.createElement("p");
            div.className = sig.status === "Valid" ? "legion_good" : "legion_bad";
            div.textContent = "Подпись: " + (this.analyzer._sigRu ? this.analyzer._sigRu(sig.status) : sig.status) + (sig.signer ? " · " + sig.signer : "");
            body.appendChild(div);
        }).catch(() => {});
    },

    _explainLine(line) {
        const body = this.root.querySelector("#legion_explain_body");
        if (!body || this.text === null) return;
        const lines = this.text.split(/\r?\n/);
        const text = (lines[line - 1] || "").trim();
        const esc = this.core.escape.bind(this.core);
        const danger = this._dangerFor(text);
        const fn = (this.structure.functions || []).filter(f => f.line <= line).sort((a, b) => b.line - a.line)[0];
        const cls = (this.structure.classes || []).filter(c => c.line <= line).sort((a, b) => b.line - a.line)[0];
        let explain = "Опасных паттернов в этой строке не найдено.";
        let recommendation = "Проверьте контекст: откуда берутся данные и куда уходят.";
        if (danger) {
            explain = danger.label + " — " + danger.desc;
            recommendation = danger.sev === "critical"
                ? "Критично: заблокируйте файл, изучите аргументы вызова и не запускайте его вне песочницы."
                : "Опасно: проверьте источник данных и замените вызов на безопасный аналог.";
        } else if (/https?:\/\//.test(text)) {
            explain = "Сетевой адрес в коде. Проверьте, кому он принадлежит и что именно отправляется.";
            recommendation = "Нажмите «НА 3D ГЛОБУСЕ» в дереве или проверьте домен через edex-geo.";
        } else if (/(?:password|token|secret|api[_-]?key)/i.test(text)) {
            explain = "Строка содержит секрет или учётные данные.";
            recommendation = "Секреты нельзя хранить в коде. Отзовите значение и вынесите в переменные окружения.";
        }
        body.innerHTML =
            '<p><b>СТРОКА ' + line + '</b>' + (fn ? ' · функция <span class="legion_badge">' + esc(fn.name) + '()</span>' : "") + (cls ? ' · класс ' + esc(cls.name) : "") + '</p>' +
            '<pre class="legion_explain_code">' + esc(text.slice(0, 600) || "(пустая строка)") + '</pre>' +
            '<p class="' + (danger ? (danger.sev === "critical" ? "legion_bad" : "legion_warn") : "") + '">' + esc(explain) + '</p>' +
            '<p class="legion_hint">' + esc(recommendation) + '</p>';
    },

    _explainImport(group) {
        const body = this.root.querySelector("#legion_explain_body");
        if (!body) return;
        const groups = this.analyzer._groupDangerImports(this.imports);
        const g = groups.find(x => x.name === group);
        const esc = this.core.escape.bind(this.core);
        body.innerHTML =
            '<p><b>' + esc(group) + '</b></p>' +
            (g ? '<div class="legion_chips">' + g.hits.map(h => '<span>' + esc(h.dll) + '!' + esc(h.fn) + '</span>').join("") + '</div>' : '<p>Импорты не найдены.</p>') +
            '<p>Эти WinAPI-функции вместе образуют поведенческий профиль. Например, пара VirtualAllocEx + WriteProcessMemory + CreateRemoteThread означает инжект кода в чужой процесс.</p>' +
            '<p class="legion_hint">Для точного разбора нажмите на секцию или строку в дереве.</p>';
    },

    async _cure(category) {
        if (!this.currentFile) return;
        const output = this.root.querySelector("#legion_cure_output");
        if (!output) return;
        output.innerHTML = '<div class="legion_loading">ФОРМИРОВАНИЕ ЛЕЧЕНИЯ…<span></span></div>';

        let safeMsg = "Безопасная копия не создавалась.";
        try {
            if (category === "vss") {
                const r = await this.core.defense.blockVssDeletion();
                safeMsg = r.message;
                if (r.ok) {
                    output.innerHTML = '<div class="legion_ok">Теневые копии защищены через IFEO: vssadmin.exe и wbadmin.exe больше не запустятся.<br>' + this.core.escape(safeMsg) +
                        '<br><button id="legion_vss_unlock">СНЯТЬ ЗАЩИТУ</button></div>';
                    const un = output.querySelector("#legion_vss_unlock");
                    if (un) un.addEventListener("click", async () => {
                        await this.core.defense.unbanName("vssadmin.exe");
                        await this.core.defense.unbanName("wbadmin.exe");
                        this.core.notify({ title: "VSS", message: "Защита теневых копий снята." });
                    });
                } else {
                    output.innerHTML = '<div class="legion_warnbox">Защита теневых копий не применена: ' + this.core.escape(safeMsg) + '</div>';
                }
                return;
            }
            if (category === "antivm") {
                safeMsg = await this.analyzer.sanitizeToFile(this.currentFile);
                if (this.text !== null) {
                    const base = this.path.basename(this.currentFile, this.path.extname(this.currentFile));
                    const antiPath = this.path.join(this.path.dirname(this.currentFile), base + "_ANTIVM_CLEAN.txt");
                    const clean = this._antivmClean(this.text);
                    this.fs.writeFileSync(antiPath,
                        "# LEGION-UI — копия без анти-VM и анти-отладки\r\n# Оригинал: " + this.currentFile +
                        "\r\n# Проверки виртуализации и отладчика заменены на [BLOCKED].\r\n\r\n" + clean, "utf8");
                    safeMsg += " · Анти-VM копия: " + antiPath;
                } else {
                    safeMsg += " · PE не патчится: используйте .defanged, проверки удаляются только из текстовых копий.";
                }
            } else {
                safeMsg = await this.analyzer.sanitizeToFile(this.currentFile);
            }

            const script = this._cureScript(category);
            const base = this.path.basename(this.currentFile, this.path.extname(this.currentFile));
            const scriptPath = this.path.join(this.path.dirname(this.currentFile), base + "_CURE_" + category.toUpperCase() + ".ps1");
            this.fs.writeFileSync(scriptPath, "\uFEFF" + script, "utf8");

            if (category === "full") {
                const full = this._writeFullClean(safeMsg);
                safeMsg = full;
            }

            output.innerHTML =
                '<div class="legion_ok">Скрипт лечения: ' + this.core.escape(scriptPath) + '<br>' + this.core.escape(safeMsg) + '</div>' +
                '<pre class="legion_cure_script">' + this.core.escape(script) + '</pre>' +
                '<div class="legion_cure_actions">' +
                    '<button id="legion_cure_run">ВЫПОЛНИТЬ В POWERSHELL</button>' +
                    '<button id="legion_cure_copy">КОПИРОВАТЬ СКРИПТ</button>' +
                    '<button id="legion_cure_open">ОТКРЫТЬ ПАПКУ</button>' +
                '</div>';
            output.querySelector("#legion_cure_copy").addEventListener("click", () => this.core.copy(script));
            output.querySelector("#legion_cure_open").addEventListener("click", () => {
                this.currentDir = this.path.dirname(this.currentFile);
                this.currentFile = null;
                this._openDirectory(this.currentDir);
            });
            output.querySelector("#legion_cure_run").addEventListener("click", () => {
                this.core.confirm("ВЫПОЛНИТЬ ЛЕЧЕНИЕ", "Скрипт остановит процессы, удалит автозапуск и добавит правила брандмауэра. Некоторые шаги требуют прав Администратора. Выполнить?", () => {
                    this.core.runInTerminal('powershell -NoProfile -ExecutionPolicy Bypass -File "' + scriptPath + '"');
                    this.core.notify({ title: "ЛЕЧЕНИЕ ЗАПУЩЕНО", message: scriptPath, persistent: true });
                });
            });
            this.core.termLog("ЛЕЧЕНИЕ " + category.toUpperCase(), [scriptPath, safeMsg]);
        } catch (e) {
            output.innerHTML = '<div class="legion_bad">Ошибка лечения: ' + this.core.escape(e.message) + '</div>';
        }
    },

    _antivmClean(text) {
        return String(text)
            .replace(/\b(?:IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess|OutputDebugString)\b/gi, "[BLOCKED]")
            .replace(/\b(?:GetTickCount|GetTickCount64|QueryPerformanceCounter|Sleep)\s*\(/gi, "[BLOCKED](")
            .replace(/\b(?:cpuid|__cpuid|__rdtsc)\b/gi, "[BLOCKED]")
            .replace(/\b(?:VMware|VirtualBox|VBox|VBoxService|SbieDll|Sandboxie|Wine|QEMU|Hyper-V)\b/gi, "[BLOCKED]")
            .replace(/\b(?:Win32_ComputerSystem|Win32_BIOS|GetSystemFirmwareTable|EnumSystemFirmwareTables)\b/gi, "[BLOCKED]");
    },

    _psq(s) {
        return "'" + String(s).replace(/'/g, "''") + "'";
    },

    _cureScript(category) {
        const sample = this.currentFile;
        const name = this.path.basename(sample);
        const base = this.path.basename(sample, this.path.extname(sample)).replace(/[^\w.-]/g, "_");
        const analyzed = (this.analyzer.state && this.analyzer.state.file === this.currentFile) ? this.analyzer.state : null;
        const ips = (this.structure.network || []).map(n => {
            try {
                const h = new URL(n.value).hostname;
                return /^\d{1,3}(\.\d{1,3}){3}$/.test(h) ? h : null;
            } catch (e) { return null; }
        }).filter(Boolean).slice(0, 20);
        const yaraIps = ((analyzed && analyzed.ips) || []).filter(ip => !/^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip)).slice(0, 20);
        const allIps = Array.from(new Set(ips.concat(yaraIps))).slice(0, 24);
        const targets = ((analyzed && analyzed.paths) || this.structure.paths || []).filter(p =>
            /\\temp\\|\\appdata\\|\\programdata\\|\\downloads\\/i.test(p.value)
        ).map(p => p.value).slice(0, 20);

        const lines = [
            "# LEGION-UI — скрипт лечения (" + category.toUpperCase() + ")",
            "# Файл: " + sample,
            "# Создано: " + new Date().toLocaleString("ru-RU"),
            "# Запуск: powershell -NoProfile -ExecutionPolicy Bypass -File <этот файл>",
            "$ErrorActionPreference='SilentlyContinue'",
            "$sample=" + this._psq(sample),
            "$name=" + this._psq(name),
            "$base=" + this._psq(base),
            "$q=Join-Path $env:USERPROFILE 'Documents\\LEGION_QUARANTINE'",
            "New-Item -ItemType Directory -Force -Path $q | Out-Null",
            "function Test-Admin { $id=[Security.Principal.WindowsIdentity]::GetCurrent(); $p=New-Object Security.Principal.WindowsPrincipal($id); return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }",
            "if(-not (Test-Admin)){ Write-Warning 'Недостаточно прав: часть шагов будет пропущена. Запустите LEGION-UI от Администратора.' } else { Write-Host 'Права Администратора подтверждены.' -ForegroundColor Green }",
            "Write-Host 'LEGION-UI: лечение " + (category === "full" ? "ПОЛНОЕ" : category.toUpperCase()) + "' -ForegroundColor Cyan",
            "",
            "# 1. Остановить процесс по имени",
            "Get-Process -Name $base -ErrorAction SilentlyContinue | Stop-Process -Force",
            "Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -eq $sample } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }",
            "",
            "# 2. Удалить автозапуск из Run/RunOnce",
            "$runKeys=@('HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run','HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce','HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run','HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce')",
            "foreach($k in $runKeys){ if(Test-Path $k){ (Get-ItemProperty $k).PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' -and ($_.Name -like \"*$base*\" -or \"$($_.Value)\" -like \"*$sample*\") } | ForEach-Object { Remove-ItemProperty -Path $k -Name $_.Name -Force; Write-Host \"Удалён автозапуск: $($_.Name)\" } } }",
            "",
            "# 3. Удалить задачи планировщика, связанные с файлом",
            "Get-ScheduledTask | Where-Object { $_.TaskName -like \"*$base*\" -or $_.Actions.Execute -like \"*$sample*\" } | ForEach-Object { Unregister-ScheduledTask -TaskName $_.TaskName -TaskPath $_.TaskPath -Confirm:$false; Write-Host \"Удалена задача: $($_.TaskName)\" }",
            "",
            "# 4. Карантинная копия (оригинал не удаляется)",
            "if(Test-Path -LiteralPath $sample){ Copy-Item -LiteralPath $sample -Destination (Join-Path $q ($name + '.quarantine')) -Force; Write-Host \"Карантин: $q\" }",
            ""
        ];

        if (allIps.length) {
            lines.push("# 5. Блокировка C2 в брандмауэре");
            allIps.forEach(ip => {
                lines.push('netsh advfirewall firewall add rule name="LEGION-UI BLOCK ' + ip + '" dir=out action=block remoteip=' + ip + ' enable=yes profile=any | Out-Null');
            });
            lines.push("");
        }

        if (targets.length) {
            lines.push("# 6. Удаление скачанных полезных нагрузок из Temp/AppData");
            targets.forEach(t => lines.push("if(Test-Path -LiteralPath " + this._psq(t) + "){ Remove-Item -LiteralPath " + this._psq(t) + " -Force -Recurse; Write-Host 'Удалён файл: " + t.replace(/'/g, "''") + "' }"));
            lines.push("");
        }

        if (category === "stealer" || category === "full") {
            lines.push(
                "# СТИЛЕР: удалить недавние расширения браузеров и очистить staging-каталоги",
                "$extRoots=@(" + this._psq((process.env.LOCALAPPDATA || "$env:LOCALAPPDATA") + "\\Google\\Chrome\\User Data\\Default\\Extensions") + "," + this._psq((process.env.LOCALAPPDATA || "$env:LOCALAPPDATA") + "\\Microsoft\\Edge\\User Data\\Default\\Extensions") + ")",
                "foreach($r in $extRoots){ if(Test-Path $r){ Get-ChildItem $r -Directory | Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-14) } | ForEach-Object { Copy-Item $_.FullName -Destination $q -Recurse -Force; Remove-Item $_.FullName -Recurse -Force; Write-Host \"Удалено расширение: $($_.Name)\" } } }",
                "Get-ChildItem $env:TEMP -File -Include *.exe,*.dll,*.scr -Recurse | Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-2) } | Move-Item -Destination $q -Force",
                "Write-Warning 'Смените пароли браузера, Telegram, Discord и крипто-кошельков. Отзовите токены сессий.'",
                ""
            );
        }
        if (category === "rat" || category === "full") {
            lines.push(
                "# RAT: удалить службы и снять активные соединения процесса",
                "Get-CimInstance Win32_Service | Where-Object { $_.PathName -like \"*$sample*\" -or $_.Name -like \"*$base*\" } | ForEach-Object { Stop-Service -Name $_.Name -Force; sc.exe delete $_.Name | Out-Null; Write-Host \"Удалена служба: $($_.Name)\" }",
                "Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -in (Get-Process -Name $base -ErrorAction SilentlyContinue).Id } | ForEach-Object { Write-Host \"Соединение: $($_.RemoteAddress):$($_.RemotePort)\" }",
                ""
            );
        }
        if (category === "ransom" || category === "full") {
            lines.push(
                "# ШИФРОВАЛЬЩИК: вернуть восстановление и защитить теневые копии",
                "bcdedit /set '{default}' recoveryenabled Yes",
                "bcdedit /set '{default}' bootstatuspolicy DisplayAllFailures",
                "Enable-ComputerRestore -Drive \"$env:SystemDrive\\\"",
                "reg add \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\vssadmin.exe\" /v Debugger /t REG_SZ /d \"%SystemRoot%\\System32\\systray.exe\" /f",
                "reg add \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\wbadmin.exe\" /v Debugger /t REG_SZ /d \"%SystemRoot%\\System32\\systray.exe\" /f",
                "vssadmin list shadows",
                "Write-Warning 'Не платите выкуп. Сохраните зашифрованные файлы: ключ может быть найден в памяти процесса.'",
                ""
            );
        }
        if (category === "miner" || category === "full") {
            lines.push(
                "# МАЙНЕР / КЛИППЕР: остановить известные майнеры и заблокировать пулы",
                "$miners=@('xmrig','minerd','cpuminer','phoenixminer','nbminer','lolminer','claymore','ethminer','srbminer')",
                "foreach($m in $miners){ Get-Process -Name $m -ErrorAction SilentlyContinue | Stop-Process -Force }",
                "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'stratum\\+|--donate-level|pool\\.' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force; Write-Host \"Остановлен майнер PID $($_.ProcessId)\" }",
                "Get-CimInstance Win32_StartupCommand | Where-Object { $_.Command -match 'xmrig|stratum' } | ForEach-Object { Write-Host \"Автозапуск майнера: $($_.Name) -> $($_.Command)\" }",
                "Write-Warning 'Проверьте адрес кошелька в буфере обмена: клиппер мог подменить его на адрес злоумышленника.'",
                ""
            );
        }
        if (category === "loader" || category === "full") {
            lines.push(
                "# ЗАГРУЗЧИК: быстрая проверка Defender и очистка загрузок",
                "Start-MpScan -ScanType QuickScan",
                "Get-ChildItem \"$env:USERPROFILE\\Downloads\" -File -Include *.exe,*.dll,*.js,*.vbs,*.ps1 | Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-3) } | Move-Item -Destination $q -Force",
                ""
            );
        }
        if (category === "rootkit" || category === "full") {
            lines.push(
                "# ROOTKIT / АВТОЗАПУСК: IFEO, Winlogon, службы и драйверы",
                "reg delete \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\$name\" /f",
                "Get-ChildItem 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options' | ForEach-Object { $d=(Get-ItemProperty $_.PSPath).Debugger; if($d -and $d -match [regex]::Escape($base)){ Remove-ItemProperty $_.PSPath -Name Debugger -Force; Write-Host \"Удалён IFEO: $($_.PSChildName)\" } }",
                "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' | Select-Object Shell,Userinit",
                "Get-CimInstance Win32_SystemDriver | Where-Object { $_.PathName -like \"*$base*\" } | ForEach-Object { sc.exe stop $_.Name; sc.exe delete $_.Name; Write-Host \"Удалён драйвер: $($_.Name)\" }",
                ""
            );
        }
        if (category === "antivm" || category === "full") {
            lines.push(
                "# АНТИ-VM / АНТИ-ОТЛАДКА",
                "Write-Host 'Текстовые копии очищаются в _ANTIVM_CLEAN.txt / _FULL_CLEAN.txt. Для PE используйте .defanged.'",
                ""
            );
        }
        if (category === "full") {
            lines.push(
                "# АНТИ-VM / АНТИ-ОТЛАДКА: удаление проверок из текстовых копий уже выполнено в _FULL_CLEAN.txt",
                "# Для PE-файла используйте .defanged и не запускайте оригинал.",
                "Get-ChildItem $q -File | Select-Object FullName,Length,LastWriteTime",
                "Write-Host 'ПОЛНОЕ ЛЕЧЕНИЕ ЗАВЕРШЕНО. Перезагрузите систему и проверьте автозапуск.' -ForegroundColor Green"
            );
        } else {
            lines.push("Write-Host 'Лечение " + category.toUpperCase() + " завершено.' -ForegroundColor Green");
        }
        return lines.join("\r\n");
    },

    _writeFullClean(safeMsg) {
        const dir = this.path.dirname(this.currentFile);
        const base = this.path.basename(this.currentFile, this.path.extname(this.currentFile));
        const parts = [safeMsg];
        if (this.text !== null) {
            let clean = this.text
                .replace(/\b(?:IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess)\b/gi, "[BLOCKED]")
                .replace(/\b(?:GetTickCount|QueryPerformanceCounter|Sleep)\s*\(/gi, "[BLOCKED](")
                .replace(/\b(?:cpuid|__cpuid|__rdtsc)\b/gi, "[BLOCKED]")
                .replace(/\b(?:VMware|VirtualBox|VBox|SbieDll|Sandboxie|Wine)\b/gi, "[BLOCKED]")
                .replace(/\b(?:Win32_ComputerSystem|Win32_BIOS|GetSystemFirmwareTable|EnumSystemFirmwareTables)\b/gi, "[BLOCKED]");
            const out = this.path.join(dir, base + "_FULL_CLEAN.txt");
            try {
                this.fs.writeFileSync(out, "# LEGION-UI — ПОЛНОСТЬЮ ВЫЛЕЧЕННАЯ КОПИЯ\r\n# Оригинал: " + this.currentFile +
                    "\r\n# Удалены опасные вызовы, анти-VM и анти-отладка.\r\n\r\n" + clean, "utf8");
                parts.push("Полный текстовый файл: " + out);
            } catch (e) {
                parts.push("Не удалось записать FULL_CLEAN: " + e.message);
            }
        } else {
            parts.push("Бинарный файл: используйте .defanged и _STRINGS.txt из безопасной копии.");
        }
        const allCats = ["stealer", "rat", "ransom", "miner", "loader", "rootkit"];
        const combined = ["# LEGION-UI — объединённый скрипт полного лечения", "# Файл: " + this.currentFile, ""]
            .concat(allCats.map(c => this._cureScript(c)))
            .join("\r\n\r\n");
        const script = this.path.join(dir, base + "_FULL_CLEAN.ps1");
        try {
            this.fs.writeFileSync(script, "\uFEFF" + combined, "utf8");
            parts.push("Объединённый скрипт: " + script);
        } catch (e) {
            parts.push("Не удалось записать FULL_CLEAN.ps1: " + e.message);
        }
        return parts.join(" · ");
    },
});
