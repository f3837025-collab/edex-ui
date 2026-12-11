/**
 * LEGION-UI — command deck (Ctrl+K).
 *
 * HUD with search and five tabs of ready-to-run PowerShell recipes. Every row
 * can be typed into the live console or executed immediately.
 */
class LegionCommandDeck {
    constructor(core) {
        this.core = core;
        this.isOpen = false;
        this.activeTab = "builtin";
        this.query = "";
        this._root = null;
        this._catalog = this._buildCatalog();
        this._buildUi();
        window.addEventListener("keydown", e => {
            if (e.key === "Escape" && this.isOpen) {
                e.preventDefault();
                e.stopPropagation();
                this.close();
            }
        }, true);
    }

    _buildCatalog() {
        return {
            builtin: {
                label: "ВСТРОЕННЫЕ",
                items: [
                    { t: "Справка по арсеналу", d: "Печатает список всех встроенных команд LEGION-UI.", c: "edex-help" },
                    { t: "Полное сканирование", d: "Статический анализ файла или папки с отчётом.", c: "edex-scan C:\\Users\\Public\\Downloads\\sample.exe" },
                    { t: "Разобрать код", d: "Открывает исходник в трёхколоночном диссекторе.", c: "edex-code C:\\Users\\Public\\script.ps1" },
                    { t: "Запустить в песочнице", d: "Windows Sandbox с папкой только для чтения.", c: "edex-sandbox C:\\Users\\Public\\Downloads\\sample.exe" },
                    { t: "Вылечить файл", d: "Создаёт очищенную копию и отчёт.", c: "edex-clean C:\\Users\\Public\\Downloads\\sample.exe" },
                    { t: "Заморозить путь", d: "icacls-запрет записи на файл или папку.", c: "edex-lock C:\\Users\\Public\\Downloads\\sample.exe" },
                    { t: "Запретить запуск", d: "IFEO-бан по имени процесса.", c: "edex-ban sample.exe" },
                    { t: "Снять блокировки", d: "Убирает ACL, IFEO и правила брандмауэра для цели.", c: "edex-unlock sample.exe" },
                    { t: "Геолокация адреса", d: "IP/домен на 3D-глобусе с дугой угрозы.", c: "edex-geo 8.8.8.8" },
                    { t: "Броня данных", d: "Включает или выключает защиту профилей.", c: "edex-shield on" }
                ]
            },
            audit: {
                label: "АУДИТ ПК",
                items: [
                    { t: "Установленные соединения", d: "Все ESTABLISHED TCP-соединения с процессами.", c: "Get-NetTCPConnection -State Established | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,OwningProcess | Sort-Object RemoteAddress | Format-Table -AutoSize" },
                    { t: "Автозапуск: реестр", d: "Run-ключи пользователя и системы.", c: "Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run','HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' | Format-List" },
                    { t: "Автозапуск: папки", d: "Startup пользователя и всех пользователей.", c: "Get-ChildItem \"$env:APPDATA\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\",\"$env:ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\" -Force | Select-Object FullName,LastWriteTime" },
                    { t: "Автозапуск: задачи", d: "Запланированные задачи, готовые к запуску.", c: "Get-ScheduledTask | Where-Object State -ne Disabled | Select-Object TaskName,TaskPath,State | Format-Table -AutoSize" },
                    { t: "Проверить подпись", d: "Authenticode-подпись выбранного файла.", c: "Get-AuthenticodeSignature 'C:\\Windows\\System32\\notepad.exe' | Format-List Status,SignerCertificate,StatusMessage" },
                    { t: "Хеши файла", d: "MD5, SHA1 и SHA256 одновременно.", c: "Get-FileHash 'C:\\Users\\Public\\Downloads\\sample.exe' -Algorithm SHA256; Get-FileHash 'C:\\Users\\Public\\Downloads\\sample.exe' -Algorithm SHA1; Get-FileHash 'C:\\Users\\Public\\Downloads\\sample.exe' -Algorithm MD5" },
                    { t: "Скрытые файлы", d: "Скрытые и системные объекты в профиле.", c: "Get-ChildItem $env:USERPROFILE -Force -Hidden -Recurse -ErrorAction SilentlyContinue | Select-Object FullName,Length,LastWriteTime | Format-Table -AutoSize" },
                    { t: "Проверить Defender", d: "Состояние защиты и последнее обновление.", c: "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureLastUpdated,QuickScanEndTime | Format-List" }
                ]
            },
            files: {
                label: "ФАЙЛЫ / АРХИВЫ",
                items: [
                    { t: "Найти по маске", d: "Рекурсивный поиск файлов по фильтру.", c: "Get-ChildItem -Path C:\\Users\\Public -Recurse -Filter *.exe -ErrorAction SilentlyContinue | Select-Object FullName,Length,LastWriteTime | Sort-Object LastWriteTime -Descending" },
                    { t: "Распаковать архив", d: "Expand-Archive в указанную папку.", c: "Expand-Archive -Path 'C:\\Users\\Public\\Downloads\\archive.zip' -DestinationPath 'C:\\Users\\Public\\Downloads\\unpacked' -Force" },
                    { t: "Упаковать архив", d: "Compress-Archive выбранной папки.", c: "Compress-Archive -Path 'C:\\Users\\Public\\Downloads\\evidence' -DestinationPath 'C:\\Users\\Public\\Downloads\\evidence.zip' -Force" },
                    { t: "Поиск строки", d: "Select-String по всем текстовым файлам.", c: "Get-ChildItem -Path C:\\Users\\Public -Recurse -Include *.ps1,*.js,*.txt -ErrorAction SilentlyContinue | Select-String -Pattern 'password|token|http' | Select-Object Path,LineNumber,Line" },
                    { t: "Массовое переименование", d: "Добавляет префикс QUARANTINE_ к подозрительным файлам.", c: "Get-ChildItem 'C:\\Users\\Public\\Downloads' -Filter *.exe | Rename-Item -NewName { 'QUARANTINE_' + $_.Name } -PassThru" },
                    { t: "Сравнить папки", d: "Compare-Object двух каталогов по имени и хешу.", c: "$a=Get-ChildItem 'C:\\Users\\Public\\A' | Get-FileHash; $b=Get-ChildItem 'C:\\Users\\Public\\B' | Get-FileHash; Compare-Object $a $b -Property Hash,Path" },
                    { t: "Список по размеру", d: "Крупнейшие файлы в профиле.", c: "Get-ChildItem $env:USERPROFILE -Recurse -File -ErrorAction SilentlyContinue | Sort-Object Length -Descending | Select-Object -First 25 FullName,@{n='MB';e={[math]::Round($_.Length/1MB,2)}}" },
                    { t: "Проверить потоки файла", d: "Alternate Data Streams (NTFS).", c: "Get-Item 'C:\\Users\\Public\\Downloads\\sample.exe' -Stream * | Select-Object Stream,Length" }
                ]
            },
            network: {
                label: "СЕТЬ",
                items: [
                    { t: "Скачать файл", d: "Invoke-WebRequest с сохранением на диск.", c: "Invoke-WebRequest -Uri 'https://example.com/file.zip' -OutFile 'C:\\Users\\Public\\Downloads\\file.zip' -UseBasicParsing" },
                    { t: "Проверить порт", d: "Test-NetConnection до узла и порта.", c: "Test-NetConnection -ComputerName 8.8.8.8 -Port 443 -InformationLevel Detailed" },
                    { t: "Сбросить DNS-кеш", d: "Clear-DnsClientCache и проверка резолва.", c: "Clear-DnsClientCache; Resolve-DnsName example.com" },
                    { t: "Wi-Fi профили", d: "Сохранённые сети и ключи (нужен админ).", c: "netsh wlan show profiles; netsh wlan show profile name=\"ИМЯ_СЕТИ\" key=clear" },
                    { t: "Трассировка", d: "tracert до узла без лимита прыжков.", c: "tracert -d 8.8.8.8" },
                    { t: "Таблица ARP", d: "Соседи в локальном сегменте.", c: "Get-NetNeighbor -AddressFamily IPv4 | Where-Object State -ne Unreachable | Select-Object IPAddress,LinkLayerAddress,State" },
                    { t: "Активные DNS-запросы", d: "Кэш DNS с адресами.", c: "Get-DnsClientCache | Select-Object Entry,Name,Data,TimeToLive | Format-Table -AutoSize" },
                    { t: "Правила брандмауэра", d: "Активные правила входящих/исходящих.", c: "Get-NetFirewallRule | Where-Object Enabled -eq True | Select-Object DisplayName,Direction,Action,Profile | Format-Table -AutoSize" }
                ]
            },
            process: {
                label: "ПРОЦЕССЫ / ЖЕЛЕЗО",
                items: [
                    { t: "Топ по памяти", d: "12 самых прожорливых процессов.", c: "Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 12 Id,ProcessName,@{n='RAM_MB';e={[math]::Round($_.WorkingSet64/1MB,1)}},Path | Format-Table -AutoSize" },
                    { t: "Топ по CPU", d: "Снимок загрузки процессора.", c: "Get-CimInstance Win32_PerfFormattedData_PerfProc_Process | Where-Object Name -ne '_Total' | Sort-Object PercentProcessorTime -Descending | Select-Object -First 12 Name,IDProcess,PercentProcessorTime | Format-Table -AutoSize" },
                    { t: "Остановить процесс", d: "Stop-Process по имени с подтверждением.", c: "Stop-Process -Name 'sample' -Force -Confirm" },
                    { t: "Процессор и плата", d: "Модель CPU, ядра, частота, материнская плата.", c: "Get-CimInstance Win32_Processor | Select-Object Name,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed; Get-CimInstance Win32_BaseBoard | Select-Object Manufacturer,Product" },
                    { t: "Видеокарта", d: "GPU, драйвер и объём памяти.", c: "Get-CimInstance Win32_VideoController | Select-Object Name,DriverVersion,AdapterRAM,VideoProcessor | Format-List" },
                    { t: "Диски и SMART", d: "Логические диски и физические накопители.", c: "Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Select-Object DeviceID,VolumeName,@{n='FreeGB';e={[math]::Round($_.FreeSpace/1GB,1)}},@{n='SizeGB';e={[math]::Round($_.Size/1GB,1)}}; Get-PhysicalDisk | Select-Object FriendlyName,MediaType,HealthStatus,Size" },
                    { t: "Службы", d: "Запущенные автоматические службы.", c: "Get-Service | Where-Object { $_.StartType -eq 'Automatic' -and $_.Status -eq 'Running' } | Select-Object Name,DisplayName | Format-Table -AutoSize" },
                    { t: "Очистка Temp и корзины", d: "Удаляет временные файлы и очищает корзину.", c: "Remove-Item \"$env:TEMP\\*\" -Recurse -Force -ErrorAction SilentlyContinue; Clear-RecycleBin -Force -ErrorAction SilentlyContinue; Write-Output 'Очистка завершена'" }
                ]
            }
        };
    }

    _buildUi() {
        const root = document.createElement("div");
        root.id = "legion_deck";
        root.innerHTML =
            '<div id="legion_deck_panel">' +
                '<div id="legion_deck_header">' +
                    '<div class="legion_deck_mark">▚</div>' +
                    '<div>' +
                        '<div id="legion_deck_title">КОМАНДЫ И ШПАРГАЛКА</div>' +
                        '<div id="legion_deck_sub">Пять разделов PowerShell · вставка или немедленный запуск в левой консоли</div>' +
                    '</div>' +
                    '<button id="legion_deck_close" title="Закрыть (Esc)">[ X ]</button>' +
                '</div>' +
                '<div id="legion_deck_search_wrap">' +
                    '<span class="legion_deck_prompt">&gt;</span>' +
                    '<input id="legion_deck_search" type="text" spellcheck="false" placeholder="Поиск по названию, описанию или команде…">' +
                    '<span id="legion_deck_count"></span>' +
                '</div>' +
                '<div id="legion_deck_tabs"></div>' +
                '<div id="legion_deck_rows"></div>' +
                '<div id="legion_deck_footer">' +
                    '<span>Ctrl+K — открыть/закрыть</span><span>Esc — закрыть</span><span>Enter — выполнить первый результат</span>' +
                '</div>' +
            '</div>';
        document.body.appendChild(root);
        this._root = root;

        root.querySelector("#legion_deck_close").addEventListener("click", () => this.close());
        root.addEventListener("mousedown", e => {
            if (e.target === root) this.close();
        });

        const tabs = root.querySelector("#legion_deck_tabs");
        Object.keys(this._catalog).forEach(key => {
            const btn = document.createElement("button");
            btn.className = "legion_deck_tab";
            btn.dataset.tab = key;
            btn.textContent = this._catalog[key].label;
            btn.addEventListener("click", () => {
                this.activeTab = key;
                if (window.audioManager) window.audioManager.click.play();
                this._render();
            });
            tabs.appendChild(btn);
        });

        const search = root.querySelector("#legion_deck_search");
        search.addEventListener("input", () => {
            this.query = search.value.trim().toLowerCase();
            this._render();
        });
        search.addEventListener("keydown", e => {
            if (e.key === "Enter") {
                e.preventDefault();
                const first = this._filtered()[0];
                if (first) this._execute(first.c);
            }
        });
    }

    open() {
        if (!this._root) return;
        this.isOpen = true;
        this._root.classList.add("legion_deck_visible");
        this._render();
        const search = this._root.querySelector("#legion_deck_search");
        setTimeout(() => { try { search.focus(); } catch (e) {} }, 30);
    }

    close() {
        if (!this._root) return;
        this.isOpen = false;
        this._root.classList.remove("legion_deck_visible");
        try {
            if (window.term && window.term[window.currentTerm]) window.term[window.currentTerm].term.focus();
        } catch (e) {}
    }

    toggle() {
        this.isOpen ? this.close() : this.open();
    }

    _filtered() {
        const items = (this._catalog[this.activeTab] || {}).items || [];
        if (!this.query) return items;
        return items.filter(it =>
            (it.t + " " + it.d + " " + it.c).toLowerCase().includes(this.query)
        );
    }

    _render() {
        if (!this._root) return;
        this._root.querySelectorAll(".legion_deck_tab").forEach(btn => {
            btn.classList.toggle("legion_deck_tab_active", btn.dataset.tab === this.activeTab);
        });
        const rows = this._root.querySelector("#legion_deck_rows");
        const items = this._filtered();
        this._root.querySelector("#legion_deck_count").textContent = items.length + " / " +
            ((this._catalog[this.activeTab] || {}).items || []).length;

        if (!items.length) {
            rows.innerHTML = '<div class="legion_deck_empty">Ничего не найдено. Измените запрос или выберите другой раздел.</div>';
            return;
        }

        rows.innerHTML = items.map((it, idx) =>
            '<div class="legion_deck_row" data-idx="' + idx + '">' +
                '<div class="legion_deck_row_text">' +
                    '<div class="legion_deck_row_title">' + this.core.escape(it.t) + '</div>' +
                    '<div class="legion_deck_row_desc">' + this.core.escape(it.d) + '</div>' +
                    '<pre class="legion_deck_row_cmd">' + this.core.escape(it.c) + '</pre>' +
                '</div>' +
                '<div class="legion_deck_row_actions">' +
                    '<button data-act="insert">ВСТАВИТЬ В КОНСОЛЬ</button>' +
                    '<button data-act="exec">ВЫПОЛНИТЬ</button>' +
                    '<button data-act="copy">КОПИЯ</button>' +
                '</div>' +
            '</div>'
        ).join("");

        rows.querySelectorAll("button[data-act]").forEach(btn => {
            btn.addEventListener("click", () => {
                const row = btn.closest(".legion_deck_row");
                const item = items[Number(row.dataset.idx)];
                if (!item) return;
                if (window.audioManager) window.audioManager.click.play();
                if (btn.dataset.act === "insert") {
                    this.core.insertInTerminal(item.c);
                    this.close();
                } else if (btn.dataset.act === "exec") {
                    this._execute(item.c);
                } else {
                    this.core.copy(item.c);
                }
            });
        });
    }

    _execute(cmd) {
        this.core.runInTerminal(cmd);
        this.close();
    }
}
