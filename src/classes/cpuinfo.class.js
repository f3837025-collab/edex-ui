class Cpuinfo {
    constructor(parentId) {
        if (!parentId) throw "Missing parameters";

        // Create initial DOM
        this.parent = document.getElementById(parentId);
        this.parent.innerHTML += `<div id="mod_cpuinfo">
        </div>`;
        this.container = document.getElementById("mod_cpuinfo");

        // Init Smoothie
        let TimeSeries = require("smoothie").TimeSeries;
        let SmoothieChart = require("smoothie").SmoothieChart;

        this.series = [];
        this.charts = [];
        this._cpuFallbackPromise = null;
        window.si.cpu().then(data => {
            data = data || {};
            let cores = Number(data.cores) || 0;
            if (!cores) cores = 1;
            this.cores = cores;
            let divide = Math.max(1, Math.floor(cores / 2));
            this.divide = divide;

            let cpuName = String((data.manufacturer || "") + (data.brand || "") || "CPU");
            cpuName = cpuName.substr(0, 30);
            cpuName.substr(0, Math.min(cpuName.length, cpuName.lastIndexOf(" ")));

            let innercontainer = document.createElement("div");
            innercontainer.setAttribute("id", "mod_cpuinfo_innercontainer");
            innercontainer.innerHTML = `<h1>CPU USAGE<i>${cpuName}</i></h1>
                <div>
                    <h1># <em>1</em> - <em>${divide}</em><br>
                    <i id="mod_cpuinfo_usagecounter0">Avg. --%</i></h1>
                    <canvas id="mod_cpuinfo_canvas_0" height="60"></canvas>
                </div>
                <div>
                    <h1># <em>${divide+1}</em> - <em>${cores}</em><br>
                    <i id="mod_cpuinfo_usagecounter1">Avg. --%</i></h1>
                    <canvas id="mod_cpuinfo_canvas_1" height="60"></canvas>
                </div>
                <div>
                    <div>
                        <h1>${(process.platform === "win32") ? "CORES" : "TEMP"}<br>
                        <i id="mod_cpuinfo_temp">${(process.platform === "win32") ? cores : "--°C"}</i></h1>
                    </div>
                    <div>
                        <h1>SPD<br>
                        <i id="mod_cpuinfo_speed_min">--GHz</i></h1>
                    </div>
                    <div>
                        <h1>MAX<br>
                        <i id="mod_cpuinfo_speed_max">--GHz</i></h1>
                    </div>
                    <div>
                        <h1>TASKS<br>
                        <i id="mod_cpuinfo_tasks">---</i></h1>
                    </div>
                </div>`;
            this.container.append(innercontainer);

            for (var i = 0; i < 2; i++) {
                this.charts.push(new SmoothieChart({
                    limitFPS: 30,
                    responsive: true,
                    millisPerPixel: 50,
                    grid:{
                        fillStyle:'transparent',
                        strokeStyle:'transparent',
                        verticalSections:0,
                        borderVisible:false
                    },
                    labels:{
                        disabled: true
                    },
                    yRangeFunction: () => {
                        return {min:0,max:100};
                    }
                }));
            }

            for (var i = 0; i < cores; i++) {
                // Create TimeSeries
                this.series.push(new TimeSeries());

                let serie = this.series[i];
                let options = {
                    lineWidth: 1.7,
                    strokeStyle: `rgb(${window.theme.r},${window.theme.g},${window.theme.b})`
                };

                if (i < divide) {
                    this.charts[0].addTimeSeries(serie, options);
                } else {
                    this.charts[1].addTimeSeries(serie, options);
                }
            }

            for (var i = 0; i < 2; i++) {
                this.charts[i].streamTo(document.getElementById(`mod_cpuinfo_canvas_${i}`), 500);
            }

            // Init updater
            this.updatingCPUload = false;
            this.updateCPUload();
            if (process.platform !== "win32") {this.updateCPUtemp();}
            this.updatingCPUspeed = false;
            this.updateCPUspeed();
            this.updatingCPUtasks = false;
            this.updateCPUtasks();
            // New Electron/systeminformation builds can return null for the
            // clock and process count. Fill the gaps through WMI silently.
            setTimeout(() => this._fallbackIfNeeded(), 1200);
            this.loadUpdater = setInterval(() => {
                this.updateCPUload();
            }, 500);
            if (process.platform !== "win32") {
                this.tempUpdater = setInterval(() => {
                    this.updateCPUtemp();
                }, 2000);
            }
            this.speedUpdater = setInterval(() => {
                this.updateCPUspeed();
            }, 1000);
            this.tasksUpdater = setInterval(() => {
                this.updateCPUtasks();
            }, 5000);
        });
    }
    updateCPUload() {
        if (this.updatingCPUload) return;
        this.updatingCPUload = true;
        window.si.currentLoad().then(data => {
            let average = [[], []];

            if (!data || !data.cpus) {
                this.updatingCPUload = false; // Never wedge the load chart on a slow systeminformation call (see #216)
                return;
            }

            data.cpus.forEach((e, i) => {
                if (!this.series[i] || typeof this.series[i].append !== "function") {
                    return;
                }
                this.series[i].append(new Date().getTime(), e.load);

                if (i < this.divide) {
                    average[0].push(e.load);
                } else {
                    average[1].push(e.load);
                }
            });
            average.forEach((stats, i) => {
                if (!stats.length) return;
                average[i] = Math.round(stats.reduce((a, b) => a + b, 0)/stats.length);

                try {
                    document.getElementById(`mod_cpuinfo_usagecounter${i}`).innerText = `Avg. ${average[i]}%`;
                } catch(e) {
                    // Fail silently, DOM element is probably getting refreshed (new theme, etc)
                }
            });
            this.updatingCPUload = false;
        }).catch(() => {
            this.updatingCPUload = false;
        });
    }
    updateCPUtemp() {
        window.si.cpuTemperature().then(data => {
            try {
                const max = Number(data && data.max);
                document.getElementById("mod_cpuinfo_temp").innerText = isFinite(max) && max > 0 ? `${max}°C` : "--°C";
            } catch(e) {
                // See above notice
            }
        }).catch(() => {});
    }
    _setCpuSpeed(speed, speedMax) {
        const min = Number(speed);
        const max = Number(speedMax);
        try {
            const elMin = document.getElementById("mod_cpuinfo_speed_min");
            const elMax = document.getElementById("mod_cpuinfo_speed_max");
            const shownMin = isFinite(min) && min > 0 ? min : (isFinite(max) && max > 0 ? max : 0);
            if (elMin) elMin.innerText = shownMin > 0 ? `${shownMin.toFixed(2)}GHz` : "--GHz";
            if (elMax) elMax.innerText = isFinite(max) && max > 0 ? `${max.toFixed(2)}GHz` : "--GHz";
        } catch(e) {
            // DOM refreshed by a theme switch
        }
    }

    _cpuFallback() {
        if (process.platform !== "win32") return Promise.resolve(null);
        if (this._cpuFallbackPromise) return this._cpuFallbackPromise;

        const childProcess = require("child_process");
        const script = [
            "$ErrorActionPreference='SilentlyContinue'",
            "$p=Get-CimInstance Win32_Processor | Select-Object -First 1",
            "$t=@(Get-Process).Count",
            "[PSCustomObject]@{Name=[string]$p.Name;Cores=[int]$p.NumberOfCores;Logical=[int]$p.NumberOfLogicalProcessors;Speed=[double]$p.CurrentClockSpeed;Max=[double]$p.MaxClockSpeed;Tasks=[int]$t} | ConvertTo-Json -Compress"
        ].join("; ");

        this._cpuFallbackPromise = new Promise(resolve => {
            childProcess.execFile("powershell.exe", ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script], {
                windowsHide: true,
                timeout: 8000,
                encoding: "utf8",
                maxBuffer: 1024 * 1024
            }, (err, stdout) => {
                if (err) {
                    resolve(null);
                    return;
                }
                try {
                    const raw = String(stdout || "").replace(/^\uFEFF/, "").trim();
                    if (!raw) { resolve(null); return; }
                    const data = JSON.parse(raw);
                    resolve({
                        name: data.Name || "",
                        cores: Number(data.Cores) || Number(data.Logical) || 0,
                        speed: (Number(data.Speed) || Number(data.Max)) / 1000,
                        speedMax: Number(data.Max) / 1000,
                        tasks: Number(data.Tasks) || 0
                    });
                } catch (e) {
                    resolve(null);
                }
            });
        }).then(data => {
            this._cpuFallbackPromise = null;
            return data;
        }, () => {
            this._cpuFallbackPromise = null;
            return null;
        });
        return this._cpuFallbackPromise;
    }

    _applyFallback(info) {
        if (!info) return;
        this._fallbackInfo = info;
        const speedMin = document.getElementById("mod_cpuinfo_speed_min");
        const max = document.getElementById("mod_cpuinfo_speed_max");
        const speedText = speedMin ? String(speedMin.innerText || speedMin.textContent || "") : "";
        const maxText = max ? String(max.innerText || max.textContent || "") : "";
        if (!speedText || speedText === "--GHz" || /null|undefined|NaN/i.test(speedText) ||
            !maxText || maxText === "--GHz" || /null|undefined|NaN/i.test(maxText)) {
            this._setCpuSpeed(info.speed, info.speedMax);
        }
        const tasks = document.getElementById("mod_cpuinfo_tasks");
        const tasksText = tasks ? String(tasks.innerText || tasks.textContent || "") : "";
        if (tasks && !(Number(tasksText) > 0) && info.tasks > 0) tasks.innerText = String(info.tasks);
    }

    _fallbackIfNeeded() {
        const speedMin = document.getElementById("mod_cpuinfo_speed_min");
        const speedMax = document.getElementById("mod_cpuinfo_speed_max");
        const tasks = document.getElementById("mod_cpuinfo_tasks");
        const speedText = speedMin ? String(speedMin.innerText || speedMin.textContent || "") : "";
        const maxText = speedMax ? String(speedMax.innerText || speedMax.textContent || "") : "";
        const tasksText = tasks ? String(tasks.innerText || tasks.textContent || "") : "";
        const speedMissing = !speedMin || speedText === "--GHz" || /null|undefined|NaN/i.test(speedText);
        const maxMissing = !speedMax || maxText === "--GHz" || /null|undefined|NaN/i.test(maxText);
        const tasksMissing = !tasks || tasksText === "---" || !(Number(tasksText) > 0);
        if (!speedMissing && !maxMissing && !tasksMissing) return;

        const now = Date.now();
        if (now - (this._fallbackAt || 0) < 15000) {
            // Keep showing the last WMI values instead of flickering back to
            // "---" while systeminformation still reports zero/null.
            this._applyFallback(this._fallbackInfo);
            return;
        }
        this._fallbackAt = now;

        this._cpuFallback().then(info => {
            this._applyFallback(info);
        }).catch(() => {});
    }

    updateCPUspeed() {
        if (this.updatingCPUspeed) return;
        this.updatingCPUspeed = true;
        window.si.cpu().then(data => {
            const speed = Number(data && data.speed);
            const speedMax = Number(data && data.speedMax);
            if ((isFinite(speed) && speed > 0) || (isFinite(speedMax) && speedMax > 0)) {
                this._setCpuSpeed(speed, speedMax);
            } else {
                if (this._fallbackInfo) {
                    this._setCpuSpeed(this._fallbackInfo.speed, this._fallbackInfo.speedMax);
                } else {
                    this._setCpuSpeed(0, 0);
                }
                this._fallbackIfNeeded();
            }
            this.updatingCPUspeed = false;
        }).catch(() => {
            if (this._fallbackInfo) {
                this._setCpuSpeed(this._fallbackInfo.speed, this._fallbackInfo.speedMax);
            } else {
                this._setCpuSpeed(0, 0);
            }
            this._fallbackIfNeeded();
            this.updatingCPUspeed = false;
        });
    }
    updateCPUtasks() {
        if (this.updatingCPUtasks) return;
        this.updatingCPUtasks = true;
        window.si.processes().then(data => {
            const all = Number(data && data.all);
            try {
                const el = document.getElementById("mod_cpuinfo_tasks");
                if (isFinite(all) && all > 0) {
                    if (el) el.innerText = String(all);
                } else {
                    if (el) el.innerText = this._fallbackInfo && this._fallbackInfo.tasks > 0 ? String(this._fallbackInfo.tasks) : "---";
                    this._fallbackIfNeeded();
                }
            } catch(e) {
                // See above notice
            }
            this.updatingCPUtasks = false;
        }).catch(() => {
            this._fallbackIfNeeded();
            this.updatingCPUtasks = false;
        });
    }
}

module.exports = {
    Cpuinfo
};
