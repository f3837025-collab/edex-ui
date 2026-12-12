/**
 * LEGION-UI — central 3D world map module.
 *
 * Replaces the old ENCOM Globe with a CesiumJS viewer:
 *  - free dark vector / HD satellite base layers (no Cesium ion token required)
 *  - free global terrain (Mapzen "Terrarium" heightmap tiles)
 *  - OpenStreetMap Nominatim search with camera fly-to
 *  - live USGS earthquakes and OpenSky aircraft layers
 *  - current public IP marker, network connection pins
 *  - optional Cesium ion token for OSM 3D Buildings (free ion account)
 *
 * Everything is themed with the eDEX CSS variables and the current theme colors.
 */
class LocationGlobe {
    constructor(parentId) {
        if (!parentId) throw "Missing parameters";

        this.parent = document.getElementById(parentId);
        if (!this.parent) throw "Map container not found";

        this.Cesium = window.Cesium || null;
        this.viewer = null;
        this.themeColor = null;
        this._destroyed = false;
        this._userNavigated = false;
        this._userFocusedOnce = false;
        this._searchFocused = false;
        this._searchToken = 0;
        this._results = [];
        this._selectedResult = 0;
        this._lastNominatimAt = 0;
        this._nominatimTimer = null;

        this.state = {
            baseLayer: "dark",
            air: false,
            quakes: false,
            buildings: false
        };

        this.index = 0;
        this.lastgeo = {};
        this.ionToken = (window.settings && typeof window.settings.cesiumIonToken === "string")
            ? window.settings.cesiumIonToken.trim()
            : "";

        // OpenSky's anonymous quota is 400 credits/day and a full state vector
        // costs 4 credits => ~100 requests/day. A 15 minute refresh keeps the
        // live layer within the free limits instead of being rate-limited after
        // a few minutes.
        this.AIR_INTERVAL = 900000;
        this.AIR_MAX = 2600;
        this.QUAKE_INTERVAL = 300000;
        this.TERRARIUM_URL = "https://elevation-tiles-prod.s3.amazonaws.com/terrarium/{z}/{x}/{y}.png";
        this.TERRARIUM_MAX_LEVEL = 13;
        this.NOMINATIM_URL = "https://nominatim.openstreetmap.org/search";
        this.USGS_URL = "https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/2.5_day.geojson";
        this.OPENSKY_URL = "https://opensky-network.org/api/states/all";

        this._terrainFailures = 0;
        this._airFailures = 0;
        this._airTimer = null;
        this._quakeTimer = null;
        this._connTimer = null;
        this._locTimer = null;
        this._statusTimer = null;
        this._messageTimer = null;
        this._buildingDebounce = null;
        this._lastBuildingFetch = 0;

        this._pinnedIp = null;
        this._ipMarker = null;
        this._searchMarker = null;
        this.threatEntities = [];

        this._aircraft = new Map();
        this._airScratch = null;
        this._lastFrameAt = 0;

        this._terrainCache = new Map();
        this._terrainCacheOrder = [];
        this._terrainCanvas = document.createElement("canvas");
        this._terrainCanvas.width = 256;
        this._terrainCanvas.height = 256;

        this._renderHUD();
        this._cacheElements();
        this._bindHUD();
        this._bindKeyboardIntegration();
        this._bindGlobalHotkeys();
        this._bindWindowEvents();

        this.resizeHandler = () => {
            if (this.viewer) {
                try {
                    this.viewer.resize();
                } catch (e) {
                    console.warn(e);
                }
            }
        };
        window.addEventListener("resize", this.resizeHandler);

        // Give the intro animation a moment before booting the heavy 3D engine
        setTimeout(() => {
            this._initMap();
        }, 1200);
    }

    /* ============================================================
     * DOM / HUD
     * ============================================================ */

    _renderHUD() {
        this.parent.innerHTML += `<div id="mod_globe" data-baselayer="dark">
            <div id="mod_globe_canvas"></div>
            <div id="mod_globe_tint"></div>
            <div id="mod_globe_scanlines"></div>
            <div id="mod_globe_vignette"></div>

            <div id="mod_globe_hud">
                <div id="mod_globe_topbar">
                    <div id="mod_globe_titleblock">
                        <h1>ГЛОБАЛЬНАЯ КАРТА<i>3D-МОНИТОР В РЕАЛЬНОМ ВРЕМЕНИ</i></h1>
                        <div id="mod_globe_coords">
                            <span><b>LAT</b><em id="mod_globe_lat">--.----</em></span>
                            <span><b>LON</b><em id="mod_globe_lon">--.----</em></span>
                            <span><b>ВЫСОТА</b><em id="mod_globe_alt">--</em></span>
                        </div>
                        <div id="mod_globe_zoomscale">МАСШТАБ <em id="mod_globe_zoom">--</em></div>
                        <div id="mod_globe_hint">ЛКМ — ВРАЩЕНИЕ · КОЛЕСО — МАСШТАБ · ПКМ — НАКЛОН · CTRL+SHIFT+M — ПОИСК</div>
                    </div>

                    <div id="mod_globe_searchblock">
                        <form id="mod_globe_searchform" autocomplete="off">
                            <input id="mod_globe_searchinput" type="search" spellcheck="false"
                                placeholder="ПОИСК: СТРАНА / ГОРОД / IP / КООРДИНАТЫ" />
                            <button id="mod_globe_searchbutton" type="submit">НАЙТИ</button>
                        </form>
                        <ul id="mod_globe_results"></ul>
                        <div id="mod_globe_summary"></div>
                    </div>
                </div>

                <div id="mod_globe_bottombar">
                    <div id="mod_globe_layers">
                        <button type="button" data-layer="dark" class="active" title="Тёмная векторная карта (CARTO / OpenStreetMap)">ТЕМНАЯ КАРТА</button>
                        <button type="button" data-layer="sat" title="Спутниковые снимки HD (Esri World Imagery)">СПУТНИК HD</button>
                        <button type="button" data-layer="air" title="Самолёты в воздухе (OpenSky Network)">АВИАТРАФИК</button>
                        <button type="button" data-layer="quake" title="Землетрясения за сутки (USGS)">ЗЕМЛЕТРЯСЕНИЯ</button>
                        <button type="button" data-layer="buildings" title="3D-здания вокруг камеры (OpenStreetMap / Cesium ion)">3D-ЗДАНИЯ</button>
                    </div>

                    <div id="mod_globe_status">
                        <span id="mod_globe_status_net"><b>СЕТЬ</b><em>—</em></span>
                        <span id="mod_globe_status_ip"><b>IP</b><em>—</em></span>
                        <span id="mod_globe_status_air"><b>АВИАТРАФИК</b><em>ВЫКЛ</em></span>
                        <span id="mod_globe_status_quake"><b>СЕЙСМО</b><em>ВЫКЛ</em></span>
                        <span id="mod_globe_statusmsg"></span>
                        <span id="mod_globe_attribution">© OpenStreetMap · CARTO · Esri · USGS · OpenSky</span>
                    </div>
                </div>

                <button type="button" id="mod_globe_fullscreen" title="Развернуть глобус на весь экран">⛶ РАЗВЕРНУТЬ</button>

                <div id="mod_globe_credits"></div>

                <div id="mod_globe_loading">ИНИЦИАЛИЗАЦИЯ 3D-ДВИЖКА<i>CESIUMJS · ПЛАНЕТА ЗЕМЛЯ</i></div>
                <div id="mod_globe_error" hidden></div>
            </div>
        </div>`;
    }

    _cacheElements() {
        this.el = {
            root: document.getElementById("mod_globe"),
            canvas: document.getElementById("mod_globe_canvas"),
            credits: document.getElementById("mod_globe_credits"),
            input: document.getElementById("mod_globe_searchinput"),
            form: document.getElementById("mod_globe_searchform"),
            searchButton: document.getElementById("mod_globe_searchbutton"),
            searchblock: document.getElementById("mod_globe_searchblock"),
            results: document.getElementById("mod_globe_results"),
            summary: document.getElementById("mod_globe_summary"),
            layers: document.getElementById("mod_globe_layers"),
            loading: document.getElementById("mod_globe_loading"),
            error: document.getElementById("mod_globe_error"),
            lat: document.getElementById("mod_globe_lat"),
            lon: document.getElementById("mod_globe_lon"),
            alt: document.getElementById("mod_globe_alt"),
            zoom: document.getElementById("mod_globe_zoom"),
            statusNet: document.getElementById("mod_globe_status_net"),
            statusIp: document.getElementById("mod_globe_status_ip"),
            statusAir: document.getElementById("mod_globe_status_air"),
            statusQuake: document.getElementById("mod_globe_status_quake"),
            statusMsg: document.getElementById("mod_globe_statusmsg"),
            hint: document.getElementById("mod_globe_hint"),
            fullscreen: document.getElementById("mod_globe_fullscreen")
        };
    }

    _escape(text) {
        if (text === null || typeof text === "undefined") return "";
        if (typeof window._escapeHtml === "function") {
            return window._escapeHtml(String(text));
        }
        return String(text).replace(/[&<>"']/g, c => ({
            "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#039;"
        })[c]);
    }

    _setStatus(el, label, value, cls) {
        if (!el) return;
        el.setAttribute("class", cls || "");
        el.innerHTML = `<b>${this._escape(label)}</b><em>${this._escape(value)}</em>`;
    }

    _toast(text, timeout) {
        if (!this.el || !this.el.statusMsg) return;
        this.el.statusMsg.textContent = text;
        clearTimeout(this._messageTimer);
        this._messageTimer = setTimeout(() => {
            if (this.el && this.el.statusMsg) this.el.statusMsg.textContent = "";
        }, timeout || 7000);
    }

    _fatal(message) {
        if (!this.el) return;
        if (this.el.loading) this.el.loading.classList.add("hidden");
        if (this.el.error) {
            this.el.error.hidden = false;
            this.el.error.innerHTML = `<h2>3D-КАРТА НЕДОСТУПНА</h2><p>${this._escape(message)}</p>`;
        }
        this._toast("ОШИБКА 3D-ДВИЖКА");
        console.error("LocationGlobe:", message);
    }

    _bindHUD() {
        // Base layers / live layers
        this.el.layers.addEventListener("click", e => {
            let button = e.target.closest("button[data-layer]");
            if (!button) return;
            let layer = button.getAttribute("data-layer");

            if (layer === "dark" || layer === "sat") {
                this._setBaseLayer(layer);
            } else if (layer === "air") {
                this._toggleAir(!this.state.air);
            } else if (layer === "quake") {
                this._toggleQuakes(!this.state.quakes);
            } else if (layer === "buildings") {
                this._toggleBuildings(!this.state.buildings);
            }
        });

        // Search form
        this.el.form.addEventListener("submit", e => {
            e.preventDefault();
            this._submitSearch();
        });

        this.el.input.addEventListener("input", () => {
            this._onSearchInput();
        });

        this.el.input.addEventListener("keydown", e => {
            if (e.key === "ArrowDown" || e.key === "ArrowUp") {
                e.preventDefault();
                this._moveResultSelection(e.key === "ArrowDown" ? 1 : -1);
            } else if (e.key === "Escape") {
                e.preventDefault();
                e.stopPropagation();
                this._closeResults();
                this.el.input.blur();
            }
        });

        this.el.input.addEventListener("change", e => {
            if (e.detail === "enter") this._submitSearch();
        });

        // Keep focus in the field when clicking a result item
        this.el.results.addEventListener("mousedown", e => {
            e.preventDefault();
        });

        this.el.results.addEventListener("click", e => {
            let li = e.target.closest("li[data-index]");
            if (!li) return;
            let index = Number(li.getAttribute("data-index"));
            if (isFinite(index) && this._results[index]) {
                this._selectResult(this._results[index], index);
            }
        });

        this.el.results.addEventListener("mousemove", e => {
            let li = e.target.closest("li[data-index]");
            if (!li) return;
            this._highlightResult(Number(li.getAttribute("data-index")));
        });

        // Clicking anywhere outside the search block closes the result list
        document.addEventListener("mousedown", e => {
            if (!this.el.searchblock || !this.el.searchblock.contains(e.target)) {
                this._closeResults();
            }
        });

        // Fullscreen dock toggle
        if (this.el.fullscreen) {
            this.el.fullscreen.addEventListener("click", e => {
                e.preventDefault();
                e.stopPropagation();
                this.toggleFullscreen();
            });
        }

        // Summary close button
        this.el.summary.addEventListener("click", e => {
            if (e.target && e.target.id === "mod_globe_summaryclose") {
                this._closeSummary();
            }
        });
    }

    _bindKeyboardIntegration() {
        // The on-screen keyboard only routes characters to form fields when it is
        // detached from the terminal. Focus/blur of the map search field toggles it.
        this.el.input.addEventListener("focus", () => {
            this._searchFocused = true;
            if (window.keyboard && typeof window.keyboard.detach === "function") {
                window.keyboard.detach();
            }
        });

        this.el.input.addEventListener("blur", () => {
            this._searchFocused = false;
            setTimeout(() => {
                if (this._searchFocused) return;
                if (document.querySelector("div.modal_popup")) return;

                let active = document.activeElement;
                let inTerminal = active && (
                    (active.classList && active.classList.contains("xterm-helper-textarea"))
                    || (typeof active.closest === "function" && active.closest(".xterm"))
                );

                // Focus moved to the real terminal: re-link the on-screen
                // keyboard to the shell instead of typing into its hidden textarea.
                if (inTerminal) {
                    if (window.keyboard && typeof window.keyboard.attach === "function") {
                        window.keyboard.attach();
                    }
                    return;
                }

                if (active && (active.tagName === "INPUT" || active.tagName === "TEXTAREA" || active.isContentEditable)) {
                    return;
                }

                if (window.keyboard && typeof window.keyboard.attach === "function") {
                    window.keyboard.attach();
                }
                if (window.term && window.term[window.currentTerm]) {
                    window.term[window.currentTerm].term.focus();
                }
            }, 40);
        });
    }

    _bindGlobalHotkeys() {
        document.addEventListener("keydown", e => {
            if (e.ctrlKey && e.shiftKey && e.code === "KeyM") {
                e.preventDefault();
                this.focusSearch();
            } else if (e.key === "Escape" && this.parent && this.parent.classList.contains("mod_globe_fullscreen")) {
                e.preventDefault();
                this.toggleFullscreen(false);
            }
        });
    }

    _bindWindowEvents() {
        if (typeof ResizeObserver === "function") {
            try {
                this._resizeObserver = new ResizeObserver(() => {
                    this.resizeHandler();
                });
                this._resizeObserver.observe(this.el.canvas);
            } catch (e) {
                console.warn(e);
            }
        }
    }

    focusSearch() {
        if (!this.el || !this.el.input) return false;

        // The eDEX shortcut parser and the module's own fallback hotkey can both
        // fire for Ctrl+Shift+M; only react once.
        let now = performance.now();
        if (this._lastFocusAt && now - this._lastFocusAt < 150) return true;
        this._lastFocusAt = now;

        this.el.input.focus();
        this.el.input.select();
        if (window.audioManager) window.audioManager.scan.play();
        this._toast("ПОИСК: СТРАНА, ГОРОД, IP ИЛИ КООРДИНАТЫ (ШИРОТА, ДОЛГОТА)");
        return true;
    }

    /* ============================================================
     * Cesium initialisation
     * ============================================================ */

    _initMap() {
        if (this._destroyed) return;

        if (!this.Cesium) {
            this._fatal("Библиотека CesiumJS не загружена. Установите зависимости командой «npm install» в каталоге src и перезапустите LEGION-UI.");
            return;
        }

        const Cesium = this.Cesium;

        if (this.ionToken) {
            try {
                Cesium.Ion.defaultAccessToken = this.ionToken;
            } catch (e) {
                console.warn(e);
            }
        }

        this.themeColor = this._parseColor(`rgb(${window.theme.r}, ${window.theme.g}, ${window.theme.b})`, Cesium.Color.WHITE);
        this.backgroundColor = this._parseColor(window.theme.colors && window.theme.colors.light_black, Cesium.Color.BLACK);

        try {
            this.viewer = new Cesium.Viewer(this.el.canvas, {
                baseLayer: false,
                baseLayerPicker: false,
                geocoder: false,
                homeButton: false,
                sceneModePicker: false,
                navigationHelpButton: false,
                animation: false,
                timeline: false,
                fullscreenButton: false,
                infoBox: false,
                selectionIndicator: false,
                vrButton: false,
                creditContainer: this.el.credits,
                requestRenderMode: false,
                targetFrameRate: 45,
                showRenderLoopErrors: false,
                contextOptions: {
                    webgl: {
                        alpha: false,
                        antialias: true,
                        preserveDrawingBuffer: false
                    }
                }
            });
        } catch (e) {
            this._fatal("Не удалось создать WebGL-контекст. Проверьте драйверы видеокарты и параметры ускорения. " + (e && e.message ? e.message : e));
            return;
        }

        const viewer = this.viewer;
        const scene = viewer.scene;
        const globe = scene.globe;

        // Scene look & feel, matched to the active eDEX theme
        scene.backgroundColor = this.backgroundColor;
        globe.baseColor = this.themeColor.clone().darken(0.85, new Cesium.Color());
        globe.enableLighting = false;
        globe.showGroundAtmosphere = true;
        globe.depthTestAgainstTerrain = false;
        globe.tileCacheSize = 500;
        scene.fog.enabled = true;
        scene.fog.density = 0.0002;
        scene.skyAtmosphere.show = true;
        scene.highDynamicRange = false;
        scene.msaaSamples = 4;

        if (scene.screenSpaceCameraController) {
            scene.screenSpaceCameraController.minimumZoomDistance = 30;
            scene.screenSpaceCameraController.maximumZoomDistance = 40000000;
            scene.screenSpaceCameraController.enableCollisionDetection = true;
        }

        viewer.camera.setView({
            destination: Cesium.Cartesian3.fromDegrees(40, 30, 23000000)
        });
        viewer.camera.percentageChanged = 0.02;

        // Collections used by the live layers
        this._initLayerCollections();

        // Base layer
        this._addDarkLayer();

        // Free terrain (Terrarium heightmaps) — no token required
        this._initTerrain();

        // Picking (earthquake / aircraft details)
        this._initPicking();

        // Camera readout & animation hook
        scene.postRender.addEventListener(() => this._updateCameraReadout());
        scene.preRender.addEventListener(() => this._onPreRender());

        // Auto-refresh buildings while moving at street level
        viewer.camera.moveEnd.addEventListener(() => {
            if (this.state.buildings && !this.ionBuildings) {
                clearTimeout(this._buildingDebounce);
                this._buildingDebounce = setTimeout(() => this._loadOverpassBuildings(), 2200);
            }
        });

        // Credits / attribution
        try {
            if (scene.creditDisplay && typeof scene.creditDisplay.addStaticCredit === "function") {
                scene.creditDisplay.addStaticCredit(new Cesium.Credit("© OpenStreetMap contributors"));
                scene.creditDisplay.addStaticCredit(new Cesium.Credit("© CARTO"));
                scene.creditDisplay.addStaticCredit(new Cesium.Credit("Esri, Maxar, Earthstar Geographics"));
                scene.creditDisplay.addStaticCredit(new Cesium.Credit("USGS Earthquake Hazards Program"));
                scene.creditDisplay.addStaticCredit(new Cesium.Credit("The OpenSky Network"));
            }
        } catch (e) {
            console.warn(e);
        }

        // Done: reveal the map
        if (this.el.loading) this.el.loading.classList.add("hidden");
        if (window.audioManager) window.audioManager.scan.play();

        // Start the monitors
        this._startUpdaters();

        // Apply a search that was submitted while the engine was still booting
        if (this._pendingSelection) {
            let pending = this._pendingSelection;
            this._pendingSelection = null;
            setTimeout(() => {
                if (this.viewer) this._selectResult(pending.item, pending.index);
            }, 600);
        }
    }

    _parseColor(css, fallback) {
        const Cesium = this.Cesium;
        if (!css || typeof css !== "string") return fallback;
        try {
            let color = Cesium.Color.fromCssColorString(css.trim());
            if (!color) return fallback;
            return color;
        } catch (e) {
            return fallback;
        }
    }

    _initLayerCollections() {
        const Cesium = this.Cesium;
        const scene = this.viewer.scene;

        // Aircraft
        this.airCollection = new Cesium.BillboardCollection({ scene });
        scene.primitives.add(this.airCollection);
        this.airImage = this._makeAircraftImage();
        this._airScratch = new Cesium.Cartesian3();

        // Earthquakes
        this.quakeCollection = new Cesium.PointPrimitiveCollection();
        scene.primitives.add(this.quakeCollection);
        this.quakePoints = [];
        this._quakeScratchColor = new Cesium.Color();

        // Network connection pins
        this.connCollection = new Cesium.PointPrimitiveCollection();
        scene.primitives.add(this.connCollection);
        this.conns = new Map();

        this.airColor = this.themeColor.clone();
        this.quakeColorLow = this.themeColor.clone();
        this.quakeColorMid = this._parseColor((window.theme.colors && window.theme.colors.yellow) || "#ffcc00", Cesium.Color.YELLOW);
        this.quakeColorHigh = this._parseColor((window.theme.colors && window.theme.colors.red) || "#ff3b30", Cesium.Color.RED);
    }

    _addDarkLayer() {
        const Cesium = this.Cesium;

        this.darkLayer = this.viewer.imageryLayers.addImageryProvider(new Cesium.UrlTemplateImageryProvider({
            url: "https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}.png",
            subdomains: ["a", "b", "c", "d"],
            maximumLevel: 19,
            credit: new Cesium.Credit("© OpenStreetMap contributors, © CARTO")
        }));

        this.darkLayer.brightness = 1.05;
        this.darkLayer.contrast = 1.08;
        this.satLayer = null;

        this._watchTileProvider(this.darkLayer.imageryProvider);
    }

    _watchTileProvider(provider) {
        if (!provider || !provider.errorEvent) return;
        provider.errorEvent.addEventListener(() => {
            let now = Date.now();
            if (now - (this._lastTileErrorAt || 0) < 20000) return;
            this._lastTileErrorAt = now;
            this._toast("ТАЙЛЫ КАРТЫ НЕ ЗАГРУЖАЮТСЯ — ПРОВЕРЬТЕ СОЕДИНЕНИЕ");
        });
    }

    _setBaseLayer(kind) {
        if (!this.viewer) {
            this._toast("КАРТА ЕЩЁ ИНИЦИАЛИЗИРУЕТСЯ");
            return;
        }
        if (kind === this.state.baseLayer) return;

        let button = this.el.layers.querySelector(`button[data-layer="${kind}"]`);

        const applyLayer = () => {
            if (kind === "sat") {
                this.darkLayer.show = false;
                this.satLayer.show = true;
            } else {
                if (this.satLayer) this.satLayer.show = false;
                this.darkLayer.show = true;
            }

            this.state.baseLayer = kind;
            this.el.root.setAttribute("data-baselayer", kind);

            this.el.layers.querySelectorAll("button[data-layer]").forEach(b => {
                b.classList.remove("active", "loading");
            });
            let active = this.el.layers.querySelector(`button[data-layer="${kind}"]`);
            if (active) active.classList.add("active");

            this._toast(kind === "sat" ? "СЛОЙ: СПУТНИК HD (ESRI WORLD IMAGERY)" : "СЛОЙ: ТЁМНАЯ ВЕКТОРНАЯ КАРТА (CARTO / OSM)");
        };

        if (kind === "sat") {
            if (this.satLayer) {
                applyLayer();
                return;
            }
            if (button) button.classList.add("loading");
            this._toast("ЗАГРУЗКА СПУТНИКОВЫХ СНИМКОВ…");

            try {
                const Cesium = this.Cesium;
                this.satLayer = this.viewer.imageryLayers.addImageryProvider(new Cesium.UrlTemplateImageryProvider({
                    url: "https://services.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}",
                    maximumLevel: 19,
                    credit: new Cesium.Credit("Esri, Maxar, Earthstar Geographics")
                }));
                this.satLayer.show = false;
                this._watchTileProvider(this.satLayer.imageryProvider);
                applyLayer();
            } catch (e) {
                console.warn(e);
                if (button) button.classList.remove("loading");
                this._toast("НЕ УДАЛОСЬ ВКЛЮЧИТЬ СПУТНИКОВЫЙ СЛОЙ");
            }
        } else {
            applyLayer();
        }
    }

    /* ============================================================
     * Terrain — free Terrarium heightmap tiles
     * ============================================================ */

    _initTerrain() {
        const Cesium = this.Cesium;

        if (typeof Cesium.CustomHeightmapTerrainProvider !== "function") {
            return;
        }

        try {
            const provider = new Cesium.CustomHeightmapTerrainProvider({
                callback: (x, y, level) => this._requestTerrariumTile(x, y, level),
                width: 256,
                height: 256,
                tilingScheme: new Cesium.WebMercatorTilingScheme(),
                credit: new Cesium.Credit("Рельеф: Mapzen / AWS Terrain Tiles")
            });

            // Do not request tiles deeper than the dataset supports
            provider.getTileDataAvailable = (x, y, level) => level <= this.TERRARIUM_MAX_LEVEL;

            this.terrainProvider = provider;
            this.viewer.terrainProvider = provider;
            this.viewer.scene.globe.terrainExaggeration = 1.0;
        } catch (e) {
            console.warn("Terrain provider failed:", e);
        }
    }

    _requestTerrariumTile(x, y, level) {
        const key = level + "/" + x + "/" + y;

        if (this._terrainCache.has(key)) {
            return this._terrainCache.get(key);
        }

        const url = this.TERRARIUM_URL
            .replace("{z}", String(level))
            .replace("{x}", String(x))
            .replace("{y}", String(y));

        return this._httpGetBuffer(url, 15000).then(buffer => {
            return this._decodeTerrarium(buffer).then(heights => {
                this._terrainCache.set(key, heights);
                this._terrainCacheOrder.push(key);
                while (this._terrainCacheOrder.length > 128) {
                    let old = this._terrainCacheOrder.shift();
                    this._terrainCache.delete(old);
                }
                this._terrainFailures = 0;
                return heights;
            });
        }).catch(() => {
            this._terrainFailures++;
            if (this._terrainFailures === 10 && this.viewer) {
                this.viewer.terrainProvider = new this.Cesium.EllipsoidTerrainProvider();
                this._toast("РЕЛЬЕФ НЕДОСТУПЕН — ИСПОЛЬЗУЕТСЯ ПЛОСКАЯ МОДЕЛЬ");
            }
            // Return a flat tile so Cesium can keep rendering the globe
            let flat = new Float32Array(256 * 256);
            return flat;
        });
    }

    _decodeTerrarium(buffer) {
        const canvas = this._terrainCanvas;
        const context = canvas.getContext("2d", { willReadFrequently: true });

        let bitmap;
        try {
            bitmap = new Blob([buffer], { type: "image/png" });
        } catch (e) {
            return Promise.reject(e);
        }

        const decodeWithBitmap = () => createImageBitmap(bitmap).then(img => {
            context.clearRect(0, 0, 256, 256);
            context.drawImage(img, 0, 0, 256, 256);
            if (typeof img.close === "function") img.close();
            return context.getImageData(0, 0, 256, 256).data;
        });

        const decodeWithImage = () => new Promise((resolve, reject) => {
            let url = URL.createObjectURL(bitmap);
            let img = new Image();
            img.onload = () => {
                context.clearRect(0, 0, 256, 256);
                context.drawImage(img, 0, 0, 256, 256);
                URL.revokeObjectURL(url);
                resolve(context.getImageData(0, 0, 256, 256).data);
            };
            img.onerror = e => {
                URL.revokeObjectURL(url);
                reject(e);
            };
            img.src = url;
        });

        let decoder = (typeof createImageBitmap === "function") ? decodeWithBitmap : decodeWithImage;

        return decoder().then(pixels => {
            const heights = new Float32Array(256 * 256);
            for (let i = 0; i < heights.length; i++) {
                let o = i * 4;
                // Mapzen Terrarium encoding: (R * 256 + G + B / 256) - 32768 meters
                heights[i] = (pixels[o] * 256 + pixels[o + 1] + pixels[o + 2] / 256) - 32768;
            }
            return heights;
        }).catch(() => decodeWithImage().then(pixels => {
            const heights = new Float32Array(256 * 256);
            for (let i = 0; i < heights.length; i++) {
                let o = i * 4;
                heights[i] = (pixels[o] * 256 + pixels[o + 1] + pixels[o + 2] / 256) - 32768;
            }
            return heights;
        }));
    }

    /* ============================================================
     * Live layer toggles
     * ============================================================ */

    _toggleAir(enabled) {
        if (!this.viewer) {
            this._toast("КАРТА ЕЩЁ ИНИЦИАЛИЗИРУЕТСЯ");
            return;
        }
        this.state.air = enabled;
        let button = this.el.layers.querySelector('button[data-layer="air"]');
        if (button) button.classList.toggle("active", enabled);

        if (enabled) {
            this._toast("АВИАТРАФИК: ПОДКЛЮЧЕНИЕ К OPENSKY NETWORK…");
            this._setStatus(this.el.statusAir, "АВИАТРАФИК", "ЗАГРУЗКА", "");
            this._pollAir();
        } else {
            clearTimeout(this._airTimer);
            this._airTimer = null;
            this._clearAircraft();
            this._setStatus(this.el.statusAir, "АВИАТРАФИК", "ВЫКЛ", "");
            this._toast("АВИАТРАФИК ВЫКЛЮЧЕН");
        }
    }

    _toggleQuakes(enabled) {
        if (!this.viewer) {
            this._toast("КАРТА ЕЩЁ ИНИЦИАЛИЗИРУЕТСЯ");
            return;
        }
        this.state.quakes = enabled;
        let button = this.el.layers.querySelector('button[data-layer="quake"]');
        if (button) button.classList.toggle("active", enabled);

        if (enabled) {
            this._toast("ЗАГРУЗКА СЕЙСМИЧЕСКИХ ДАННЫХ USGS…");
            this._setStatus(this.el.statusQuake, "СЕЙСМО", "ЗАГРУЗКА", "");
            this._loadQuakes();
        } else {
            clearTimeout(this._quakeTimer);
            this._quakeTimer = null;
            this._clearQuakes();
            this._setStatus(this.el.statusQuake, "СЕЙСМО", "ВЫКЛ", "");
            this._toast("СЛОЙ ЗЕМЛЕТРЯСЕНИЙ ВЫКЛЮЧЕН");
        }
    }

    _toggleBuildings(enabled) {
        if (!this.viewer) {
            this._toast("КАРТА ЕЩЁ ИНИЦИАЛИЗИРУЕТСЯ");
            return;
        }
        this.state.buildings = enabled;
        let button = this.el.layers.querySelector('button[data-layer="buildings"]');
        if (button) button.classList.toggle("active", enabled);

        if (enabled) {
            this._toast(this.ionToken
                ? "ЗАГРУЗКА 3D-ЗДАНИЙ (CESIUM ION / OSM BUILDINGS)…"
                : "3D-ЗДАНИЯ: ПРИБЛИЗЬТЕСЬ К УЛИЦАМ (OPENSTREETMAP)…");
            this._enableBuildings();
        } else {
            this._disableBuildings();
            this._toast("СЛОЙ 3D-ЗДАНИЙ ВЫКЛЮЧЕН");
        }
    }

    /* ============================================================
     * Aircraft — OpenSky Network
     * ============================================================ */

    _makeAircraftImage() {
        const canvas = document.createElement("canvas");
        canvas.width = 32;
        canvas.height = 32;
        const ctx = canvas.getContext("2d");

        ctx.clearRect(0, 0, 32, 32);
        ctx.fillStyle = "#ffffff";
        ctx.beginPath();
        ctx.moveTo(16, 1);
        ctx.lineTo(18.4, 10.5);
        ctx.lineTo(18.4, 19);
        ctx.lineTo(30, 25.5);
        ctx.lineTo(30, 28.4);
        ctx.lineTo(18.4, 24);
        ctx.lineTo(18.4, 29.3);
        ctx.lineTo(22, 31.6);
        ctx.lineTo(22, 33.5);
        ctx.lineTo(16, 32.2);
        ctx.lineTo(10, 33.5);
        ctx.lineTo(10, 31.6);
        ctx.lineTo(13.6, 29.3);
        ctx.lineTo(13.6, 24);
        ctx.lineTo(2, 28.4);
        ctx.lineTo(2, 25.5);
        ctx.lineTo(13.6, 19);
        ctx.lineTo(13.6, 10.5);
        ctx.closePath();
        ctx.fill();

        return canvas.toDataURL("image/png");
    }

    _pollAir() {
        if (!this.state.air || !this.viewer || this._destroyed) return;
        clearTimeout(this._airTimer);
        this._airTimer = null;

        if (document.hidden) {
            this._airTimer = setTimeout(() => this._pollAir(), this.AIR_INTERVAL);
            return;
        }

        // Never hit the API more than once a minute, even if the user toggles
        // the layer repeatedly.
        let sinceLast = Date.now() - (this._lastAirPollAt || 0);
        if (sinceLast < 60000) {
            this._airTimer = setTimeout(() => this._pollAir(), 60000 - sinceLast);
            return;
        }
        this._lastAirPollAt = Date.now();

        this._httpGetJson(this.OPENSKY_URL, 20000).then(data => {
            if (!this.state.air) return;

            let states = (data && Array.isArray(data.states)) ? data.states : [];
            this._updateAircraft(states);

            this._airFailures = 0;
            this._setStatus(this.el.statusAir, "АВИАТРАФИК", `${this._aircraft.size} В ВОЗДУХЕ`, "");
            this._toast(`АВИАТРАФИК: ${this._aircraft.size} ВОЗДУШНЫХ СУДОВ (OPENSKY)`);

            this._airTimer = setTimeout(() => this._pollAir(), this.AIR_INTERVAL);
        }).catch(e => {
            if (!this.state.air) return;

            this._airFailures++;
            let limited = e && (e.status === 429 || e.status === 503);
            let delay = this.AIR_INTERVAL;

            if (limited) {
                delay = Math.min(3600000, 900000 * Math.pow(2, this._airFailures - 1));
                this._setStatus(this.el.statusAir, "АВИАТРАФИК", "ЛИМИТ API", "status-warn");
                this._toast("OPENSKY: ПРЕВЫШЕН ЛИМИТ ЗАПРОСОВ — СЛЕДУЮЩАЯ ПОПЫТКА ПОЗЖЕ");
            } else {
                delay = this.AIR_INTERVAL;
                this._setStatus(this.el.statusAir, "АВИАТРАФИК", "НЕТ СВЯЗИ", "status-warn");
                this._toast("АВИАТРАФИК: НЕ УДАЛОСЬ ПОЛУЧИТЬ ДАННЫЕ");
            }

            this._airTimer = setTimeout(() => this._pollAir(), delay);
        });
    }

    _updateAircraft(states) {
        if (!this.Cesium || !this.airCollection) return;

        const Cesium = this.Cesium;
        const seen = new Set();
        let added = 0;

        for (let i = 0; i < states.length; i++) {
            let state = states[i];
            if (!state || state.length < 11) continue;

            let icao = state[0];
            let lon = state[5];
            let lat = state[6];
            let onGround = state[8];
            let altitude = state[13];

            if (altitude === null || typeof altitude === "undefined") altitude = state[7];
            if (altitude === null || typeof altitude === "undefined") altitude = 0;

            if (!icao || lon === null || lat === null || onGround) continue;
            if (!isFinite(lon) || !isFinite(lat)) continue;

            seen.add(icao);

            let climb = Math.max(Number(altitude) || 0, 30);
            let target = Cesium.Cartesian3.fromDegrees(Number(lon), Number(lat), climb);
            let rotation = -Cesium.Math.toRadians(Number(state[10]) || 0);
            let record = this._aircraft.get(icao);

            if (record) {
                Cesium.Cartesian3.clone(record.billboard.position, record.from);
                Cesium.Cartesian3.clone(target, record.to);
                record.t = 0;
                record.billboard.rotation = rotation;
            } else {
                if (this._aircraft.size + added >= this.AIR_MAX) continue;

                let plane = this.airCollection.add({
                    position: target,
                    image: this.airImage,
                    scale: 0.52,
                    color: this.airColor.clone().withAlpha(0.92),
                    rotation,
                    alignedAxis: Cesium.Cartesian3.UNIT_Z,
                    id: {
                        type: "aircraft",
                        icao,
                        callsign: (state[1] || "").trim(),
                        country: state[2] || "",
                        altitude: Math.round(Number(altitude) || 0),
                        velocity: Math.round((Number(state[9]) || 0) * 3.6),
                        track: Math.round(Number(state[10]) || 0)
                    }
                });

                this._aircraft.set(icao, {
                    billboard: plane,
                    from: Cesium.Cartesian3.clone(target, new Cesium.Cartesian3()),
                    to: Cesium.Cartesian3.clone(target, new Cesium.Cartesian3()),
                    t: 1
                });
                added++;
            }
        }

        // Remove stale aircraft
        this._aircraft.forEach((record, icao) => {
            if (!seen.has(icao)) {
                this.airCollection.remove(record.billboard);
                this._aircraft.delete(icao);
            }
        });
    }

    _clearAircraft() {
        if (this.airCollection) this.airCollection.removeAll();
        this._aircraft.clear();
    }

    /* ============================================================
     * Earthquakes — USGS
     * ============================================================ */

    _loadQuakes() {
        if (!this.state.quakes || !this.viewer) return;
        clearTimeout(this._quakeTimer);

        this._httpGetJson(this.USGS_URL, 25000).then(data => {
            if (!this.state.quakes) return;

            let features = (data && Array.isArray(data.features)) ? data.features : [];
            this._clearQuakes();

            const Cesium = this.Cesium;
            this.quakePoints = [];

            features.slice(0, 300).forEach(feature => {
                let coords = feature && feature.geometry && feature.geometry.coordinates;
                if (!coords || coords.length < 2) return;

                let lon = Number(coords[0]);
                let lat = Number(coords[1]);
                let depth = Number(coords[2]) || 0;
                if (!isFinite(lon) || !isFinite(lat)) return;

                let props = feature.properties || {};
                let mag = Number(props.mag);
                if (!isFinite(mag)) mag = 0;

                let color = this.quakeColorLow;
                if (mag >= 6) color = this.quakeColorHigh;
                else if (mag >= 4.5) color = this.quakeColorMid;

                let baseSize = Math.max(4, Math.min(18, 4 + mag * 2.2));

                let point = this.quakeCollection.add({
                    position: Cesium.Cartesian3.fromDegrees(lon, lat, 0),
                    pixelSize: baseSize,
                    color: color.clone().withAlpha(0.85),
                    outlineColor: color.clone().withAlpha(0.35),
                    outlineWidth: 3,
                    disableDepthTestDistance: Number.POSITIVE_INFINITY,
                    id: {
                        type: "earthquake",
                        magnitude: mag,
                        place: props.place || "—",
                        time: props.time || null,
                        depth,
                        lat,
                        lon,
                        url: props.url || null
                    }
                });

                this.quakePoints.push({
                    point,
                    baseSize,
                    phase: Math.random() * Math.PI * 2,
                    color
                });
            });

            this._setStatus(this.el.statusQuake, "СЕЙСМО", `${this.quakePoints.length} СОБЫТИЙ`, "");
            this._toast(`ЗЕМЛЕТРЯСЕНИЯ: ${this.quakePoints.length} СОБЫТИЙ ЗА 24 Ч (USGS)`);

            this._quakeTimer = setTimeout(() => this._loadQuakes(), this.QUAKE_INTERVAL);
        }).catch(() => {
            if (!this.state.quakes) return;
            this._setStatus(this.el.statusQuake, "СЕЙСМО", "НЕТ СВЯЗИ", "status-warn");
            this._toast("USGS: НЕ УДАЛОСЬ ЗАГРУЗИТЬ ДАННЫЕ, ПОВТОР ЧЕРЕЗ 2 МИН");
            this._quakeTimer = setTimeout(() => this._loadQuakes(), 120000);
        });
    }

    _clearQuakes() {
        if (this.quakeCollection) this.quakeCollection.removeAll();
        this.quakePoints = [];
    }

    /* ============================================================
     * 3D buildings
     * ============================================================ */

    _enableBuildings() {
        if (this.ionToken) {
            this._loadIonBuildings().catch(e => {
                console.warn("Cesium ion buildings failed:", e);
                this._toast("ЗДАНИЯ ION НЕДОСТУПНЫ — ПЕРЕХОД НА OPENSTREETMAP");
                this._loadOverpassBuildings();
            });
        } else {
            this._loadOverpassBuildings();
        }
    }

    _loadIonBuildings() {
        if (this.ionBuildings || !this.viewer) return Promise.resolve();

        const Cesium = this.Cesium;
        Cesium.Ion.defaultAccessToken = this.ionToken;

        return Cesium.createOsmBuildingsAsync({
            defaultColor: this.themeColor.clone().withAlpha(0.85)
        }).then(tileset => {
            if (!this.state.buildings) {
                tileset.destroy();
                return;
            }
            this.ionBuildings = this.viewer.scene.primitives.add(tileset);
            this._toast("3D-ЗДАНИЯ ЗАГРУЖЕНЫ (CESIUM ION)");
        });
    }

    _loadOverpassBuildings() {
        if (!this.state.buildings || !this.viewer || this.ionBuildings) return;

        let now = Date.now();
        if (now - this._lastBuildingFetch < 20000) return;

        let rect;
        try {
            rect = this.viewer.camera.computeViewRectangle(this.viewer.scene.globe.ellipsoid);
        } catch (e) {
            return;
        }
        if (!rect) return;

        let height = this.viewer.camera.positionCartographic.height;
        if (height > 6000) {
            this._toast("3D-ЗДАНИЯ: ПРИБЛИЗЬТЕСЬ К УЛИЦАМ (ВЫСОТА < 6 КМ)");
            return;
        }

        const Cesium = this.Cesium;
        let west = Cesium.Math.toDegrees(rect.west);
        let east = Cesium.Math.toDegrees(rect.east);
        let south = Cesium.Math.toDegrees(rect.south);
        let north = Cesium.Math.toDegrees(rect.north);

        if (east < west) east += 360;

        // Clamp the request to a ~2.5 km window around the camera
        let maxSpan = 0.025;
        let centerLon = (west + east) / 2;
        let centerLat = (south + north) / 2;

        west = Math.max(-180, centerLon - maxSpan);
        east = Math.min(180, centerLon + maxSpan);
        south = Math.max(-85, centerLat - maxSpan);
        north = Math.min(85, centerLat + maxSpan);

        let bbox = `${south.toFixed(5)},${west.toFixed(5)},${north.toFixed(5)},${east.toFixed(5)}`;
        let query = `[out:json][timeout:20];way["building"](${bbox});out geom 400;`;

        this._lastBuildingFetch = now;
        this._toast("ЗАГРУЗКА 3D-ЗДАНИЙ ИЗ OPENSTREETMAP…");

        let body = "data=" + encodeURIComponent(query);

        this._httpJsonPost("https://overpass-api.de/api/interpreter", body, 30000)
            .catch(() => this._httpJsonPost("https://overpass.kumi.systems/api/interpreter", body, 30000))
            .then(data => {
                if (!this.state.buildings || this.ionBuildings) return;
                this._drawBuildings(data && data.elements ? data.elements : []);
            })
            .catch(() => {
                this._toast("OVERPASS: НЕ УДАЛОСЬ ЗАГРУЗИТЬ ЗДАНИЯ (ЛИМИТ / СЕТЬ)");
            });
    }

    _drawBuildings(elements) {
        if (!this.viewer) return;

        const Cesium = this.Cesium;
        let source = this.buildingsSource;
        if (!source) {
            source = new Cesium.CustomDataSource("edex-buildings");
            this.buildingsSource = source;
            this.viewer.dataSources.add(source);
        }
        source.entities.removeAll();

        let color = this.themeColor.clone();
        let outline = color.clone().withAlpha(0.85);
        let material = color.clone().withAlpha(0.45);
        let count = 0;

        elements.forEach(el => {
            if (count >= 400) return;
            if (!el || el.type !== "way" || !Array.isArray(el.geometry) || el.geometry.length < 3) return;

            let coords = [];
            el.geometry.forEach(node => {
                if (!node || !isFinite(node.lat) || !isFinite(node.lon)) return;
                coords.push(Number(node.lon), Number(node.lat));
            });
            if (coords.length < 6) return;

            let height = this._buildingHeight(el.tags);

            try {
                source.entities.add({
                    polygon: {
                        hierarchy: new Cesium.PolygonHierarchy(Cesium.Cartesian3.fromDegreesArray(coords)),
                        height: 0,
                        extrudedHeight: height,
                        material,
                        outline: true,
                        outlineColor: outline,
                        closeTop: true,
                        closeBottom: false
                    }
                });
                count++;
            } catch (e) {
                // Ignore invalid geometry
            }
        });

        if (count > 0) {
            this._toast(`3D-ЗДАНИЯ: ${count} ОБЪЕКТОВ (OPENSTREETMAP / OVERPASS)`);
        } else {
            this._toast("3D-ЗДАНИЯ: В ЭТОМ РАЙОНЕ НИЧЕГО НЕ НАЙДЕНО");
        }
    }

    _buildingHeight(tags) {
        if (!tags) return 10;

        let height = parseFloat(String(tags.height || "").replace(",", "."));
        if (!isFinite(height)) {
            let levels = parseFloat(String(tags["building:levels"] || "").replace(",", "."));
            if (isFinite(levels)) height = levels * 3.2;
        }
        if (!isFinite(height) || height <= 0) height = 9;
        return Math.min(180, Math.max(4, height));
    }

    _disableBuildings() {
        clearTimeout(this._buildingDebounce);

        if (this.ionBuildings) {
            try {
                this.viewer.scene.primitives.remove(this.ionBuildings);
            } catch (e) {
                console.warn(e);
            }
            this.ionBuildings = null;
        }

        if (this.buildingsSource) {
            this.buildingsSource.entities.removeAll();
        }
    }

    /* ============================================================
     * Animations / camera readout
     * ============================================================ */

    _onPreRender() {
        if (!this.viewer) return;

        let now = performance.now();
        let dt = (this._lastFrameAt > 0) ? Math.min(1, (now - this._lastFrameAt) / 1000) : 0;
        this._lastFrameAt = now;

        // Smooth aircraft movement between API polls
        if (this._aircraft && this._aircraft.size > 0 && this._airScratch) {
            const Cesium = this.Cesium;
            let step = dt / (this.AIR_INTERVAL / 1000);
            this._aircraft.forEach(record => {
                if (record.t >= 1) return;
                record.t = Math.min(1, record.t + step);
                Cesium.Cartesian3.lerp(record.from, record.to, record.t, this._airScratch);
                record.billboard.position = this._airScratch;
            });
        }

        // Pulsing earthquakes
        if (this.quakePoints && this.quakePoints.length > 0) {
            const Cesium = this.Cesium;
            let seconds = now / 1000;
            for (let i = 0; i < this.quakePoints.length; i++) {
                let quake = this.quakePoints[i];
                let wave = Math.sin(seconds * 2.2 + quake.phase);
                quake.point.pixelSize = quake.baseSize + wave * 1.8;
                let color = Cesium.Color.clone(quake.color, this._quakeScratchColor);
                color.alpha = 0.65 + 0.3 * ((wave + 1) / 2);
                quake.point.color = color;
            }
        }
    }

    _updateCameraReadout() {
        if (!this.viewer) return;

        let now = performance.now();
        if (now - (this._lastReadoutAt || 0) < 120) return;
        this._lastReadoutAt = now;

        const Cesium = this.Cesium;
        let camera = this.viewer.camera;
        let canvas = this.viewer.scene.canvas;
        let position = camera.positionCartographic;
        if (!position) return;

        // Coordinates of the point under the centre of the viewport
        let carto = position;
        try {
            let windowPosition = new Cesium.Cartesian2(canvas.clientWidth / 2, canvas.clientHeight / 2);
            let picked = camera.pickEllipsoid(windowPosition, this.viewer.scene.globe.ellipsoid);
            if (picked) {
                carto = Cesium.Cartographic.fromCartesian(picked) || position;
            }
        } catch (e) {
            carto = position;
        }

        let lat = Cesium.Math.toDegrees(carto.latitude);
        let lon = Cesium.Math.toDegrees(carto.longitude);
        let alt = position.height;

        this.el.lat.textContent = lat.toFixed(4) + "°";
        this.el.lon.textContent = lon.toFixed(4) + "°";
        this.el.alt.textContent = this._formatAltitude(alt);

        let fov = camera.frustum && camera.frustum.fovy ? camera.frustum.fovy : 1;
        let visible = 2 * Math.max(alt, 1) * Math.tan(fov / 2);
        if (this.el.zoom) {
            this.el.zoom.textContent = this._formatDistance(visible * 1.6);
        }
    }

    _formatAltitude(meters) {
        if (!isFinite(meters)) return "--";
        if (Math.abs(meters) >= 100000) return (meters / 1000).toFixed(0) + " КМ";
        if (Math.abs(meters) >= 10000) return (meters / 1000).toFixed(1) + " КМ";
        if (Math.abs(meters) >= 1000) return (meters / 1000).toFixed(2) + " КМ";
        return Math.round(meters) + " М";
    }

    _formatDistance(meters) {
        if (!isFinite(meters)) return "--";
        if (meters >= 1000000) return (meters / 1000000).toFixed(1) + " ТЫС. КМ";
        if (meters >= 1000) return (meters / 1000).toFixed(meters >= 100000 ? 0 : 1) + " КМ";
        return Math.round(meters) + " М";
    }

    /* ============================================================
     * Network status / IP marker
     * ============================================================ */

    _startUpdaters() {
        this.updateLoc();
        this._locTimer = setInterval(() => this.updateLoc(), 2000);

        this.updateConns();
        this._connTimer = setInterval(() => this.updateConns(), 5000);
    }

    updateLoc() {
        if (!this.viewer || !window.mods || !window.mods.netstat) return;
        let netstat = window.mods.netstat;

        if (netstat.offline) {
            if (this.el.root) this.el.root.classList.add("offline");
            this._setStatus(this.el.statusNet, "СЕТЬ", "ОФЛАЙН", "status-offline");
            if (this._ipMarker) this._ipMarker.show = false;
            return;
        }

        if (this.el.root) this.el.root.classList.remove("offline");
        this._setStatus(this.el.statusNet, "СЕТЬ", "ONLINE", "");

        let ipinfo = netstat.ipinfo;
        if (!ipinfo || !ipinfo.geo) return;

        let ip = ipinfo.ip || "—";
        if (ip !== this._pinnedIp) {
            this._pinnedIp = ip;
            this._setStatus(this.el.statusIp, "IP", ip, "");
        }

        let lat = Number(ipinfo.geo.latitude);
        let lon = Number(ipinfo.geo.longitude);
        if (!isFinite(lat) || !isFinite(lon) || Math.abs(lat) > 90 || Math.abs(lon) > 180) return;

        this.lastgeo = { latitude: lat, longitude: lon };

        if (!this._ipMarker) {
            this._createIpMarker(lat, lon, ip);
        } else {
            this._ipMarker.position = this.Cesium.Cartesian3.fromDegrees(lon, lat, 0);
            this._ipMarker.show = true;
            if (this._ipMarker.label) {
                this._ipMarker.label.text = `ВАШ IP · ${ip}`;
            }
        }

        // Fly to the user's location once, shortly after startup
        if (!this._userFocusedOnce && !this._userNavigated) {
            this._userFocusedOnce = true;
            setTimeout(() => {
                if (!this.viewer || this._userNavigated) return;
                this._flyTo(lat, lon, 1500000, { pitch: -55, duration: 3.2 });
            }, 1800);
        }
    }

    _createIpMarker(lat, lon, ip) {
        const Cesium = this.Cesium;

        this._ipMarker = this.viewer.entities.add({
            position: Cesium.Cartesian3.fromDegrees(lon, lat, 0),
            show: true,
            point: {
                pixelSize: new Cesium.CallbackProperty(() => 8 + Math.sin(performance.now() / 350) * 2.2, false),
                color: this.themeColor.clone().withAlpha(0.95),
                outlineColor: this.themeColor.clone().withAlpha(0.3),
                outlineWidth: 6,
                disableDepthTestDistance: Number.POSITIVE_INFINITY
            },
            label: {
                text: `ВАШ IP · ${ip}`,
                font: "12px monospace",
                style: Cesium.LabelStyle.FILL,
                fillColor: this.themeColor.clone(),
                outlineColor: this.backgroundColor.clone().withAlpha(0.85),
                outlineWidth: 3,
                showBackground: true,
                backgroundColor: this.backgroundColor.clone().withAlpha(0.55),
                backgroundPadding: new Cesium.Cartesian2(6, 4),
                pixelOffset: new Cesium.Cartesian2(0, -24),
                horizontalOrigin: Cesium.HorizontalOrigin.CENTER,
                verticalOrigin: Cesium.VerticalOrigin.BOTTOM,
                disableDepthTestDistance: Number.POSITIVE_INFINITY,
                distanceDisplayCondition: new Cesium.DistanceDisplayCondition(0, 12000000),
                translucencyByDistance: new Cesium.NearFarScalar(8e6, 1, 12e6, 0)
            }
        });
    }

    updateConns() {
        if (!this.viewer || !window.mods.netstat || window.mods.netstat.offline) return;
        if (typeof window.si === "undefined") return;

        window.si.networkConnections().then(conns => {
            if (!Array.isArray(conns)) return;

            let active = new Set();
            conns.forEach(conn => {
                let ip = conn.peeraddress;
                if (conn.state !== "ESTABLISHED") return;
                if (!ip || ip === "0.0.0.0" || ip === "127.0.0.1" || ip === "::" || ip === "::1") return;
                active.add(ip);
            });

            // Remove closed connections
            this.conns.forEach((point, ip) => {
                if (!active.has(ip)) {
                    this.connCollection.remove(point);
                    this.conns.delete(ip);
                }
            });

            // Add new ones
            active.forEach(ip => {
                if (this.conns.has(ip)) return;
                let geo = this._geoLookup(ip);
                if (!geo) return;

                let lat = Number(geo.latitude);
                let lon = Number(geo.longitude);
                if (!isFinite(lat) || !isFinite(lon)) return;

                let point = this.connCollection.add({
                    position: this.Cesium.Cartesian3.fromDegrees(lon, lat, 0),
                    pixelSize: 4,
                    color: this.themeColor.clone().withAlpha(0.55),
                    outlineColor: this.themeColor.clone().withAlpha(0.2),
                    outlineWidth: 2,
                    disableDepthTestDistance: Number.POSITIVE_INFINITY,
                    id: { type: "connection", ip }
                });

                this.conns.set(ip, point);
            });
        }).catch(() => {
            // networkConnections can fail while the interface is changing
        });
    }

    _geoLookup(ip) {
        try {
            let lookup = window.mods.netstat.geoLookup;
            if (!lookup || typeof lookup.get !== "function") return null;
            let data = lookup.get(ip);
            return (data && data.location) ? data.location : null;
        } catch (e) {
            return null;
        }
    }

    addTemporaryConnectedMarker(ip) {
        if (!this.viewer || !this.connCollection) return;

        let geo = this._geoLookup(ip);
        if (!geo) return;

        let lat = Number(geo.latitude);
        let lon = Number(geo.longitude);
        if (!isFinite(lat) || !isFinite(lon)) return;

        let point = this.connCollection.add({
            position: this.Cesium.Cartesian3.fromDegrees(lon, lat, 0),
            pixelSize: 7,
            color: (window.theme.colors && window.theme.colors.yellow
                ? this._parseColor(window.theme.colors.yellow, this.themeColor)
                : this.themeColor).clone().withAlpha(0.9),
            outlineColor: this.themeColor.clone().withAlpha(0.3),
            outlineWidth: 3,
            disableDepthTestDistance: Number.POSITIVE_INFINITY,
            id: { type: "connection", ip }
        });

        setTimeout(() => {
            if (this.connCollection) this.connCollection.remove(point);
        }, 6000);
    }

    /* ============================================================
     * Search — OpenStreetMap Nominatim
     * ============================================================ */

    _submitSearch() {
        let value = this.el.input.value.trim();
        if (!value) {
            this.el.input.focus();
            this._toast("ВВЕДИТЕ ЗАПРОС: ГОРОД, АДРЕС ИЛИ «ШИРОТА, ДОЛГОТА»");
            return;
        }

        let coords = this._parseCoordinates(value);
        if (coords) {
            this._closeResults();
            let item = {
                __coords: true,
                lat: String(coords.lat),
                lon: String(coords.lon),
                display_name: `Координаты ${coords.lat.toFixed(5)}, ${coords.lon.toFixed(5)}`,
                name: "ЗАДАННЫЕ КООРДИНАТЫ",
                type: "coordinates",
                address: {}
            };
            this._results = [item];
            this._selectResult(item, 0);

            // Enrich the summary with the country/address of the point, so that
            // coordinate searches are as informative as place searches.
            this._reverseGeocode(coords).then(extra => {
                if (!extra || this._destroyed || this._activeItem !== item) return;

                item.address = extra.address || item.address;
                item.display_name = extra.display_name || item.display_name;

                if (this.viewer && this._searchMarker) {
                    this._showSummary(item, coords.lat, coords.lon, item.name);
                }
            });
            return;
        }

        if (this._isIpLiteral(value)) {
            this._searchIp(value);
            return;
        }

        this._searchNominatim(value);
    }

    _reverseGeocode(coords) {
        return new Promise(resolve => {
            let wait = Math.max(0, 1100 - (Date.now() - this._lastNominatimAt));

            setTimeout(() => {
                if (this._destroyed) {
                    resolve(null);
                    return;
                }

                this._lastNominatimAt = Date.now();

                let url = this.NOMINATIM_URL.replace(/\/search$/, "/reverse")
                    + "?format=jsonv2&addressdetails=1&accept-language=ru&zoom=18"
                    + "&lat=" + encodeURIComponent(coords.lat)
                    + "&lon=" + encodeURIComponent(coords.lon);

                this._httpGetJson(url, 12000, {
                    "Accept-Language": "ru,en;q=0.8"
                }).then(data => resolve(data || null)).catch(() => resolve(null));
            }, wait);
        });
    }

    _onSearchInput() {
        clearTimeout(this._nominatimTimer);
        let value = this.el.input.value.trim();

        if (!value) {
            this._closeResults();
            return;
        }

        if (this._parseCoordinates(value)) {
            return;
        }
        if (this._isIpLiteral(value)) {
            return;
        }

        if (value.length < 2) return;

        this._nominatimTimer = setTimeout(() => {
            this._searchNominatim(value);
        }, 800);
    }

    _searchNominatim(query) {
        if (!this.el || !this.el.results) return;
        if (!query || query.length < 2) return;

        let now = Date.now();
        if (now - this._lastNominatimAt < 1100) {
            clearTimeout(this._nominatimTimer);
            this._nominatimTimer = setTimeout(() => this._searchNominatim(query), 1100 - (now - this._lastNominatimAt));
            return;
        }
        this._lastNominatimAt = now;

        let token = ++this._searchToken;
        this._showPendingResults();

        let url = this.NOMINATIM_URL
            + "?format=jsonv2&addressdetails=1&limit=6&accept-language=ru"
            + "&q=" + encodeURIComponent(query);

        this._httpGetJson(url, 15000, {
            "Accept-Language": "ru,en;q=0.8"
        }).then(data => {
            if (token !== this._searchToken) return;

            let results = Array.isArray(data) ? data : [];
            this._results = results;
            this._selectedResult = 0;

            if (results.length === 0) {
                this.el.results.innerHTML = `<li class="search-error">НИЧЕГО НЕ НАЙДЕНО</li>`;
                this.el.results.classList.add("visible");
                return;
            }

            this._renderResults(results);
        }).catch(() => {
            if (token !== this._searchToken) return;
            this.el.results.innerHTML = `<li class="search-error">ОШИБКА ПОИСКА — ПРОВЕРЬТЕ СОЕДИНЕНИЕ</li>`;
            this.el.results.classList.add("visible");
        });
    }

    _showPendingResults() {
        this._closeSummary();
        this.el.results.innerHTML = `<li class="search-pending">ПОИСК ПО OPENSTREETMAP…</li>`;
        this.el.results.classList.add("visible");
    }

    _renderResults(results) {
        let html = "";
        results.forEach((item, index) => {
            let title = this._placeTitle(item);
            let address = item.display_name || "";
            html += `<li data-index="${index}" class="${index === this._selectedResult ? "selected" : ""}">
                <h2>${this._escape(title)}</h2>
                <i>${this._escape(address)}</i>
            </li>`;
        });
        this.el.results.innerHTML = html;
        this.el.results.classList.add("visible");
    }

    _highlightResult(index) {
        if (!isFinite(index) || !this._results[index]) return;
        this._selectedResult = index;
        this.el.results.querySelectorAll("li[data-index]").forEach(li => {
            li.classList.toggle("selected", Number(li.getAttribute("data-index")) === index);
        });
    }

    _moveResultSelection(direction) {
        if (!this._results.length) return;
        let index = this._selectedResult + direction;
        if (index < 0) index = this._results.length - 1;
        if (index >= this._results.length) index = 0;
        this._highlightResult(index);
        let li = this.el.results.querySelector(`li[data-index="${index}"]`);
        if (li && typeof li.scrollIntoView === "function") {
            li.scrollIntoView({ block: "nearest" });
        }
    }

    toggleFullscreen(force) {
        if (!this.parent) return;
        const on = typeof force === "boolean" ? force : !this.parent.classList.contains("mod_globe_fullscreen");
        this.parent.classList.toggle("mod_globe_fullscreen", on);
        if (this.el && this.el.fullscreen) {
            this.el.fullscreen.textContent = on ? "⛶ СВЕРНУТЬ" : "⛶ РАЗВЕРНУТЬ";
            this.el.fullscreen.title = on ? "Вернуть глобус в правую панель" : "Развернуть глобус на весь экран";
        }
        setTimeout(() => this.resizeHandler(), 120);
        setTimeout(() => this.resizeHandler(), 380);
    }

    _isIpLiteral(value) {
        const v = String(value || "").trim();
        if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v)) {
            return v.split(".").every(part => Number(part) >= 0 && Number(part) <= 255);
        }
        return v.includes(":") && /^[0-9a-f:]+$/i.test(v) && v.length >= 3;
    }

    _searchIp(ip) {
        if (!this.el || !this.el.results) return;
        this._closeSummary();
        this._results = [];
        this.el.results.innerHTML = `<li class="search-pending">ГЕОЛОКАЦИЯ IP ЧЕРЕЗ IPWHO.IS…</li>`;
        this.el.results.classList.add("visible");

        const token = ++this._searchToken;
        const url = "https://ipwho.is/" + encodeURIComponent(ip) + "?lang=ru";
        this._httpGetJson(url, 12000, { "Accept-Language": "ru,en;q=0.8" }).then(data => {
            if (token !== this._searchToken) return;
            if (!data || data.success === false || !isFinite(Number(data.latitude)) || !isFinite(Number(data.longitude))) {
                this.el.results.innerHTML = `<li class="search-error">IP НЕ НАЙДЕН ИЛИ НЕТ ГЕОДАННЫХ</li>`;
                return;
            }
            const city = data.city || data.region || data.country || ip;
            const org = (data.connection && (data.connection.isp || data.connection.org)) || "";
            const item = {
                name: String(city).toUpperCase(),
                display_name: [city, data.region, data.country, org].filter(Boolean).join(", "),
                lat: String(data.latitude),
                lon: String(data.longitude),
                type: "ip",
                __ip: ip,
                address: {
                    country: data.country || "",
                    city: data.city || "",
                    state: data.region || ""
                }
            };
            this._results = [item];
            this._selectedResult = 0;
            this._closeResults();
            this._selectResult(item, 0);
            this._toast(`IP ${ip} · ${city} · ${Number(data.latitude).toFixed(4)}, ${Number(data.longitude).toFixed(4)}`);
        }).catch(() => {
            if (token !== this._searchToken) return;
            this.el.results.innerHTML = `<li class="search-error">ОШИБКА ГЕОЛОКАЦИИ IP — ПРОВЕРЬТЕ СОЕДИНЕНИЕ</li>`;
        });
    }

    _closeResults() {
        this.el.results.classList.remove("visible");
        this.el.results.innerHTML = "";
    }

    _selectResult(item, index) {
        if (!item) return;

        let lat = Number(item.lat);
        let lon = Number(item.lon);
        if (!isFinite(lat) || !isFinite(lon)) return;

        this._activeItem = item;

        // The 3D engine may still be booting right after startup
        if (!this.viewer) {
            this._pendingSelection = { item, index };
            this._toast("КАРТА ЕЩЁ ИНИЦИАЛИЗИРУЕТСЯ — ПЕРЕЛЁТ ВЫПОЛНИТСЯ АВТОМАТИЧЕСКИ");
            return;
        }

        this._closeResults();
        this._selectedResult = (typeof index === "number") ? index : 0;

        let title = this._placeTitle(item);
        let height = this._flyHeightFor(item, lat);

        this._placeSearchMarker(lat, lon, title);
        this._showSummary(item, lat, lon, title);

        this._flyTo(lat, lon, height, { pitch: height <= 5000 ? -90 : -62, duration: 2.8 });

        if (window.audioManager) window.audioManager.granted.play();

        this.el.input.blur();
    }

    _flyHeightFor(item, lat) {
        let bbox = item.boundingbox;
        let height = 12000;

        if (Array.isArray(bbox) && bbox.length === 4) {
            let south = Math.abs(Number(bbox[0]));
            let north = Math.abs(Number(bbox[1]));
            let west = Math.abs(Number(bbox[2]));
            let east = Math.abs(Number(bbox[3]));
            let spanLat = Math.abs(north - south);
            let spanLon = Math.abs(east - west);
            let cos = Math.max(0.15, Math.cos(lat * Math.PI / 180));

            height = Math.max(450, Math.max(spanLat, spanLon * cos) * 111320 * 1.35);
            height = Math.min(3000000, height);
        }

        switch (item.type) {
            case "house":
            case "address":
            case "building":
                height = Math.min(height, 1200);
                break;
            case "road":
            case "residential":
            case "footway":
                height = Math.min(height, 2500);
                break;
            case "city":
            case "town":
            case "village":
            case "administrative":
                height = Math.max(height, 12000);
                break;
            case "country":
                height = Math.max(height, 2000000);
                break;
            case "coordinates":
                height = 3000;
                break;
            case "ip":
                height = 8000;
                break;
        }

        return height;
    }

    _placeTitle(item) {
        if (item.__coords) return item.name;

        let address = item.address || {};
        let name = item.name
            || address.city
            || address.town
            || address.village
            || address.municipality
            || address.hamlet
            || address.county
            || address.state
            || address.country
            || (item.display_name ? String(item.display_name).split(",")[0] : "БЕЗ НАЗВАНИЯ");

        return String(name).toUpperCase();
    }

    _placeAddress(item) {
        let address = item.address || {};
        let parts = [];

        if (address.road) {
            let road = address.road;
            if (address.house_number) road += ", " + address.house_number;
            parts.push(road);
        }
        if (address.postcode) parts.push(address.postcode);
        if (address.city || address.town || address.village) parts.push(address.city || address.town || address.village);
        if (address.state) parts.push(address.state);
        if (address.country) parts.push(address.country);

        if (parts.length === 0) return item.display_name || "—";
        return parts.join(", ");
    }

    _showSummary(item, lat, lon, title) {
        let country = (item.address && item.address.country) ? String(item.address.country).toUpperCase() : "—";
        let address = this._placeAddress(item);

        let date = "";
        if (item.time) {
            try {
                date = new Date(item.time).toLocaleString("ru-RU");
            } catch (e) {
                date = "";
            }
        }

        let extra = "";
        if (item.type === "earthquake") {
            extra = `<p><b>МАГНИТУДА:</b> ${this._escape(String(item.magnitude))} · <b>ГЛУБИНА:</b> ${this._escape(String(Math.round(item.depth)))} КМ</p>`;
            if (item.place) {
                extra += `<p><b>МЕСТО:</b> ${this._escape(item.place)}</p>`;
            }
        }

        this.el.summary.innerHTML = `<button type="button" id="mod_globe_summaryclose" title="Закрыть">✕</button>
            <h2>${this._escape(title)}</h2>
            <span>LAT ${lat.toFixed(5)}°</span>
            <span>LON ${lon.toFixed(5)}°</span>
            <p><b>СТРАНА:</b> ${this._escape(country)}</p>
            <p><b>АДРЕС:</b> ${this._escape(address)}</p>
            ${extra}
            ${date ? `<p><b>ВРЕМЯ:</b> ${this._escape(date)}</p>` : ""}`;
        this.el.summary.classList.add("visible");
    }

    _closeSummary() {
        this.el.summary.classList.remove("visible");
        this.el.summary.innerHTML = "";
    }

    _placeSearchMarker(lat, lon, title) {
        const Cesium = this.Cesium;

        if (this._searchMarker) {
            this.viewer.entities.remove(this._searchMarker);
            this._searchMarker = null;
        }

        this._searchMarker = this.viewer.entities.add({
            position: Cesium.Cartesian3.fromDegrees(lon, lat, 0),
            point: {
                pixelSize: new Cesium.CallbackProperty(() => 9 + Math.sin(performance.now() / 280) * 2.5, false),
                color: this.themeColor.clone().withAlpha(0.95),
                outlineColor: this.themeColor.clone().withAlpha(0.35),
                outlineWidth: 6,
                disableDepthTestDistance: Number.POSITIVE_INFINITY
            },
            label: {
                text: String(title).slice(0, 42),
                font: "12px monospace",
                style: Cesium.LabelStyle.FILL_AND_OUTLINE,
                fillColor: this.themeColor.clone(),
                outlineColor: this.backgroundColor.clone().withAlpha(0.9),
                outlineWidth: 3,
                showBackground: true,
                backgroundColor: this.backgroundColor.clone().withAlpha(0.6),
                backgroundPadding: new Cesium.Cartesian2(6, 4),
                pixelOffset: new Cesium.Cartesian2(0, -24),
                horizontalOrigin: Cesium.HorizontalOrigin.CENTER,
                verticalOrigin: Cesium.VerticalOrigin.BOTTOM,
                disableDepthTestDistance: Number.POSITIVE_INFINITY,
                distanceDisplayCondition: new Cesium.DistanceDisplayCondition(0, 8000000)
            }
        });
    }

    _flyTo(lat, lon, height, opts) {
        if (!this.viewer) return;

        const Cesium = this.Cesium;
        opts = opts || {};
        this._userNavigated = true;

        let pitch = (typeof opts.pitch === "number") ? opts.pitch : -70;
        let duration = opts.duration || 2.6;

        this.viewer.camera.flyTo({
            destination: Cesium.Cartesian3.fromDegrees(lon, lat, height),
            orientation: {
                heading: 0,
                pitch: Cesium.Math.toRadians(pitch),
                roll: 0
            },
            duration,
            easingFunction: Cesium.EasingFunction.QUADRATIC_IN_OUT
        });

        this._toast(`ПЕРЕЛЁТ: ${lat.toFixed(4)}°, ${lon.toFixed(4)}° · ВЫСОТА ${this._formatAltitude(height)}`);
    }

    _parseCoordinates(text) {
        if (!text) return null;
        let match = String(text).trim().match(/^(-?\d{1,3}(?:[.,]\d+)?)\s*[,;\s]\s*(-?\d{1,3}(?:[.,]\d+)?)$/);
        if (!match) return null;

        let lat = parseFloat(match[1].replace(",", "."));
        let lon = parseFloat(match[2].replace(",", "."));
        if (!isFinite(lat) || !isFinite(lon)) return null;
        if (Math.abs(lat) > 90 || Math.abs(lon) > 180) return null;

        return { lat, lon };
    }

    /* ============================================================
     * Picking: click markers for details
     * ============================================================ */

    _initPicking() {
        const Cesium = this.Cesium;

        try {
            this.pickHandler = new Cesium.ScreenSpaceEventHandler(this.viewer.scene.canvas);
            this.pickHandler.setInputAction(e => {
                let picked = this.viewer.scene.pick(e.position);
                if (!picked) return;

                let id = picked.id || (picked.primitive && picked.primitive.id);
                if (!id || typeof id !== "object") return;

                if (id.type === "earthquake") {
                    this._showSummary(id, Number(id.lat), Number(id.lon), `ЗЕМЛЕТРЯСЕНИЕ M${id.magnitude}`);
                    if (window.audioManager) window.audioManager.info.play();
                } else if (id.type === "aircraft") {
                    this.el.summary.innerHTML = `<button type="button" id="mod_globe_summaryclose" title="Закрыть">✕</button>
                        <h2>ВОЗДУШНОЕ СУДНО ${this._escape(id.callsign || id.icao)}</h2>
                        <p><b>ICAO:</b> ${this._escape(id.icao)}</p>
                        <p><b>СТРАНА:</b> ${this._escape(id.country)}</p>
                        <p><b>ВЫСОТА:</b> ${this._escape(String(id.altitude))} М · <b>СКОРОСТЬ:</b> ${this._escape(String(id.velocity))} КМ/Ч</p>
                        <p><b>КУРС:</b> ${this._escape(String(id.track))}°</p>`;
                    this.el.summary.classList.add("visible");
                }
            }, Cesium.ScreenSpaceEventType.LEFT_CLICK);
        } catch (e) {
            console.warn(e);
        }
    }

    /* ============================================================
     * HTTP helpers (Node.js HTTPS, avoids CORS restrictions)
     * ============================================================ */

    _httpRequest(url, options) {
        options = options || {};
        return new Promise((resolve, reject) => {
            let https = require("https");
            let http = require("http");
            let URLObj = require("url").URL;
            let parsed;

            try {
                parsed = new URLObj(url);
            } catch (e) {
                reject(e);
                return;
            }

            let lib = parsed.protocol === "http:" ? http : https;
            let redirects = options._redirects || 0;

            let request = lib.request({
                protocol: parsed.protocol,
                hostname: parsed.hostname,
                port: parsed.port || (parsed.protocol === "http:" ? 80 : 443),
                path: parsed.pathname + parsed.search,
                method: options.method || "GET",
                headers: Object.assign({
                    "User-Agent": "LEGION-UI-worldmap/2.2.8 (+https://github.com/GitSquared/edex-ui)",
                    "Accept": "application/json, text/plain, image/png, */*"
                }, options.headers || {})
            }, response => {
                if (response.statusCode >= 300 && response.statusCode < 400 && response.headers.location && redirects < 5) {
                    let next;
                    try {
                        next = new URLObj(response.headers.location, url).toString();
                    } catch (e) {
                        reject(e);
                        return;
                    }
                    response.resume();
                    this._httpRequest(next, Object.assign({}, options, { _redirects: redirects + 1 })).then(resolve, reject);
                    return;
                }

                let chunks = [];
                response.on("data", chunk => chunks.push(chunk));
                response.on("end", () => {
                    resolve({
                        status: response.statusCode,
                        headers: response.headers,
                        body: Buffer.concat(chunks)
                    });
                });
            });

            request.setTimeout(options.timeout || 20000, () => {
                request.destroy(new Error("TIMEOUT"));
            });

            request.on("error", reject);

            if (options.body) request.write(options.body);
            request.end();
        });
    }

    _httpGetBuffer(url, timeout, headers) {
        return this._httpRequest(url, { timeout: timeout || 20000, headers }).then(response => {
            if (response.status < 200 || response.status >= 300) {
                let error = new Error("HTTP " + response.status);
                error.status = response.status;
                throw error;
            }
            return response.body;
        });
    }

    _httpGetJson(url, timeout, headers) {
        return this._httpGetBuffer(url, timeout, headers).then(body => {
            try {
                return JSON.parse(body.toString("utf8"));
            } catch (e) {
                throw new Error("Некорректный JSON-ответ от сервера");
            }
        });
    }

    _httpJsonPost(url, body, timeout) {
        return this._httpRequest(url, {
            method: "POST",
            timeout: timeout || 30000,
            headers: {
                "Content-Type": "application/x-www-form-urlencoded",
                "Content-Length": Buffer.byteLength(body)
            },
            body
        }).then(response => {
            if (response.status < 200 || response.status >= 300) {
                let error = new Error("HTTP " + response.status);
                error.status = response.status;
                throw error;
            }
            return JSON.parse(response.body.toString("utf8"));
        });
    }

    /* ============================================================
     * Threat arcs (LEGION-UI analyzer / OSINT)
     * ============================================================ */

    showThreatArc(lat, lon, meta) {
        if (!this.viewer || !this.Cesium) return false;
        lat = Number(lat);
        lon = Number(lon);
        if (!isFinite(lat) || !isFinite(lon) || Math.abs(lat) > 90 || Math.abs(lon) > 180) return false;
        const Cesium = this.Cesium;
        const info = meta || {};
        const danger = Cesium.Color.fromCssColorString("#ff2a5f");
        const label = String(info.label || info.ip || "УГРОЗА").slice(0, 64);

        const point = this.viewer.entities.add({
            position: Cesium.Cartesian3.fromDegrees(lon, lat, 0),
            point: {
                pixelSize: 10,
                color: danger.withAlpha(0.95),
                outlineColor: danger.withAlpha(0.35),
                outlineWidth: 8,
                disableDepthTestDistance: Number.POSITIVE_INFINITY
            },
            label: {
                text: "УГРОЗА · " + label + (info.country ? " · " + info.country : ""),
                font: "12px monospace",
                style: Cesium.LabelStyle.FILL,
                fillColor: danger,
                outlineColor: this.backgroundColor.clone().withAlpha(0.9),
                outlineWidth: 3,
                showBackground: true,
                backgroundColor: this.backgroundColor.clone().withAlpha(0.6),
                backgroundPadding: new Cesium.Cartesian2(6, 4),
                pixelOffset: new Cesium.Cartesian2(0, -26),
                horizontalOrigin: Cesium.HorizontalOrigin.CENTER,
                verticalOrigin: Cesium.VerticalOrigin.BOTTOM,
                disableDepthTestDistance: Number.POSITIVE_INFINITY,
                distanceDisplayCondition: new Cesium.DistanceDisplayCondition(0, 18000000)
            }
        });
        this.threatEntities.push(point);

        const origin = this.lastgeo;
        const hasOrigin = origin && isFinite(Number(origin.latitude)) && isFinite(Number(origin.longitude));
        if (hasOrigin) {
            const lat0 = Number(origin.latitude);
            const lon0 = Number(origin.longitude);
            const distance = Cesium.Cartesian3.distance(
                Cesium.Cartesian3.fromDegrees(lon0, lat0, 0),
                Cesium.Cartesian3.fromDegrees(lon, lat, 0)
            );
            if (distance > 2000) {
                const steps = 64;
                const positions = [];
                for (let i = 0; i <= steps; i++) {
                    const t = i / steps;
                    const ilat = lat0 + (lat - lat0) * t;
                    let ilon = lon0 + (lon - lon0) * t;
                    if (Math.abs(lon - lon0) > 180) {
                        ilon = lon0 + ((((lon - lon0) % 360) + 540) % 360 - 180) * t;
                    }
                    const altitude = Math.sin(Math.PI * t) * Math.min(2600000, distance * 0.35);
                    positions.push(Cesium.Cartesian3.fromDegrees(ilon, ilat, altitude));
                }
                const arc = this.viewer.entities.add({
                    polyline: {
                        positions,
                        width: 2.4,
                        arcType: Cesium.ArcType.NONE,
                        material: new Cesium.PolylineGlowMaterialProperty({
                            glowPower: 0.22,
                            taperPower: 0.7,
                            color: danger.withAlpha(0.9)
                        })
                    }
                });
                this.threatEntities.push(arc);
            }
        }

        while (this.threatEntities.length > 12) {
            const old = this.threatEntities.shift();
            try { this.viewer.entities.remove(old); } catch (e) {}
        }
        setTimeout(() => {
            try {
                this.threatEntities = this.threatEntities.filter(e => e !== point);
                this.viewer.entities.remove(point);
            } catch (e) {}
        }, 90000);

        try {
            this._flyTo(lat, lon, 2400000, { pitch: -55, duration: 2.4 });
        } catch (e) {}
        return true;
    }

    clearThreats() {
        if (!this.viewer) return;
        this.threatEntities.forEach(e => {
            try { this.viewer.entities.remove(e); } catch (err) {}
        });
        this.threatEntities = [];
    }

    /* ============================================================
     * Public compat helpers
     * ============================================================ */

    addRandomConnectedMarkers() {
        // Kept for API compatibility — random markers are no longer used.
    }

    removeMarkers() {
        if (this._searchMarker && this.viewer) {
            this.viewer.entities.remove(this._searchMarker);
            this._searchMarker = null;
        }
    }

    removePins() {
        if (this.connCollection) this.connCollection.removeAll();
        this.conns.clear();
    }

    getRandomInRange(from, to, fixed) {
        return (Math.random() * (to - from) + from).toFixed(fixed) * 1;
    }
}

module.exports = {
    LocationGlobe
};
