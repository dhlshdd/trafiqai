/**
 * globe.js — Cloudflare "Region: Earth" Style High-Density Halftone 3D Globe
 * Matches trafiQ Ai Palette: Cyan (#00E5FF) -> Electric Blue (#2563EB) -> Violet (#C026D3)
 * Shifts dynamically to Crimson/Rose (#FF4D6D) on THREAT condition.
 */
/* Ported from Django static/dashboard/js/globe.js as an ES module */

    /* Accurate simplified continent polygons [lat, lon] for uniform halftone dot-matrix continents */
    var CONTINENTS = [
        /* North America & Central America */
        [[70,-162],[71,-155],[69,-135],[68,-120],[63,-93],[59,-94],[52,-79],[60,-76],[62,-65],[53,-56],[47,-53],[45,-66],[41,-70],[35,-75],[25,-80],[30,-84],[29,-90],[26,-97],[21,-97],[21,-87],[15,-84],[9,-79],[8,-82],[14,-92],[18,-103],[24,-108],[31,-114],[32,-117],[38,-123],[48,-125],[58,-136],[60,-148],[56,-160],[63,-165]],
        /* Greenland */
        [[78,-68],[82,-34],[77,-18],[70,-22],[60,-44],[66,-53],[74,-57]],
        /* South America */
        [[11,-74],[10,-62],[6,-53],[0,-50],[-5,-35],[-13,-38],[-23,-42],[-34,-53],[-41,-64],[-54,-68],[-53,-74],[-42,-74],[-30,-71],[-18,-70],[-12,-77],[-5,-81],[4,-77],[8,-77]],
        /* Europe */
        [[36,-9],[43,-9],[43,-2],[48,-5],[51,2],[54,8],[57,8],[59,5],[63,8],[70,20],[70,30],[65,42],[56,40],[47,39],[45,29],[41,29],[38,24],[40,18],[44,12],[40,16],[38,15],[43,6],[41,2],[37,-2]],
        /* UK & Ireland */
        [[50,-5],[58,-6],[58,-2],[51,1]],
        /* Africa */
        [[35,-6],[37,10],[32,15],[31,32],[22,37],[12,44],[11,51],[2,45],[-5,39],[-15,40],[-26,33],[-34,25],[-34,18],[-22,14],[-12,13],[-4,12],[4,9],[5,1],[5,-8],[14,-17],[21,-17],[28,-13]],
        /* Madagascar */
        [[-12,49],[-18,50],[-25,47],[-24,44],[-16,45]],
        /* Asia (Middle East, India, Russia, East & SE Asia) */
        [[31,34],[36,36],[41,29],[42,41],[47,45],[55,48],[66,55],[71,72],[74,105],[71,140],[66,170],[60,165],[54,140],[42,132],[38,128],[35,126],[39,122],[32,121],[23,116],[20,106],[12,109],[9,105],[13,101],[2,103],[8,98],[16,96],[22,91],[20,86],[9,78],[8,77],[20,72],[24,67],[25,57],[22,59],[13,45],[18,41],[28,35]],
        /* Japan */
        [[31,130],[35,136],[40,141],[44,144],[41,140],[35,132]],
        /* Indonesia / Philippines */
        [[-6,105],[-8,114],[-7,120],[-1,117],[4,117],[1,109],[-3,102]],
        [[8,122],[18,122],[18,120],[9,126]],
        /* Australia & New Zealand */
        [[-12,131],[-12,136],[-16,136],[-12,142],[-20,149],[-28,153],[-37,150],[-38,144],[-35,137],[-32,126],[-34,115],[-22,114],[-15,124]],
        [[-35,174],[-46,168],[-44,172],[-37,178]],
    ];

    function pointInPoly(lat, lon, poly) {
        var inside = false;
        for (var i = 0, j = poly.length - 1; i < poly.length; j = i++) {
            var xi = poly[i][0], yi = poly[i][1];
            var xj = poly[j][0], yj = poly[j][1];
            var intersect = ((yi > lon) !== (yj > lon)) &&
                (lat < (xj - xi) * (lon - yi) / ((yj - yi) || 1e-9) + xi);
            if (intersect) inside = !inside;
        }
        return inside;
    }

    function buildUniformLandDots() {
        var dots = [];
        /* Uniform grid spacing (corrected by cos(lat) in longitude so dots are evenly spaced on sphere) */
        for (var lat = -58; lat <= 78; lat += 2.7) {
            var cosLat = Math.max(0.28, Math.cos((lat * Math.PI) / 180));
            var lonStep = 2.7 / cosLat;
            for (var lon = -178; lon <= 178; lon += lonStep) {
                for (var p = 0; p < CONTINENTS.length; p++) {
                    if (pointInPoly(lat, lon, CONTINENTS[p])) {
                        dots.push({ lat: lat, lon: lon });
                        break;
                    }
                }
            }
        }
        return dots;
    }

    var LAND_DOTS = buildUniformLandDots();

    var POPS = [
        { name: "San Francisco", lat: 37.77, lon: -122.41, kind: "user" },
        { name: "New York",      lat: 40.71, lon: -74.00,  kind: "shield" },
        { name: "Dallas",        lat: 32.77, lon: -96.79,  kind: "user" },
        { name: "São Paulo",     lat: -23.55, lon: -46.63, kind: "user" },
        { name: "London",        lat: 51.50, lon: -0.12,   kind: "shield" },
        { name: "Frankfurt",     lat: 50.11, lon: 8.68,    kind: "user" },
        { name: "Mumbai",        lat: 19.07, lon: 72.87,   kind: "shield" },
        { name: "Singapore",     lat: 1.35,  lon: 103.81,  kind: "user" },
        { name: "Tokyo",         lat: 35.67, lon: 139.65,  kind: "shield" },
        { name: "Sydney",        lat: -33.86, lon: 151.20, kind: "user" },
    ];

    function deg2rad(d) { return (d * Math.PI) / 180; }

    function latLonToVec(lat, lon, r) {
        var phi = deg2rad(90 - lat);
        var theta = deg2rad(lon + 180);
        return {
            x: -r * Math.sin(phi) * Math.cos(theta),
            y: r * Math.cos(phi),
            z: r * Math.sin(phi) * Math.sin(theta),
        };
    }

    function rotateVec(v, rotY, rotX) {
        var cosY = Math.cos(rotY), sinY = Math.sin(rotY);
        var x1 = v.x * cosY - v.z * sinY;
        var z1 = v.z * cosY + v.x * sinY;
        var cosX = Math.cos(rotX), sinX = Math.sin(rotX);
        var y2 = v.y * cosX - z1 * sinX;
        var z2 = z1 * cosX + v.y * sinX;
        return { x: x1, y: y2, z: z2 };
    }

    /* Interpolate along trafiQ Ai logo palette (Cyan -> Electric Blue -> Violet) or Threat Crimson */
    function dotColor(nx, alpha, isThreat) {
        if (isThreat) {
            var rT = Math.round(255);
            var gT = Math.round(77 + nx * 40);
            var bT = Math.round(109 + nx * 70);
            return "rgba(" + rT + "," + gT + "," + bT + "," + alpha.toFixed(2) + ")";
        }
        /* t in [0,1] from left cyan (#00E5FF) -> middle blue (#2563EB) -> right magenta/violet (#C026D3) */
        var t = Math.max(0, Math.min(1, nx));
        var r, g, b;
        if (t < 0.5) {
            var k = t * 2;
            r = Math.round(0 + (37 - 0) * k);
            g = Math.round(229 + (99 - 229) * k);
            b = Math.round(255 + (235 - 255) * k);
        } else {
            var k2 = (t - 0.5) * 2;
            r = Math.round(37 + (192 - 37) * k2);
            g = Math.round(99 + (38 - 99) * k2);
            b = Math.round(235 + (211 - 235) * k2);
        }
        return "rgba(" + r + "," + g + "," + b + "," + alpha.toFixed(2) + ")";
    }

    function EdgeGlobe(canvas, opts) {
        this.canvas = canvas;
        if (!canvas || !canvas.getContext) return;
        this.ctx = canvas.getContext("2d");
        this.opts = Object.assign({
            condition: "NORMAL",
            radiusScale: 0.43,
            centerYRatio: 0.52,
        }, opts || {});
        /* Start rotated cleanly toward Americas/Atlantic/Europe like Region: Earth */
        this.rotY = -0.35;
        this.rotX = 0.28;
        this.dragging = false;
        this.pointerId = null;
        this.lastX = 0;
        this.lastY = 0;
        this.arcs = [];
        this.pulses = [];
        this.threatArcs = opts?.threatArcs || [];
        this.raf = null;

        this._resize();
        this._bindEvents();
        this._seedArcs();
        this._loop();
    }

    EdgeGlobe.prototype.setCondition = function (cond, threatArcs) {
        var next = String(cond || "NORMAL").toUpperCase();
        if (this.opts.condition !== next) {
            this.opts.condition = next;
        }
        if (Array.isArray(threatArcs)) {
            this.threatArcs = threatArcs;
        }
    };

    EdgeGlobe.prototype._resize = function () {
        var dpr = Math.min(window.devicePixelRatio || 1, 2);
        var rect = this.canvas.getBoundingClientRect();
        var fallbackW = Number(this.canvas.getAttribute("width")) || 600;
        var fallbackH = Number(this.canvas.getAttribute("height")) || 500;
        this.W = rect.width > 40 ? rect.width : fallbackW;
        this.H = rect.height > 40 ? rect.height : fallbackH;
        this.canvas.width = Math.round(this.W * dpr);
        this.canvas.height = Math.round(this.H * dpr);
        this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        this.R = Math.min(this.W, this.H) * (this.opts.radiusScale || 0.44);
        this.cx = this.W / 2;
        this.cy = this.H * (this.opts.centerYRatio || 0.52);
    };

    EdgeGlobe.prototype._bindEvents = function () {
        var self = this;
        this.canvas.style.touchAction = "none";
        this.canvas.style.userSelect = "none";
        this.canvas.style.webkitUserSelect = "none";

        this._onResize = function () { self._resize(); };

        this._startDrag = function (x, y, pointerId) {
            self.dragging = true;
            self.pointerId = pointerId != null ? pointerId : null;
            self.lastX = x;
            self.lastY = y;
        };
        this._moveDrag = function (x, y) {
            if (!self.dragging) return;
            var dx = x - self.lastX;
            var dy = y - self.lastY;
            self.rotY += dx * 0.0075;
            self.rotX = Math.max(-0.85, Math.min(0.85, self.rotX + dy * 0.006));
            self.lastX = x;
            self.lastY = y;
        };
        this._endDrag = function () {
            self.dragging = false;
            self.pointerId = null;
        };

        this._onDown = function (e) {
            if (e.pointerType === "mouse" && e.button !== 0) return;
            self._startDrag(e.clientX, e.clientY, e.pointerId);
            if (self.canvas.setPointerCapture && e.pointerId != null) {
                try { self.canvas.setPointerCapture(e.pointerId); } catch (err) {}
            }
        };
        this._onMove = function (e) {
            if (!self.dragging) return;
            if (self.pointerId != null && e.pointerId != null && e.pointerId !== self.pointerId) return;
            self._moveDrag(e.clientX, e.clientY);
        };
        this._onUp = function (e) {
            if (self.canvas.releasePointerCapture && e && e.pointerId != null) {
                try { self.canvas.releasePointerCapture(e.pointerId); } catch (err) {}
            }
            self._endDrag();
        };

        /* Touch fallback for mobile browsers/WebViews where pointer events are throttled */
        this._onTouchStart = function (e) {
            if (!e.touches || !e.touches.length) return;
            if (e.cancelable) e.preventDefault();
            self._startDrag(e.touches[0].clientX, e.touches[0].clientY, null);
        };
        this._onTouchMove = function (e) {
            if (!self.dragging || !e.touches || !e.touches.length) return;
            if (e.cancelable) e.preventDefault();
            self._moveDrag(e.touches[0].clientX, e.touches[0].clientY);
        };
        this._onTouchEnd = function () {
            self._endDrag();
        };

        var usePointer = typeof window !== "undefined" && "PointerEvent" in window;

        window.addEventListener("resize", this._onResize);
        window.addEventListener("blur", this._endDrag);
        if (usePointer) {
            this.canvas.addEventListener("pointerdown", this._onDown);
            window.addEventListener("pointermove", this._onMove);
            window.addEventListener("pointerup", this._onUp);
            window.addEventListener("pointercancel", this._endDrag);
        } else {
            this.canvas.addEventListener("touchstart", this._onTouchStart, { passive: false });
            this.canvas.addEventListener("touchmove", this._onTouchMove, { passive: false });
            this.canvas.addEventListener("touchend", this._onTouchEnd);
            this.canvas.addEventListener("touchcancel", this._onTouchEnd);
        }
    };

    EdgeGlobe.prototype.destroy = function () {
        this._destroyed = true;
        cancelAnimationFrame(this.raf);
        window.removeEventListener("resize", this._onResize);
        window.removeEventListener("blur", this._endDrag);
        this.canvas.removeEventListener("pointerdown", this._onDown);
        window.removeEventListener("pointermove", this._onMove);
        window.removeEventListener("pointerup", this._onUp);
        window.removeEventListener("pointercancel", this._endDrag);
        this.canvas.removeEventListener("touchstart", this._onTouchStart);
        this.canvas.removeEventListener("touchmove", this._onTouchMove);
        this.canvas.removeEventListener("touchend", this._onTouchEnd);
        this.canvas.removeEventListener("touchcancel", this._onTouchEnd);
    };

    EdgeGlobe.prototype._spawnArc = function () {
        var isThreat = this.opts.condition === "THREAT";
        var shields = POPS.filter(function (p) { return p.kind === "shield"; });
        var a, b;
        if (isThreat && this.threatArcs && this.threatArcs.length > 0 && Math.random() < 0.8) {
            var src = this.threatArcs[Math.floor(Math.random() * this.threatArcs.length)];
            a = { name: src.country || "Origin", lat: Number(src.lat) || 40, lon: Number(src.lon) || -74 };
            b = shields[Math.floor(Math.random() * shields.length)] || POPS[0];
        } else {
            a = POPS[Math.floor(Math.random() * POPS.length)];
            b = POPS[Math.floor(Math.random() * POPS.length)];
            if (a === b) b = POPS[(POPS.indexOf(a) + 3) % POPS.length];
        }
        this.arcs.push({
            from: a,
            to: b,
            progress: 0,
            speed: isThreat ? 0.02 + Math.random() * 0.015 : 0.009 + Math.random() * 0.008,
            threat: isThreat && Math.random() < 0.85,
        });
    };

    EdgeGlobe.prototype._seedArcs = function () {
        for (var i = 0; i < 6; i++) {
            this._spawnArc();
            this.arcs[i].progress = Math.random();
        }
    };

    EdgeGlobe.prototype._project = function (lat, lon, radiusScale) {
        var v = latLonToVec(lat, lon, this.R * (radiusScale || 1));
        var rv = rotateVec(v, this.rotY, this.rotX);
        return {
            x: this.cx + rv.x,
            y: this.cy - rv.y,
            z: rv.z,
            visible: rv.z > -this.R * 0.1,
        };
    };

    EdgeGlobe.prototype._loop = function () {
        var self = this;
        var lastTime = performance.now();
        function tick(now) {
            if (self._destroyed) return;
            self.raf = requestAnimationFrame(tick);
            var dt = Math.min(3, Math.max(0.25, (now - lastTime) / 16.67));
            lastTime = now;
            var rect = self.canvas.getBoundingClientRect();
            if (rect.width > 40 && (Math.abs(rect.width - self.W) > 6 || Math.abs(rect.height - self.H) > 6)) {
                self._resize();
            }
            if (!self.dragging) {
                self.rotY += (self.opts.condition === "THREAT" ? 0.0055 : 0.003) * dt;
            }
            var targetArcs = self.opts.condition === "THREAT" ? 10 : 6;
            if (self.arcs.length < targetArcs && Math.random() < 0.08 * dt) {
                self._spawnArc();
            }
            self._draw();
        }
        self.raf = requestAnimationFrame(tick);
    };

    EdgeGlobe.prototype._draw = function () {
        var ctx = this.ctx;
        var W = this.W, H = this.H, R = this.R, cx = this.cx, cy = this.cy;
        if (!W || !H || !R) return;

        ctx.clearRect(0, 0, W, H);
        var cond = this.opts.condition;
        var isThreat = cond === "THREAT";

        /* Subtle outer glow matching logo Cyan/Blue/Violet or Threat Crimson */
        var halo = ctx.createRadialGradient(cx, cy, R * 0.78, cx, cy, R * 1.24);
        halo.addColorStop(0, "rgba(8, 13, 26, 0.0)");
        halo.addColorStop(0.75, isThreat ? "rgba(255, 77, 109, 0.18)" : "rgba(37, 99, 235, 0.18)");
        halo.addColorStop(1, "rgba(8, 13, 26, 0)");
        ctx.fillStyle = halo;
        ctx.beginPath();
        ctx.arc(cx, cy, R * 1.24, 0, Math.PI * 2);
        ctx.fill();

        /* Dark architectural globe body */
        var sphereGrad = ctx.createRadialGradient(cx - R * 0.25, cy - R * 0.28, R * 0.1, cx, cy, R);
        sphereGrad.addColorStop(0, "#121c33");
        sphereGrad.addColorStop(0.65, "#0a101f");
        sphereGrad.addColorStop(1, "#060912");
        ctx.fillStyle = sphereGrad;
        ctx.beginPath();
        ctx.arc(cx, cy, R, 0, Math.PI * 2);
        ctx.fill();

        /* Crisp rim */
        var rimGrad = ctx.createLinearGradient(cx - R, cy, cx + R, cy);
        if (isThreat) {
            rimGrad.addColorStop(0, "rgba(255, 77, 109, 0.55)");
            rimGrad.addColorStop(1, "rgba(244, 63, 94, 0.45)");
        } else {
            rimGrad.addColorStop(0, "rgba(0, 229, 255, 0.42)");
            rimGrad.addColorStop(0.5, "rgba(37, 99, 235, 0.35)");
            rimGrad.addColorStop(1, "rgba(192, 38, 211, 0.42)");
        }
        ctx.strokeStyle = rimGrad;
        ctx.lineWidth = 1.25;
        ctx.beginPath();
        ctx.arc(cx, cy, R, 0, Math.PI * 2);
        ctx.stroke();

        /* Fine architectural graticule grid (like Cloudflare Region: Earth) */
        ctx.strokeStyle = "rgba(148, 163, 184, 0.08)";
        ctx.lineWidth = 0.8;
        for (var lat = -60; lat <= 60; lat += 20) {
            ctx.beginPath();
            var started = false;
            for (var lon = -180; lon <= 180; lon += 8) {
                var p = this._project(lat, lon, 1.0);
                if (p.z > 0) {
                    if (!started) { ctx.moveTo(p.x, p.y); started = true; }
                    else ctx.lineTo(p.x, p.y);
                } else {
                    started = false;
                }
            }
            ctx.stroke();
        }
        for (var mLon = -180; mLon < 180; mLon += 20) {
            ctx.beginPath();
            var mStarted = false;
            for (var mLat = -84; mLat <= 84; mLat += 6) {
                var mp = this._project(mLat, mLon, 1.0);
                if (mp.z > 0) {
                    if (!mStarted) { ctx.moveTo(mp.x, mp.y); mStarted = true; }
                    else ctx.lineTo(mp.x, mp.y);
                } else {
                    mStarted = false;
                }
            }
            ctx.stroke();
        }

        /* High-density halftone geographic continent dots */
        var dotR = Math.max(1.05, R * 0.0056);
        for (var d = 0; d < LAND_DOTS.length; d++) {
            var dp = this._project(LAND_DOTS[d].lat, LAND_DOTS[d].lon, 1.0);
            if (dp.z > 0) {
                var depth = dp.z / R;
                var nx = (dp.x - (cx - R)) / (2 * R);
                var alpha = 0.16 + depth * 0.72;
                ctx.fillStyle = dotColor(nx, alpha, isThreat);
                ctx.beginPath();
                ctx.arc(dp.x, dp.y, dotR, 0, Math.PI * 2);
                ctx.fill();
            }
        }

        /* Curved edge routing & threat arcs */
        for (var a = this.arcs.length - 1; a >= 0; a--) {
            var arc = this.arcs[a];
            arc.progress += arc.speed;
            if (arc.progress >= 1.15) {
                var endPt = this._project(arc.to.lat, arc.to.lon, 1.0);
                if (endPt.z > 0) {
                    this.pulses.push({ x: endPt.x, y: endPt.y, r: 3, alpha: 0.9, threat: arc.threat });
                }
                this.arcs.splice(a, 1);
                continue;
            }

            var p1 = this._project(arc.from.lat, arc.from.lon, 1.0);
            var p2 = this._project(arc.to.lat, arc.to.lon, 1.0);
            if (!p1.visible && !p2.visible) continue;

            var midLat = (arc.from.lat + arc.to.lat) / 2;
            var midLon = (arc.from.lon + arc.to.lon) / 2;
            var mid = this._project(midLat, midLon, 1.24);

            var arcStroke = arc.threat
                ? "rgba(255, 77, 109, 0.55)"
                : (cond === "NORMAL" ? "rgba(0, 229, 255, 0.52)" : "rgba(56, 189, 248, 0.45)");
            var tracerCol = arc.threat ? "#ff4d6d" : (cond === "NORMAL" ? "#2ee59d" : "#00e5ff");

            ctx.save();
            ctx.strokeStyle = arcStroke;
            ctx.lineWidth = arc.threat ? 1.7 : 1.25;
            ctx.beginPath();
            ctx.moveTo(p1.x, p1.y);
            ctx.quadraticCurveTo(mid.x, mid.y, p2.x, p2.y);
            ctx.stroke();

            var t = Math.min(1, Math.max(0, arc.progress));
            var bx = (1 - t) * (1 - t) * p1.x + 2 * (1 - t) * t * mid.x + t * t * p2.x;
            var by = (1 - t) * (1 - t) * p1.y + 2 * (1 - t) * t * mid.y + t * t * p2.y;
            ctx.fillStyle = tracerCol;
            ctx.shadowColor = tracerCol;
            ctx.shadowBlur = 10;
            ctx.beginPath();
            ctx.arc(bx, by, arc.threat ? 3.2 : 2.6, 0, Math.PI * 2);
            ctx.fill();
            ctx.restore();
        }

        /* Cloudflare-style circular PoP & Shield node rings on visible face */
        for (var n = 0; n < POPS.length; n++) {
            var pop = POPS[n];
            var np = this._project(pop.lat, pop.lon, 1.0);
            if (np.z > R * 0.18) {
                var nxNode = (np.x - (cx - R)) / (2 * R);
                var nodeCol = isThreat ? "#ff4d6d" : (nxNode > 0.55 ? "#c026d3" : "#00e5ff");
                if (pop.kind === "shield") {
                    /* Solid glowing edge shield badge */
                    ctx.save();
                    ctx.fillStyle = nodeCol;
                    ctx.shadowColor = nodeCol;
                    ctx.shadowBlur = 12;
                    ctx.beginPath();
                    ctx.arc(np.x, np.y, Math.max(6, R * 0.042), 0, Math.PI * 2);
                    ctx.fill();
                    ctx.strokeStyle = "rgba(255,255,255,0.85)";
                    ctx.lineWidth = 1.4;
                    ctx.beginPath();
                    ctx.arc(np.x, np.y, Math.max(3, R * 0.022), 0, Math.PI * 2);
                    ctx.stroke();
                    ctx.restore();
                } else {
                    /* Outlined node ring */
                    ctx.save();
                    ctx.fillStyle = "rgba(8, 13, 26, 0.85)";
                    ctx.strokeStyle = nodeCol;
                    ctx.lineWidth = 1.3;
                    ctx.beginPath();
                    ctx.arc(np.x, np.y, Math.max(4.5, R * 0.032), 0, Math.PI * 2);
                    ctx.fill();
                    ctx.stroke();
                    ctx.fillStyle = nodeCol;
                    ctx.beginPath();
                    ctx.arc(np.x, np.y, 1.8, 0, Math.PI * 2);
                    ctx.fill();
                    ctx.restore();
                }
            }
        }

        /* Impact pulses */
        for (var pIdx = this.pulses.length - 1; pIdx >= 0; pIdx--) {
            var pulse = this.pulses[pIdx];
            pulse.r += 0.65;
            pulse.alpha -= 0.03;
            if (pulse.alpha <= 0) {
                this.pulses.splice(pIdx, 1);
                continue;
            }
            ctx.strokeStyle = pulse.threat
                ? "rgba(255, 77, 109, " + pulse.alpha.toFixed(2) + ")"
                : "rgba(0, 229, 255, " + pulse.alpha.toFixed(2) + ")";
            ctx.lineWidth = 1.4;
            ctx.beginPath();
            ctx.arc(pulse.x, pulse.y, pulse.r, 0, Math.PI * 2);
            ctx.stroke();
        }
    };
export default EdgeGlobe;
