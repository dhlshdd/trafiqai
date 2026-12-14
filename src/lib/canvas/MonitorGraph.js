/**
 * monitor.js — Condition-aware running animated telemetry graph engine
 * - STANDBY: muted calm flatline / idle trace when no active websites exist
 * - NORMAL:  smooth living green waveform when active websites are healthy
 * - THREAT:  crimson/orange high-energy spikes & warning glow when threats occur
 */
/* Ported from Django static/dashboard/js/monitor.js as an ES module */

    var TOKENS = {
        gridLine: "rgba(148, 163, 184, 0.12)",
        normal:   "#2ee59d",
        normal0:  "rgba(46, 229, 157, 0.34)",
        normal1:  "rgba(46, 229, 157, 0.0)",
        threat:   "#ff4d6d",
        threat0:  "rgba(255, 77, 109, 0.42)",
        threat1:  "rgba(243, 128, 32, 0.02)",
        standby:  "#38bdf8",
        standby0: "rgba(56, 189, 248, 0.24)",
        standby1: "rgba(192, 38, 211, 0.0)",
        label:    "rgba(148, 163, 184, 0.85)",
    };

    function MonitorGraph(canvas, opts) {
        if (!canvas || !canvas.getContext) return;
        this.canvas = canvas;
        this.ctx = canvas.getContext("2d");
        this.opts = Object.assign({
            label: "LIVE EDGE TELEMETRY",
            pollUrl: null,
            pollInterval: 3500,
            bufferLen: 72,
            fps: 36,
            yLabel: "req/s",
            condition: "STANDBY", /* NORMAL | THREAT | STANDBY */
            mode: "traffic",      /* traffic | threat */
            onPollData: null,
        }, opts || {});

        this.buf = [];
        this.threatBuf = [];
        this.phase = Math.random() * 6;
        this.raf = null;
        this.poller = null;
        this.baseValue = 0;
        this.threatValue = 0;
        this.condition = String(this.opts.condition || "STANDBY").toUpperCase();
        this.alertPulse = 0;

        this._init();
    }

    MonitorGraph.prototype._init = function () {
        var self = this;
        var initVal = this.condition === "NORMAL" ? 1.8 : 0.3;
        for (var i = 0; i < this.opts.bufferLen; i++) {
            this.buf.push(initVal + Math.sin(i * 0.25) * 0.35);
            this.threatBuf.push(this.condition === "THREAT");
        }
        this._resize();
        this._onResize = function () { self._resize(); };
        window.addEventListener("resize", this._onResize);
        this._startDraw();
        if (this.opts.pollUrl) this._startPoll();
    };

    MonitorGraph.prototype._resize = function () {
        var dpr = window.devicePixelRatio || 1;
        var rect = this.canvas.getBoundingClientRect();
        this.W = Math.max(rect.width || 300, 120);
        this.H = Math.max(rect.height || 200, 120);
        this.canvas.width = this.W * dpr;
        this.canvas.height = this.H * dpr;
        this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };

    MonitorGraph.prototype.setCondition = function (cond, baseValue, threatValue) {
        this.condition = String(cond || "STANDBY").toUpperCase();
        if (typeof baseValue === "number" && isFinite(baseValue)) {
            this.baseValue = Math.max(0, baseValue);
        }
        if (typeof threatValue === "number" && isFinite(threatValue)) {
            this.threatValue = Math.max(0, threatValue);
        }
    };

    MonitorGraph.prototype._startPoll = function () {
        var self = this;
        self._poll();
        self.poller = setInterval(function () { self._poll(); }, self.opts.pollInterval);
    };

    MonitorGraph.prototype._poll = function () {
        var self = this;
        fetch(this.opts.pollUrl, { credentials: "same-origin" })
            .then(function (r) { return r.json(); })
            .then(function (data) {
                if (data.error) return;
                self._onData(data);
                if (typeof self.opts.onPollData === "function") {
                    self.opts.onPollData(data, self);
                }
            })
            .catch(function () {});
    };

    MonitorGraph.prototype._onData = function (data) {
        var cond = data.threat_condition || (
            Number(data.recent_threats || data.threats_1m || 0) > 0 || data.under_attack_mode
                ? "THREAT"
                : ((data.monitoring_active || Number(data.active_websites || 0) > 0) ? "NORMAL" : "STANDBY")
        );
        var val = this.opts.mode === "threat"
            ? Number(data.recent_threats || data.threats_1m || data.threats || 0)
            : Number(data.requests_per_second || data.traffic_rate || data.requests_1m || data.requests || 0);
        this.setCondition(cond, val, Number(data.recent_threats || data.threats_1m || 0));
    };

    MonitorGraph.prototype.push = function (val, isThreat) {
        this.buf.push(val);
        this.threatBuf.push(!!isThreat);
        if (this.buf.length > this.opts.bufferLen) {
            this.buf.shift();
            this.threatBuf.shift();
        }
    };

    MonitorGraph.prototype._startDraw = function () {
        var self = this;
        var last = 0;
        var interval = 1000 / self.opts.fps;
        var pushTimer = 0;

        function frame(ts) {
            if (self._destroyed) return;
            self.raf = requestAnimationFrame(frame);
            var dt = ts - last;
            if (dt < interval) return;
            last = ts - (dt % interval);
            pushTimer += dt;

            if (pushTimer >= 160) {
                pushTimer = 0;
                self.phase += self.condition === "THREAT" ? 0.42 : 0.22;

                var val = 0;
                var isThreat = self.condition === "THREAT";

                if (self.condition === "THREAT") {
                    var floor = Math.max(self.baseValue, 12);
                    var spike = Math.random() < 0.34 ? floor * (0.7 + Math.random() * 1.45) : 0;
                    var wave = Math.abs(Math.sin(self.phase)) * floor * 0.45;
                    val = floor * 0.65 + wave + spike + Math.random() * 3.5;
                    self.alertPulse = Math.min(self.alertPulse + 0.14, 1);
                } else if (self.condition === "NORMAL") {
                    if (self.opts.mode === "threat") {
                        /* Normal condition on threat chart stays low & flat emerald */
                        val = 0.25 + Math.abs(Math.sin(self.phase * 0.6)) * 0.35;
                    } else {
                        /* Living baseline heartbeat wave when website monitoring is active */
                        var baseline = Math.max(self.baseValue, 4.2);
                        var hb = Math.sin(self.phase) * (baseline * 0.22) + Math.sin(self.phase * 2.3) * (baseline * 0.10);
                        val = Math.max(1.0, baseline + hb + (Math.random() - 0.5) * 0.6);
                    }
                    self.alertPulse = Math.max(self.alertPulse - 0.08, 0);
                } else {
                    /* STANDBY — calm low idle trace */
                    val = 0.35 + Math.sin(self.phase * 0.4) * 0.12;
                    self.alertPulse = Math.max(self.alertPulse - 0.08, 0);
                }

                self.push(val, isThreat);
            }

            self._draw();
        }
        requestAnimationFrame(frame);
    };

    MonitorGraph.prototype._draw = function () {
        var ctx = this.ctx;
        var W = this.W, H = this.H;
        if (!W || !H) return;

        ctx.clearRect(0, 0, W, H);

        /* Subtle SOC Grid */
        ctx.strokeStyle = TOKENS.gridLine;
        ctx.lineWidth = 1;
        for (var g = 0; g < 4; g++) {
            var gy = H * 0.18 + ((H * 0.68) / 3) * g;
            ctx.beginPath();
            ctx.moveTo(0, gy);
            ctx.lineTo(W, gy);
            ctx.stroke();
        }

        var buf = this.buf;
        var len = buf.length;
        var max = 10;
        for (var i = 0; i < len; i++) {
            if (buf[i] > max) max = buf[i];
        }
        max *= 1.15;

        var padT = H * 0.18;
        var padB = H * 0.12;
        var drawH = H - padT - padB;
        var stepX = W / (len - 1);

        var lineCol = TOKENS.standby;
        var g0 = TOKENS.standby0;
        var g1 = TOKENS.standby1;
        if (this.condition === "THREAT") {
            lineCol = TOKENS.threat;
            g0 = TOKENS.threat0;
            g1 = TOKENS.threat1;
        } else if (this.condition === "NORMAL") {
            lineCol = TOKENS.normal;
            g0 = TOKENS.normal0;
            g1 = TOKENS.normal1;
        }

        /* Smooth Bezier curve */
        ctx.beginPath();
        var pts = [];
        for (var j = 0; j < len; j++) {
            pts.push({
                x: j * stepX,
                y: padT + drawH - (buf[j] / max) * drawH,
            });
        }
        ctx.moveTo(pts[0].x, pts[0].y);
        for (var k = 1; k < pts.length - 1; k++) {
            var xc = (pts[k].x + pts[k + 1].x) / 2;
            var yc = (pts[k].y + pts[k + 1].y) / 2;
            ctx.quadraticCurveTo(pts[k].x, pts[k].y, xc, yc);
        }
        ctx.lineTo(pts[pts.length - 1].x, pts[pts.length - 1].y);

        ctx.save();
        ctx.lineWidth = 2.4;
        ctx.strokeStyle = lineCol;
        ctx.shadowColor = lineCol;
        ctx.shadowBlur = this.condition === "THREAT" ? 12 + Math.sin(Date.now() / 160) * 5 : 6;
        ctx.stroke();
        ctx.restore();

        /* Gradient fill */
        var grad = ctx.createLinearGradient(0, padT, 0, H - padB);
        grad.addColorStop(0, g0);
        grad.addColorStop(1, g1);

        ctx.save();
        ctx.lineTo(W, H - padB);
        ctx.lineTo(0, H - padB);
        ctx.closePath();
        ctx.fillStyle = grad;
        ctx.fill();
        ctx.restore();

        /* Threat pulse wash */
        if (this.alertPulse > 0) {
            ctx.save();
            ctx.fillStyle = "rgba(255, 77, 109, " + (this.alertPulse * 0.08).toFixed(3) + ")";
            ctx.fillRect(0, 0, W, H);
            ctx.restore();
        }

        /* Glowing live head dot */
        var head = pts[pts.length - 1];
        ctx.save();
        ctx.fillStyle = lineCol;
        ctx.shadowColor = lineCol;
        ctx.shadowBlur = 12;
        ctx.beginPath();
        ctx.arc(head.x - 2, head.y, 4, 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();

        /* Header overlay text inside canvas */
        ctx.save();
        ctx.font = "600 11px Inter, Arial, sans-serif";
        ctx.fillStyle = TOKENS.label;
        ctx.fillText(this.opts.label, 10, 18);

        var statusLabel = this.condition === "THREAT"
            ? "⚠ THREAT CONDITION"
            : (this.condition === "NORMAL" ? "● NORMAL ACTIVE" : "○ STANDBY");
        ctx.font = "700 11px Inter, Arial, sans-serif";
        ctx.fillStyle = lineCol;
        ctx.textAlign = "right";
        ctx.fillText(statusLabel, W - 10, 18);
        ctx.textAlign = "left";
        ctx.restore();
    };

    MonitorGraph.prototype.destroy = function () {
        this._destroyed = true;
        cancelAnimationFrame(this.raf);
        clearInterval(this.poller);
        if (this._onResize) window.removeEventListener("resize", this._onResize);
    };

export default MonitorGraph;
