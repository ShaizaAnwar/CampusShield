/**
 * CampusShield SVG Charts (Donut, Bar, Multi-series Line)
 * Reads CSS theme variables dynamically so charts follow Light and Dark modes.
 */

(function () {
    const SVG_NS = "http://www.w3.org/2000/svg";

    function el(tag, attrs = {}, text) {
        const node = document.createElementNS(SVG_NS, tag);
        Object.entries(attrs).forEach(([k, v]) => node.setAttribute(k, String(v)));
        if (text !== undefined) node.textContent = text;
        return node;
    }

    function safeColor(value) {
        const v = String(value || "");
        return /^(#[0-9a-fA-F]{3,8}|var\(--[A-Za-z0-9_-]+\)|[A-Za-z]+)$/.test(v)
            ? v
            : "var(--primary)";
    }

    function textSpan(text, className) {
        const span = document.createElement("span");
        if (className) span.className = className;
        span.textContent = String(text);
        return span;
    }

    function colorDot(color) {
        const dot = document.createElement("span");
        dot.className = "size-2 shrink-0 rounded-full";
        dot.style.backgroundColor = safeColor(color);
        return dot;
    }

    function clearNode(node) {
        while (node.firstChild) node.removeChild(node.firstChild);
    }

    function ensureTooltip(container) {
        let tip = container.querySelector(".cs-chart-tooltip");
        if (!tip) {
            tip = document.createElement("div");
            tip.className =
                "cs-chart-tooltip pointer-events-none absolute z-30 hidden rounded-lg border bg-popover px-3 py-2 text-xs text-popover-foreground shadow-raised";
            container.style.position = "relative";
            container.appendChild(tip);
        }
        return tip;
    }

    function showTooltip(tip, container, evt, build) {
        clearNode(tip);
        build(tip);
        tip.classList.remove("hidden");
        const rect = container.getBoundingClientRect();
        const x = evt.clientX - rect.left + 12;
        const y = evt.clientY - rect.top - 12;
        const maxLeft = Math.max(8, rect.width - tip.offsetWidth - 8);
        tip.style.left = `${Math.min(Math.max(8, x), maxLeft)}px`;
        tip.style.top = `${Math.max(8, y)}px`;
    }

    function hideTooltip(tip) {
        tip.classList.add("hidden");
    }

    function renderDonut(host) {
        const raw = JSON.parse(host.getAttribute("data-cs-donut") || "[]");
        const totalLabel = host.getAttribute("data-total-label") || "total";
        const total = raw.reduce((s, d) => s + Number(d.value || 0), 0);

        clearNode(host);
        const wrap = document.createElement("div");
        wrap.className = "grid items-center gap-5 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]";

        const chartBox = document.createElement("div");
        chartBox.className = "relative mx-auto h-48 w-full max-w-56";
        const tip = ensureTooltip(chartBox);

        const svg = el("svg", { viewBox: "0 0 200 200", class: "h-full w-full" });
        const cx = 100;
        const cy = 100;
        const r = 74;
        const strokeWidth = 24;
        const circ = 2 * Math.PI * r;

        if (total === 0) {
            svg.appendChild(
                el("circle", {
                    cx,
                    cy,
                    r,
                    fill: "none",
                    stroke: "var(--border)",
                    "stroke-width": strokeWidth,
                })
            );
        } else {
            const nonZero = raw.filter((d) => Number(d.value) > 0);
            const gapLen = nonZero.length > 1 ? 4 : 0;
            let offset = 0;

            nonZero.forEach((d) => {
                const frac = Number(d.value) / total;
                const dash = Math.max(2, frac * circ - gapLen);
                const seg = el("circle", {
                    cx,
                    cy,
                    r,
                    fill: "none",
                    stroke: d.color,
                    "stroke-width": strokeWidth,
                    "stroke-dasharray": `${dash} ${circ - dash}`,
                    "stroke-dashoffset": -offset,
                    transform: `rotate(-90 ${cx} ${cy})`,
                    class: "transition-opacity duration-150 hover:opacity-80 cursor-pointer",
                });
                seg.addEventListener("mousemove", (evt) => {
                    const pct = Math.round((Number(d.value) / total) * 100);
                    showTooltip(tip, chartBox, evt, (node) => {
                        const row = document.createElement("p");
                        row.className = "flex items-center gap-2";
                        row.appendChild(colorDot(d.color));
                        row.appendChild(textSpan(d.name, "text-muted-foreground"));
                        row.appendChild(
                            textSpan(`${d.value} (${pct}%)`, "ml-3 font-semibold tabular-nums")
                        );
                        node.appendChild(row);
                    });
                });
                seg.addEventListener("mouseleave", () => hideTooltip(tip));
                svg.appendChild(seg);
                offset += frac * circ;
            });
        }

        chartBox.appendChild(svg);

        const center = document.createElement("div");
        center.className =
            "pointer-events-none absolute inset-0 flex flex-col items-center justify-center";
        center.appendChild(
            textSpan(total, "font-display text-2xl font-bold text-heading tabular-nums")
        );
        center.appendChild(textSpan(totalLabel, "text-xs text-muted-foreground"));
        chartBox.appendChild(center);

        const legend = document.createElement("ul");
        legend.className = "space-y-2.5 text-sm";
        raw.forEach((d) => {
            const val = Number(d.value || 0);
            const pct = total ? Math.round((val / total) * 100) : 0;
            const li = document.createElement("li");
            li.className = "flex items-center gap-2.5";
            const swatch = document.createElement("span");
            swatch.className = "size-2.5 shrink-0 rounded-full";
            swatch.style.backgroundColor = safeColor(d.color);
            li.appendChild(swatch);
            li.appendChild(
                textSpan(d.name, "min-w-0 flex-1 truncate text-muted-foreground")
            );
            li.appendChild(
                textSpan(val, "font-semibold tabular-nums text-foreground")
            );
            li.appendChild(
                textSpan(pct + "%", "w-10 text-right text-xs text-muted-foreground tabular-nums")
            );
            legend.appendChild(li);
        });

        wrap.appendChild(chartBox);
        wrap.appendChild(legend);
        host.appendChild(wrap);
    }

    function renderBar(host) {
        const raw = JSON.parse(host.getAttribute("data-cs-bar") || "[]");
        clearNode(host);
        host.className = "relative h-60 w-full";
        const tip = ensureTooltip(host);

        const width = 480;
        const height = 220;
        const pad = { top: 14, right: 16, bottom: 32, left: 32 };
        const plotW = width - pad.left - pad.right;
        const plotH = height - pad.top - pad.bottom;
        const maxVal = Math.max(1, ...raw.map((d) => Number(d.value || 0)));
        const niceMax = Math.max(4, Math.ceil(maxVal / 4) * 4);

        const svg = el("svg", {
            viewBox: `0 0 ${width} ${height}`,
            class: "h-full w-full overflow-visible",
        });

        for (let i = 0; i <= 4; i++) {
            const yVal = (niceMax / 4) * i;
            const y = pad.top + plotH - (yVal / niceMax) * plotH;
            svg.appendChild(
                el("line", {
                    x1: pad.left,
                    y1: y,
                    x2: width - pad.right,
                    y2: y,
                    stroke: "var(--border)",
                    "stroke-width": 1,
                })
            );
            svg.appendChild(
                el(
                    "text",
                    {
                        x: pad.left - 8,
                        y: y + 4,
                        "text-anchor": "end",
                        fill: "var(--muted-foreground)",
                        "font-size": 11,
                    },
                    String(Math.round(yVal))
                )
            );
        }

        const slotW = plotW / Math.max(1, raw.length);
        const barW = Math.min(44, slotW * 0.55);

        raw.forEach((d, idx) => {
            const val = Number(d.value || 0);
            const barH = (val / niceMax) * plotH;
            const x = pad.left + idx * slotW + (slotW - barW) / 2;
            const y = pad.top + plotH - barH;

            if (barH > 0) {
                const rect = el("rect", {
                    x,
                    y,
                    width: barW,
                    height: barH,
                    rx: 6,
                    fill: d.color,
                    class: "transition-opacity duration-150 hover:opacity-85 cursor-pointer",
                });
                rect.addEventListener("mousemove", (evt) => {
                    showTooltip(tip, host, evt, (node) => {
                        const title = document.createElement("p");
                        title.className = "mb-0.5 font-semibold";
                        title.textContent = String(d.name);
                        node.appendChild(title);
                        const row = document.createElement("p");
                        row.className = "flex items-center gap-2";
                        row.appendChild(colorDot(d.color));
                        row.appendChild(textSpan("Count", "text-muted-foreground"));
                        row.appendChild(
                            textSpan(val, "ml-3 font-semibold tabular-nums")
                        );
                        node.appendChild(row);
                    });
                });
                rect.addEventListener("mouseleave", () => hideTooltip(tip));
                svg.appendChild(rect);
            }

            svg.appendChild(
                el(
                    "text",
                    {
                        x: pad.left + idx * slotW + slotW / 2,
                        y: height - 10,
                        "text-anchor": "middle",
                        fill: "var(--muted-foreground)",
                        "font-size": 11,
                    },
                    d.name
                )
            );
        });

        host.appendChild(svg);
    }

    function renderLine(host) {
        const raw = JSON.parse(host.getAttribute("data-cs-line") || "[]");
        const series = JSON.parse(host.getAttribute("data-cs-series") || "[]");
        clearNode(host);

        const legend = document.createElement("ul");
        legend.className = "mb-3 flex flex-wrap gap-x-5 gap-y-1 text-xs text-muted-foreground";
        series.forEach((s) => {
            const li = document.createElement("li");
            li.className = "flex items-center gap-2";
            const swatch = document.createElement("span");
            swatch.className = "h-0.5 w-4 rounded-full";
            swatch.style.backgroundColor = safeColor(s.color);
            li.appendChild(swatch);
            li.appendChild(document.createTextNode(String(s.label)));
            legend.appendChild(li);
        });
        host.appendChild(legend);

        const wrap = document.createElement("div");
        wrap.className = "relative h-64 w-full";
        const tip = ensureTooltip(wrap);

        const width = 760;
        const height = 230;
        const pad = { top: 14, right: 18, bottom: 28, left: 32 };
        const plotW = width - pad.left - pad.right;
        const plotH = height - pad.top - pad.bottom;

        let maxVal = 1;
        raw.forEach((pt) => {
            series.forEach((s) => {
                maxVal = Math.max(maxVal, Number(pt[s.key] || 0));
            });
        });
        const niceMax = Math.max(4, Math.ceil(maxVal / 4) * 4);

        const svg = el("svg", {
            viewBox: `0 0 ${width} ${height}`,
            class: "h-full w-full overflow-visible",
        });

        for (let i = 0; i <= 4; i++) {
            const yVal = (niceMax / 4) * i;
            const y = pad.top + plotH - (yVal / niceMax) * plotH;
            svg.appendChild(
                el("line", {
                    x1: pad.left,
                    y1: y,
                    x2: width - pad.right,
                    y2: y,
                    stroke: "var(--border)",
                    "stroke-width": 1,
                })
            );
            svg.appendChild(
                el(
                    "text",
                    {
                        x: pad.left - 8,
                        y: y + 4,
                        "text-anchor": "end",
                        fill: "var(--muted-foreground)",
                        "font-size": 11,
                    },
                    String(Math.round(yVal))
                )
            );
        }

        const count = Math.max(1, raw.length - 1);
        const xFor = (idx) => pad.left + (raw.length <= 1 ? plotW / 2 : (idx / count) * plotW);
        const yFor = (val) => pad.top + plotH - (Number(val || 0) / niceMax) * plotH;

        series.forEach((s) => {
            const pts = raw.map((pt, idx) => `${xFor(idx)},${yFor(pt[s.key])}`).join(" ");
            svg.appendChild(
                el("polyline", {
                    fill: "none",
                    stroke: s.color,
                    "stroke-width": 2.4,
                    "stroke-linecap": "round",
                    "stroke-linejoin": "round",
                    points: pts,
                })
            );
        });

        const step = Math.max(1, Math.ceil(raw.length / 7));
        raw.forEach((pt, idx) => {
            if (idx % step === 0 || idx === raw.length - 1) {
                svg.appendChild(
                    el(
                        "text",
                        {
                            x: xFor(idx),
                            y: height - 8,
                            "text-anchor": "middle",
                            fill: "var(--muted-foreground)",
                            "font-size": 11,
                        },
                        pt.day || ""
                    )
                );
            }

            const hoverBand = el("rect", {
                x: xFor(idx) - plotW / Math.max(2, raw.length * 2),
                y: pad.top,
                width: plotW / Math.max(1, raw.length),
                height: plotH,
                fill: "transparent",
                class: "cursor-pointer",
            });
            hoverBand.addEventListener("mousemove", (evt) => {
                showTooltip(tip, wrap, evt, (node) => {
                    const title = document.createElement("p");
                    title.className = "mb-1 font-semibold";
                    title.textContent = String(pt.day || "");
                    node.appendChild(title);
                    series.forEach((s) => {
                        const row = document.createElement("p");
                        row.className = "flex items-center gap-2";
                        row.appendChild(colorDot(s.color));
                        row.appendChild(textSpan(s.label, "text-muted-foreground"));
                        row.appendChild(
                            textSpan(pt[s.key] || 0, "ml-auto pl-3 font-semibold tabular-nums")
                        );
                        node.appendChild(row);
                    });
                });
            });
            hoverBand.addEventListener("mouseleave", () => hideTooltip(tip));
            svg.appendChild(hoverBand);
        });

        wrap.appendChild(svg);
        host.appendChild(wrap);
    }

    document.addEventListener("DOMContentLoaded", () => {
        document.querySelectorAll("[data-cs-donut]").forEach(renderDonut);
        document.querySelectorAll("[data-cs-bar]").forEach(renderBar);
        document.querySelectorAll("[data-cs-line]").forEach(renderLine);
    });
})();
