/* PhishGuard Frontend Controller */

document.addEventListener("DOMContentLoaded", () => {
    initMobileNav();
    initScannerPage();
    initHistoryPage();
});

function initMobileNav() {
    const toggle = document.getElementById("navToggle");
    const nav = document.getElementById("mainNav");
    if (!toggle || !nav) return;

    toggle.addEventListener("click", () => {
        const isOpen = nav.classList.toggle("open");
        toggle.setAttribute("aria-expanded", String(isOpen));
    });
}

/* ==========================================================================
   Home / URL Scanner Page
   ========================================================================== */
function initScannerPage() {
    const scanForm = document.getElementById("scanForm");
    const urlInput = document.getElementById("urlInput");
    const scanBtn = document.getElementById("scanBtn");
    const scanLoader = document.getElementById("scanLoader");
    const scanAlert = document.getElementById("scanAlert");
    const resultSection = document.getElementById("resultSection");

    if (!scanForm || !urlInput) return;

    // Sample test pattern buttons
    document.querySelectorAll(".sample-chip").forEach((chip) => {
        chip.addEventListener("click", () => {
            urlInput.value = chip.getAttribute("data-sample") || "";
            urlInput.focus();
            hideAlert(scanAlert);
        });
    });

    scanForm.addEventListener("submit", async (event) => {
        event.preventDefault();
        hideAlert(scanAlert);

        const rawUrl = urlInput.value.trim();
        if (!rawUrl) {
            if (resultSection) resultSection.classList.add("hidden");
            showAlert(scanAlert, "Please enter a website URL before clicking Scan URL.", "error");
            urlInput.focus();
            return;
        }

        if (resultSection) resultSection.classList.add("hidden");
        setLoadingState(true);
        try {
            const response = await fetch("/api/scan", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ url: rawUrl }),
            });

            const data = await response.json();
            if (!response.ok) {
                showAlert(scanAlert, data.error || "Unable to analyze the submitted URL.", "error");
                return;
            }

            renderScanResult(data);
            if (data.stats) {
                updateHomeStats(data.stats);
            }
            if (resultSection) {
                resultSection.classList.remove("hidden");
                resultSection.scrollIntoView({ behavior: "smooth", block: "nearest" });
            }
        } catch (err) {
            showAlert(
                scanAlert,
                "Could not reach the PhishGuard server. Please verify the Flask application is running.",
                "error"
            );
        } finally {
            setLoadingState(false);
        }
    });

    function setLoadingState(isLoading) {
        if (scanBtn) scanBtn.disabled = isLoading;
        if (scanLoader) {
            scanLoader.classList.toggle("hidden", !isLoading);
        }
    }
}

function renderScanResult(data) {
    const levelLower = (data.risk_level || "low").toLowerCase();
    const resultCard = document.getElementById("resultCard");
    if (resultCard) {
        resultCard.classList.remove("theme-low", "theme-medium", "theme-high");
        resultCard.classList.add(`theme-${levelLower}`);
    }

    setText("resScanId", data.scan_id);
    setText("resUrl", data.submitted_url);
    setText("resScore", data.risk_score);
    setText("resScoreLabel", data.score_label || "Risk Score");
    setText("resMode", data.detection_mode);
    setText("resTimestamp", data.scanned_at);
    setText("resExplanation", data.explanation);

    const clsEl = document.getElementById("resClassification");
    if (clsEl) {
        clsEl.textContent = data.classification;
        clsEl.className = `result-classification cls-${levelLower}`;
    }

    const riskBadge = document.getElementById("resRiskLevel");
    if (riskBadge) {
        riskBadge.textContent = data.risk_level;
        riskBadge.className = `risk-badge risk-${levelLower}`;
    }

    const rfProbChip = document.getElementById("resRfProbChip");
    const rfProbEl = document.getElementById("resRfProb");
    if (rfProbChip && rfProbEl) {
        if (typeof data.rf_phishing_probability === "number") {
            rfProbEl.textContent = `${(data.rf_phishing_probability * 100).toFixed(1)}% (uncalibrated)`;
            rfProbChip.classList.remove("hidden");
        } else {
            rfProbChip.classList.add("hidden");
        }
    }

    const pdfBtn = document.getElementById("downloadPdfBtn");
    if (pdfBtn && data.scan_id) {
        pdfBtn.href = `/api/report/${data.scan_id}/pdf`;
        pdfBtn.classList.remove("hidden");
    }

    // Animate SVG gauge (circumference = 2 * pi * 50 = 314.16)
    const gaugeCircle = document.getElementById("resGaugeCircle");
    if (gaugeCircle) {
        const circumference = 314.16;
        const clampedScore = Math.max(0, Math.min(100, Number(data.risk_score) || 0));
        const offset = circumference - (clampedScore / 100) * circumference;
        const strokeColor =
            levelLower === "high" ? "#ef4444" : levelLower === "medium" ? "#f59e0b" : "#22c55e";
        gaugeCircle.style.stroke = strokeColor;
        gaugeCircle.style.strokeDashoffset = String(offset);
    }

    // Suspicious Indicators (safe DOM node construction, never innerHTML with user data)
    const indicatorsList = document.getElementById("resIndicators");
    if (indicatorsList) {
        indicatorsList.innerHTML = "";
        const indicators = Array.isArray(data.suspicious_features) ? data.suspicious_features : [];
        if (indicators.length === 0) {
            const li = document.createElement("li");
            li.className = "indicator-item";
            const p = document.createElement("p");
            p.className = "indicator-detail";
            p.textContent = "No suspicious structural indicators were flagged in this URL.";
            li.appendChild(p);
            indicatorsList.appendChild(li);
        } else {
            indicators.forEach((item) => {
                const li = document.createElement("li");
                li.className = "indicator-item";

                const top = document.createElement("div");
                top.className = "indicator-top";

                const title = document.createElement("strong");
                title.textContent = item.feature || "Indicator";

                const sev = document.createElement("span");
                const sevLevel = (item.severity || "low").toLowerCase();
                sev.className = `sev-tag sev-${sevLevel}`;
                sev.textContent = sevLevel;

                top.appendChild(title);
                top.appendChild(sev);

                const detail = document.createElement("p");
                detail.className = "indicator-detail";
                detail.textContent = item.detail || "";

                li.appendChild(top);
                li.appendChild(detail);
                indicatorsList.appendChild(li);
            });
        }
    }

    // Recommendations
    const recList = document.getElementById("resRecommendations");
    if (recList) {
        recList.innerHTML = "";
        const recs = Array.isArray(data.recommendations) ? data.recommendations : [];
        recs.forEach((text) => {
            const li = document.createElement("li");
            li.textContent = text;
            recList.appendChild(li);
        });
    }

    // Extracted URL Feature Metrics
    const featureGrid = document.getElementById("resFeatureGrid");
    if (featureGrid && data.features) {
        renderFeatureMetrics(featureGrid, data.features);
    }

    const kwSummary = document.getElementById("resKeywordSummary");
    if (kwSummary && data.features) {
        const keywords = Array.isArray(data.features.matched_keywords)
            ? data.features.matched_keywords
            : [];
        if (keywords.length > 0) {
            kwSummary.textContent = `Suspicious keywords detected in URL: ${keywords.join(", ")}`;
            kwSummary.classList.remove("hidden");
        } else {
            kwSummary.textContent = "";
            kwSummary.classList.add("hidden");
        }
    }
}

function renderFeatureMetrics(container, f) {
    container.innerHTML = "";
    const rows = [
        ["Total URL Length", `${f.url_length ?? "-"} chars`, (f.url_length || 0) >= 75],
        ["Domain Length", `${f.domain_length ?? "-"} chars`, (f.domain_length || 0) >= 35],
        ["Dots in URL", String(f.num_dots ?? "-"), (f.num_dots || 0) >= 5],
        ["Hyphens in URL", String(f.num_hyphens ?? "-"), (f.num_hyphens || 0) >= 3],
        ["Subdomains", String(f.num_subdomains ?? "-"), (f.num_subdomains || 0) >= 2],
        ["IP Address Host", f.has_ip_address ? "Yes" : "No", Boolean(f.has_ip_address)],
        ["Presence of '@'", f.has_at_symbol ? "Yes" : "No", Boolean(f.has_at_symbol)],
        ["HTTPS Available", f.uses_https ? "Yes" : "No", !f.uses_https],
        ["URL Shortener", f.is_shortened_url ? "Yes" : "No", Boolean(f.is_shortened_url)],
        ["Suspicious Keywords", String(f.suspicious_keyword_count ?? 0), (f.suspicious_keyword_count || 0) > 0],
        ["Special / Encoded", String(f.unusual_char_count ?? 0), (f.unusual_char_count || 0) > 0],
        ["Punycode / Risky TLD", (f.has_punycode || f.has_high_risk_tld) ? "Detected" : "No", Boolean(f.has_punycode || f.has_high_risk_tld)],
    ];

    rows.forEach(([label, value, flagged]) => {
        const box = document.createElement("div");
        box.className = flagged ? "metric-box metric-flagged" : "metric-box";
        const labelEl = document.createElement("span");
        labelEl.textContent = label;
        const valEl = document.createElement("strong");
        valEl.textContent = value;
        box.appendChild(labelEl);
        box.appendChild(valEl);
        container.appendChild(box);
    });
}

function updateHomeStats(stats) {
    setText("statTotal", stats.total_scans);
    setText("statLegitimate", stats.legitimate_count);
    setText("statSuspicious", stats.suspicious_count);
    setText("statPhishing", stats.phishing_count);
}

/* ==========================================================================
   Scan History & Dashboard Page
   ========================================================================== */
function initHistoryPage() {
    const tableBody = document.getElementById("historyTableBody");
    if (!tableBody) return;

    const searchInput = document.getElementById("historySearch");
    const filterSelect = document.getElementById("historyFilter");
    const sortSelect = document.getElementById("historySort");
    const clearBtn = document.getElementById("clearHistoryBtn");
    const historyAlert = document.getElementById("historyAlert");

    const confirmModal = document.getElementById("confirmModal");
    const cancelClearBtn = document.getElementById("cancelClearBtn");
    const confirmClearBtn = document.getElementById("confirmClearBtn");

    let searchTimer = null;

    async function fetchAndRenderHistory() {
        const params = new URLSearchParams({
            search: searchInput ? searchInput.value.trim() : "",
            result: filterSelect ? filterSelect.value : "all",
            sort: sortSelect ? sortSelect.value : "desc",
        });

        try {
            const res = await fetch(`/api/history?${params.toString()}`);
            const data = await res.json();
            if (!res.ok) {
                showAlert(historyAlert, data.error || "Failed to load scan history.", "error");
                return;
            }
            renderHistoryRows(data.scans || []);
        } catch (err) {
            showAlert(historyAlert, "Error communicating with the history API.", "error");
        }
    }

    async function refreshStats() {
        try {
            const res = await fetch("/api/stats");
            if (!res.ok) return;
            const stats = await res.json();
            updateDashboardStats(stats);
        } catch (err) {
            // Non-blocking refresh failure
        }
    }

    function renderHistoryRows(scans) {
        tableBody.innerHTML = "";
        if (clearBtn) {
            clearBtn.disabled = scans.length === 0 && Number(document.getElementById("dashTotal")?.textContent || 0) === 0;
        }

        if (scans.length === 0) {
            const tr = document.createElement("tr");
            const td = document.createElement("td");
            td.colSpan = 8;
            td.className = "empty-table-cell";
            td.textContent = "No matching scan records found.";
            tr.appendChild(td);
            tableBody.appendChild(tr);
            return;
        }

        scans.forEach((scan) => {
            const levelLower = (scan.risk_level || "low").toLowerCase();
            const tr = document.createElement("tr");
            tr.setAttribute("data-scan-id", String(scan.id));

            // Scan ID
            const tdId = document.createElement("td");
            tdId.className = "mono-cell";
            tdId.textContent = `#${scan.id}`;

            // URL (rendered safely as plain <code>, never clickable href)
            const tdUrl = document.createElement("td");
            tdUrl.className = "url-cell";
            const code = document.createElement("code");
            code.className = "safe-url-text";
            code.textContent = scan.submitted_url;
            tdUrl.appendChild(code);

            // Result
            const tdCls = document.createElement("td");
            const clsBadge = document.createElement("span");
            clsBadge.className = `status-badge status-${levelLower}`;
            clsBadge.textContent = scan.classification;
            tdCls.appendChild(clsBadge);

            // Risk Score
            const tdScore = document.createElement("td");
            tdScore.className = "mono-cell";
            const strongScore = document.createElement("strong");
            strongScore.textContent = String(scan.risk_score);
            tdScore.appendChild(strongScore);
            tdScore.appendChild(document.createTextNode("/100"));

            // Risk Level
            const tdRisk = document.createElement("td");
            const riskPill = document.createElement("span");
            riskPill.className = `risk-pill risk-${levelLower}`;
            riskPill.textContent = scan.risk_level;
            tdRisk.appendChild(riskPill);

            // Mode
            const tdMode = document.createElement("td");
            const modeSpan = document.createElement("span");
            modeSpan.className = "mode-text";
            modeSpan.textContent = scan.detection_mode;
            tdMode.appendChild(modeSpan);

            // Date
            const tdDate = document.createElement("td");
            tdDate.className = "date-cell";
            tdDate.textContent = scan.scanned_at;

            // View Details & Delete Buttons
            const tdActions = document.createElement("td");
            tdActions.className = "actions-cell";
            const actionsWrap = document.createElement("div");
            actionsWrap.className = "row-actions";

            const viewBtn = document.createElement("button");
            viewBtn.type = "button";
            viewBtn.className = "btn-icon-view";
            viewBtn.setAttribute("data-view-id", String(scan.id));
            viewBtn.textContent = "Details";

            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.className = "btn-icon-delete";
            delBtn.setAttribute("data-delete-id", String(scan.id));
            delBtn.textContent = "Delete";

            actionsWrap.append(viewBtn, delBtn);
            tdActions.appendChild(actionsWrap);

            tr.append(tdId, tdUrl, tdCls, tdScore, tdRisk, tdMode, tdDate, tdActions);
            tableBody.appendChild(tr);
        });
    }

    const detailsModal = document.getElementById("detailsModal");
    const closeDetailsBtn = document.getElementById("closeDetailsBtn");
    const closeDetailsFooterBtn = document.getElementById("closeDetailsFooterBtn");

    function closeDetailsModal() {
        if (detailsModal) detailsModal.classList.add("hidden");
    }

    if (closeDetailsBtn) closeDetailsBtn.addEventListener("click", closeDetailsModal);
    if (closeDetailsFooterBtn) closeDetailsFooterBtn.addEventListener("click", closeDetailsModal);
    if (detailsModal) {
        detailsModal.addEventListener("click", (event) => {
            if (event.target === detailsModal) closeDetailsModal();
        });
    }

    async function openScanDetails(scanId) {
        try {
            const res = await fetch(`/api/history/${scanId}`);
            const scan = await res.json();
            if (!res.ok) {
                showAlert(historyAlert, scan.error || "Could not load scan details.", "error");
                return;
            }
            const lvl = (scan.risk_level || "low").toLowerCase();
            setText("detId", scan.id);
            setText("detUrl", scan.submitted_url);
            setText("detScore", `${scan.risk_score}/100`);
            setText("detMode", scan.detection_mode);
            setText("detDate", scan.scanned_at);
            setText("detExplanation", scan.explanation);

            const clsEl = document.getElementById("detClassification");
            if (clsEl) {
                clsEl.textContent = scan.classification;
                clsEl.className = `status-badge status-${lvl}`;
            }

            const riskEl = document.getElementById("detRiskLevel");
            if (riskEl) {
                riskEl.textContent = scan.risk_level;
                riskEl.className = `risk-pill risk-${lvl}`;
            }

            const detPdf = document.getElementById("detPdfBtn");
            if (detPdf) {
                detPdf.href = `/api/report/${scan.id}/pdf`;
            }

            const detFeatGrid = document.getElementById("detFeatureGrid");
            if (detFeatGrid) {
                if (scan.features && Object.keys(scan.features).length > 0) {
                    renderFeatureMetrics(detFeatGrid, scan.features);
                } else {
                    detFeatGrid.innerHTML = "";
                }
            }

            const detInd = document.getElementById("detIndicators");
            if (detInd) {
                detInd.innerHTML = "";
                const indicators = Array.isArray(scan.suspicious_features) ? scan.suspicious_features : [];
                if (indicators.length === 0) {
                    const li = document.createElement("li");
                    li.className = "indicator-item";
                    const p = document.createElement("p");
                    p.className = "indicator-detail";
                    p.textContent = "No suspicious structural indicators were flagged.";
                    li.appendChild(p);
                    detInd.appendChild(li);
                } else {
                    indicators.forEach((item) => {
                        const li = document.createElement("li");
                        li.className = "indicator-item";
                        const top = document.createElement("div");
                        top.className = "indicator-top";
                        const strong = document.createElement("strong");
                        strong.textContent = item.feature || "Indicator";
                        const sev = document.createElement("span");
                        const sevLvl = (item.severity || "low").toLowerCase();
                        sev.className = `sev-tag sev-${sevLvl}`;
                        sev.textContent = sevLvl;
                        top.append(strong, sev);
                        const detail = document.createElement("p");
                        detail.className = "indicator-detail";
                        detail.textContent = item.detail || "";
                        li.append(top, detail);
                        detInd.appendChild(li);
                    });
                }
            }

            const detRec = document.getElementById("detRecommendations");
            if (detRec) {
                detRec.innerHTML = "";
                (Array.isArray(scan.recommendations) ? scan.recommendations : []).forEach((rec) => {
                    const li = document.createElement("li");
                    li.textContent = rec;
                    detRec.appendChild(li);
                });
            }

            if (detailsModal) detailsModal.classList.remove("hidden");
        } catch (err) {
            showAlert(historyAlert, "Failed to load scan details.", "error");
        }
    }

    // Event delegation for Details and Delete
    tableBody.addEventListener("click", async (event) => {
        const viewBtn = event.target.closest("[data-view-id]");
        if (viewBtn) {
            await openScanDetails(viewBtn.getAttribute("data-view-id"));
            return;
        }

        const btn = event.target.closest("[data-delete-id]");
        if (!btn) return;
        const scanId = btn.getAttribute("data-delete-id");
        btn.disabled = true;
        hideAlert(historyAlert);

        try {
            const res = await fetch(`/api/history/${scanId}`, { method: "DELETE" });
            const data = await res.json();
            if (!res.ok) {
                showAlert(historyAlert, data.error || "Could not delete scan record.", "error");
                btn.disabled = false;
                return;
            }
            if (data.stats) {
                updateDashboardStats(data.stats);
            }
            await fetchAndRenderHistory();
            showAlert(historyAlert, `Deleted scan record #${scanId}.`, "success");
        } catch (err) {
            showAlert(historyAlert, "Network error while deleting scan record.", "error");
            btn.disabled = false;
        }
    });

    if (searchInput) {
        searchInput.addEventListener("input", () => {
            clearTimeout(searchTimer);
            searchTimer = setTimeout(fetchAndRenderHistory, 220);
        });
    }
    if (filterSelect) filterSelect.addEventListener("change", fetchAndRenderHistory);
    if (sortSelect) sortSelect.addEventListener("change", fetchAndRenderHistory);

    // Clear All History Modal
    if (clearBtn && confirmModal) {
        clearBtn.addEventListener("click", () => {
            confirmModal.classList.remove("hidden");
        });
    }
    if (cancelClearBtn && confirmModal) {
        cancelClearBtn.addEventListener("click", () => {
            confirmModal.classList.add("hidden");
        });
    }
    if (confirmModal) {
        confirmModal.addEventListener("click", (event) => {
            if (event.target === confirmModal) {
                confirmModal.classList.add("hidden");
            }
        });
    }
    if (confirmClearBtn && confirmModal) {
        confirmClearBtn.addEventListener("click", async () => {
            confirmClearBtn.disabled = true;
            try {
                const res = await fetch("/api/history", { method: "DELETE" });
                const data = await res.json();
                confirmModal.classList.add("hidden");
                if (!res.ok) {
                    showAlert(historyAlert, data.error || "Failed to clear history.", "error");
                    return;
                }
                if (data.stats) {
                    updateDashboardStats(data.stats);
                } else {
                    await refreshStats();
                }
                await fetchAndRenderHistory();
                showAlert(historyAlert, "All scan history records have been cleared.", "success");
            } catch (err) {
                showAlert(historyAlert, "Error clearing scan history.", "error");
            } finally {
                confirmClearBtn.disabled = false;
            }
        });
    }
}

function updateDashboardStats(stats) {
    setText("dashTotal", stats.total_scans);
    setText("dashLegit", stats.legitimate_count);
    setText("dashSuspicious", stats.suspicious_count);
    setText("dashPhishing", stats.phishing_count);
    setText("dashHighRisk", stats.high_risk_count ?? stats.phishing_count);
    setText("dashAvgRisk", stats.average_risk_score);

    const total = stats.total_scans > 0 ? stats.total_scans : 0;
    const legitPct = total ? ((stats.legitimate_count / total) * 100).toFixed(1) : "0";
    const suspPct = total ? ((stats.suspicious_count / total) * 100).toFixed(1) : "0";
    const phishPct = total ? ((stats.phishing_count / total) * 100).toFixed(1) : "0";

    setText("pctLegit", `${legitPct}%`);
    setText("pctSuspicious", `${suspPct}%`);
    setText("pctPhishing", `${phishPct}%`);

    const barLegit = document.getElementById("barLegit");
    const barSusp = document.getElementById("barSuspicious");
    const barPhish = document.getElementById("barPhishing");
    if (barLegit) barLegit.style.width = `${legitPct}%`;
    if (barSusp) barSusp.style.width = `${suspPct}%`;
    if (barPhish) barPhish.style.width = `${phishPct}%`;

    const clearBtn = document.getElementById("clearHistoryBtn");
    if (clearBtn) clearBtn.disabled = stats.total_scans === 0;

    const recentList = document.getElementById("recentActivityList");
    if (recentList) {
        recentList.innerHTML = "";
        const items = Array.isArray(stats.recent_activity) ? stats.recent_activity : [];
        if (items.length === 0) {
            const li = document.createElement("li");
            li.className = "empty-recent";
            li.textContent = "No scans recorded yet. Scan a URL on the home page to see live activity.";
            recentList.appendChild(li);
        } else {
            items.forEach((item) => {
                const li = document.createElement("li");
                li.className = "recent-item";

                const wrap = document.createElement("div");
                wrap.className = "recent-item-url";
                const code = document.createElement("code");
                code.textContent = item.submitted_url;
                const time = document.createElement("span");
                time.className = "recent-time";
                time.textContent = item.scanned_at;
                wrap.appendChild(code);
                wrap.appendChild(time);

                const pill = document.createElement("span");
                const lvl = (item.risk_level || "low").toLowerCase();
                pill.className = `risk-pill risk-${lvl}`;
                pill.textContent = `${item.risk_score}/100`;

                li.appendChild(wrap);
                li.appendChild(pill);
                recentList.appendChild(li);
            });
        }
    }
}

/* ==========================================================================
   Helpers
   ========================================================================== */
function setText(elementId, value) {
    const el = document.getElementById(elementId);
    if (el) el.textContent = value === undefined || value === null ? "" : String(value);
}

function showAlert(el, message, type) {
    if (!el) return;
    el.textContent = message;
    el.className = `alert-banner alert-${type}`;
}

function hideAlert(el) {
    if (!el) return;
    el.textContent = "";
    el.className = "alert-banner hidden";
}
