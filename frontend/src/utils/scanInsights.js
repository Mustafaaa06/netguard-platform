export function normalizeScan(scan) {
  const target = scan.target || scan.target_url || scan.host || "Unknown Target";
  const resolvedIp = scan.resolved_ip || "N/A";
  const score = Number(scan.security_score ?? scan.score ?? 100);

  const rawPorts = scan.open_ports || scan.ports || [];
  const ports = Array.isArray(rawPorts)
    ? rawPorts.map((p) => (typeof p === "object" ? p.port : p)).filter(Boolean)
    : [];

  const openPortsCount =
    scan.open_ports_count !== undefined ? Number(scan.open_ports_count) : ports.length;

  const missingHeaders = Array.isArray(scan.missing_headers) ? scan.missing_headers : [];

  return {
    id: scan.id,
    target,
    resolvedIp,
    score,
    ports,
    openPortsCount,
    missingHeaders,
    createdAt: scan.created_at || scan.timestamp || new Date().toISOString(),
    raw: scan,
  };
}

// مقارنة كل فحص بالفحص السابق لنفس الدومين (Attack Surface Drift)
export function computeDriftMap(items = []) {
  const normalized = items.map(normalizeScan);
  const byTarget = {};

  normalized.forEach((item) => {
    if (!byTarget[item.target]) byTarget[item.target] = [];
    byTarget[item.target].push(item);
  });

  const driftMap = {};
  Object.values(byTarget).forEach((group) => {
    // ترتيب تصاعدي حسب ID أو التاريخ لمعرفة الفحص الأقدم والأحدث
    const sorted = [...group].sort((a, b) => Number(a.id) - Number(b.id));
    sorted.forEach((curr, idx) => {
      if (idx === 0) {
        driftMap[curr.id] = { isBaseline: true, scoreDelta: 0, portsDelta: 0 };
      } else {
        const prev = sorted[idx - 1];
        driftMap[curr.id] = {
          isBaseline: false,
          scoreDelta: curr.score - prev.score,
          portsDelta: curr.openPortsCount - prev.openPortsCount,
        };
      }
    });
  });

  return driftMap;
}

export function triggerAiAnalysis(scan) {
  const norm = normalizeScan(scan);
  window.dispatchEvent(
    new CustomEvent("netguard:analyze-scan", {
      detail: {
        target: norm.target,
        resolved_ip: norm.resolvedIp,
        score: norm.score,
        open_ports_count: norm.openPortsCount,
        ports: norm.ports,
        missing_headers: norm.missingHeaders,
      },
    })
  );
}

export function exportScanJson(scan) {
  const norm = normalizeScan(scan);
  const blob = new Blob([JSON.stringify(norm.raw, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `netguard-scan-${norm.id}-${norm.target.replace(/[^a-z0-9.-]/gi, "_")}.json`;
  a.click();
  URL.revokeObjectURL(url);
}

export function exportExecutivePdf(scan, drift = null) {
  const norm = normalizeScan(scan);
  const win = window.open("", "_blank", "width=900,height=700");
  if (!win) return;

  const driftHtml =
    drift && !drift.isBaseline
      ? `<p><strong>Attack Surface Drift:</strong> Score Change ${
          drift.scoreDelta >= 0 ? `+${drift.scoreDelta}` : drift.scoreDelta
        } | Open Ports Change: ${
          drift.portsDelta >= 0 ? `+${drift.portsDelta}` : drift.portsDelta
        }</p>`
      : `<p><strong>Scan Type:</strong> Baseline Reconnaissance Audit</p>`;

  win.document.write(`
    <!DOCTYPE html>
    <html>
    <head>
      <title>NetGuard Security Audit #${norm.id} - ${norm.target}</title>
      <style>
        body { font-family: Arial, sans-serif; color: #0f172a; padding: 32px; line-height: 1.5; }
        .header { border-bottom: 2px solid #0284c7; padding-bottom: 12px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: center; }
        .badge { background: #e0f2fe; color: #0369a1; padding: 6px 12px; border-radius: 6px; font-weight: bold; }
        .card { border: 1px solid #cbd5e1; border-radius: 8px; padding: 16px; margin-bottom: 16px; }
        h1 { margin: 0; font-size: 20px; }
        h2 { font-size: 15px; color: #0369a1; margin-top: 0; }
      </style>
    </head>
    <body>
      <div class="header">
        <div>
          <h1>NetGuard Executive Security Audit Report (#${norm.id})</h1>
          <small>Generated on ${new Date().toLocaleString()}</small>
        </div>
        <div><span class="badge">Security Score: ${norm.score} / 100</span></div>
      </div>
      <div class="card">
        <h2>Target & Network Telemetry</h2>
        <p><strong>Target Domain / Host:</strong> ${norm.target}</p>
        <p><strong>Resolved IP Address:</strong> ${norm.resolvedIp}</p>
        <p><strong>Detected Open Ports Count:</strong> ${norm.openPortsCount}</p>
        ${driftHtml}
      </div>
      <div class="card">
        <h2>Security Recommendations</h2>
        <ul>
          <li>Restrict administrative ports (SSH 22, RDP 3389) to trusted VPN IP ranges only.</li>
          <li>Enforce HTTPS (Port 443) with Strict-Transport-Security (HSTS) enabled.</li>
          <li>Configure Content-Security-Policy (CSP) and X-Frame-Options headers to prevent XSS and Clickjacking.</li>
        </ul>
      </div>
      <script>window.onload = () => { window.print(); };</script>
    </body>
    </html>
  `);
  win.document.close();
}