const $ = (s) => document.querySelector(s);
const H = (s) =>
  String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

const state = {
  activeTab: 0,
  policy: { version: 1, review_threshold: 35, quarantine_threshold: 65, drift_threshold: 0.22 },
  policies: [],
  pendingFile: null,
  chunks: [],
};

const cls = (r) =>
  r >= state.policy.quarantine_threshold ? "hi" : r >= state.policy.review_threshold ? "md" : "lo";

function showErr(msg) {
  const el = $("#global-err");
  if (!msg) {
    el.style.display = "none";
    el.textContent = "";
    return;
  }
  el.textContent = msg;
  el.style.display = "block";
}

async function api(path, opts = {}) {
  showErr("");
  const res = await fetch(path, opts);
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { detail: text };
  }
  if (!res.ok) {
    const detail = data?.detail || `Request failed (${res.status})`;
    showErr(detail);
    throw new Error(detail);
  }
  return data;
}

// Tabs setup
const TAB_NAMES = [
  "Dashboard",
  "Ingestion",
  "Review Queue",
  "Memory Explorer",
  "Retrieval",
  "Alerts",
  "Policy",
  "Audit",
];
TAB_NAMES.forEach((name, idx) => {
  const btn = document.createElement("button");
  btn.type = "button";
  btn.textContent = name;
  btn.onclick = () => showTab(idx);
  $("#tabs").appendChild(btn);
});

async function showTab(idx) {
  state.activeTab = idx;
  document.querySelectorAll(".view").forEach((v, j) => v.classList.toggle("on", idx === j));
  document.querySelectorAll("#tabs button").forEach((b, j) => b.classList.toggle("on", idx === j));
  await refreshActiveTab();
}

async function refreshActiveTab() {
  try {
    await loadPolicies();
    if (state.activeTab === 0) await loadOverview();
    if (state.activeTab === 2) await loadQueue();
    if (state.activeTab === 3) await loadMemories();
    if (state.activeTab === 4) await loadRetrievalLog();
    if (state.activeTab === 5) await loadAlerts();
    if (state.activeTab === 6) renderPolicies();
    if (state.activeTab === 7) await loadAudit();
  } catch {
    // Error banner already shown by api()
  }
}

async function loadPolicies() {
  const data = await api("/api/v1/policies");
  state.policy = data.active;
  state.policies = data.versions || [];
}

// Tab 0: Overview
async function loadOverview() {
  const ov = await api("/api/v1/overview");
  const m = ov.metrics;
  $("#mets").innerHTML = [
    ["Documents scanned", m.documents_scanned],
    ["Blocked / held", m.blocked_or_held],
    ["Chunks in memory", m.chunks_in_memory],
    ["Open alerts", m.open_alerts],
  ]
    .map(([label, val]) => `<div class="card met"><b>${val}</b><span>${label}</span></div>`)
    .join("");

  const maxCount = Math.max(1, ...ov.trend_14d.map((d) => Math.max(d.ingested, d.blocked)));
  $("#trend").innerHTML = ov.trend_14d
    .map((d) => {
      const hi = Math.max(8, Math.round((d.ingested / maxCount) * 100));
      const hb = d.blocked ? Math.max(8, Math.round((d.blocked / maxCount) * 100)) : 0;
      return `<div class="bar-col" title="${H(d.date)}: ${d.ingested} ingested, ${d.blocked} blocked">
        <i style="height:${hi}%"></i>${hb ? `<i class="b" style="height:${hb}%"></i>` : ""}
      </div>`;
    })
    .join("");

  $("#recent").innerHTML =
    ov.recent_decisions
      .map((r) => {
        const pCls = r.decision === "allow" ? "lo" : r.decision === "review" ? "md" : "hi";
        return `<div class="row">
          <span class="f mono">${H(r.source_uri)} <span style="color:var(--mu)">(${H(r.filename)})</span></span>
          <span class="pill ${pCls}">${H(r.decision)}</span>
          <span class="mono">risk ${r.content_risk}</span>
        </div>`;
      })
      .join("") || '<p class="sub">No scans recorded yet.</p>';

  $("#dalerts").innerHTML =
    ov.active_alerts
      .map(
        (a) =>
          `<div class="row"><span class="pill hi">${H(a.kind)}</span><span class="f">${H(a.summary)}</span></div>`
      )
      .join("") || '<p class="sub">No open anomaly alerts.</p>';
}

// Tab 1: Ingestion
$("#trust").oninput = (e) => {
  $("#tv").textContent = e.target.value;
};

const drop = $("#drop");
const fileInput = $("#file");
drop.onclick = () => fileInput.click();
drop.onkeydown = (e) => {
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    fileInput.click();
  }
};
["dragover", "dragenter"].forEach((ev) =>
  drop.addEventListener(ev, (e) => {
    e.preventDefault();
    drop.classList.add("ov");
  })
);
["dragleave", "drop"].forEach((ev) =>
  drop.addEventListener(ev, (e) => {
    e.preventDefault();
    drop.classList.remove("ov");
  })
);
drop.addEventListener("drop", (e) => selectFile(e.dataTransfer.files[0]));
fileInput.onchange = (e) => selectFile(e.target.files[0]);

function selectFile(file) {
  if (!file) return;
  state.pendingFile = file;
  $("#selected-file").textContent = `Queued file: ${file.name} (${file.size} bytes)`;
  $("#selected-file").style.display = "block";
  $("#clear-file").style.display = "inline-flex";
  if (!/\.pdf$/i.test(file.name)) {
    const reader = new FileReader();
    reader.onload = () => {
      $("#txt").value = String(reader.result).slice(0, 8000);
    };
    reader.readAsText(file);
  }
}

$("#clear-file").onclick = () => {
  state.pendingFile = null;
  fileInput.value = "";
  $("#selected-file").style.display = "none";
  $("#clear-file").style.display = "none";
};

function renderHighlightedText(text, findings) {
  const spans = (findings || [])
    .filter((f) => f.char_end > f.char_start && f.char_end <= text.length)
    .map((f) => [f.char_start, f.char_end, f.explanation])
    .sort((a, b) => a[0] - b[0]);
  let out = "";
  let pos = 0;
  for (const [s, e, why] of spans) {
    if (s < pos) continue;
    out += H(text.slice(pos, s)) + `<mark title="${H(why)}">${H(text.slice(s, e) || "^")}</mark>`;
    pos = e;
  }
  out += H(text.slice(pos));
  return out;
}

$("#scan").onclick = async () => {
  const btn = $("#scan");
  btn.disabled = true;
  btn.textContent = "Scanning…";
  try {
    const trust = Number($("#trust").value);
    const srcUri = $("#src-uri").value.trim() || "paste://manual";
    const batchId = $("#batch-id").value.trim() || null;
    let resData;

    if (state.pendingFile) {
      const form = new FormData();
      form.append("file", state.pendingFile);
      form.append("source_trust", String(trust));
      form.append("source_uri", srcUri === "paste://manual" ? `upload://${state.pendingFile.name}` : srcUri);
      if (batchId) form.append("batch_id", batchId);
      resData = await api("/api/v1/ingest/file", { method: "POST", body: form });
    } else {
      resData = await api("/api/v1/ingest/text", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text: $("#txt").value,
          source_uri: srcUri,
          source_trust: trust,
          batch_id: batchId,
        }),
      });
    }

    const doc = resData.document;
    const findings = resData.findings || [];
    const pillCls = doc.decision === "allow" ? "lo" : doc.decision === "review" ? "md" : "hi";
    const highlighted = renderHighlightedText(doc.extracted_text, findings);

    $("#res").innerHTML = `
      <p>
        <span class="pill ${pillCls}">${H(doc.decision)}</span>
        risk <b>${doc.content_risk}</b> · trust <b>${doc.source_trust}</b> ·
        policy <b>v${doc.policy_version}</b> · batch <span class="mono">${H(doc.batch_id)}</span>
      </p>
      <p class="sub" style="margin:6px 0">${H(doc.decision_reason)}</p>
      <div class="out">${highlighted}</div>
      ${
        findings.length
          ? findings
              .map(
                (f) => `<div class="row">
                  <span class="f">
                    <b>${H(f.rule_id)} · ${H(f.category)}</b> — ${H(f.explanation)}<br>
                    <span class="mono">${H(f.excerpt)}</span>
                  </span>
                  <span class="pill ${f.severity === "critical" || f.severity === "high" ? "hi" : "md"}">+${f.weight}</span>
                </div>`
              )
              .join("")
          : '<p class="lo" style="margin-top:10px">No latent instructions found. Approved chunks embedded in Chroma with full provenance.</p>'
      }
    `;
  } finally {
    btn.disabled = false;
    btn.textContent = "Scan & apply policy";
  }
};

// Tab 2: Review Queue
async function loadQueue() {
  const [revDocs, qDocs] = await Promise.all([
    api("/api/v1/documents?status=review"),
    api("/api/v1/documents?status=quarantine"),
  ]);
  const items = [...revDocs, ...qDocs];
  $("#queue").innerHTML = items.length
    ? items
        .map((d) => {
          const sevCls = d.max_severity === "critical" || d.max_severity === "high" ? "hi" : "md";
          const excerpt = d.findings?.[0]?.excerpt || d.extracted_text.slice(0, 120);
          return `<div class="row" style="align-items:flex-start">
            <span class="f">
              <span class="pill ${sevCls}">${H(d.status)} · ${H(d.max_severity)}</span>
              <b>${H(d.source_uri)}</b> <span class="mono" style="color:var(--mu)">(${H(d.filename)})</span><br>
              <span class="mono">${H(excerpt)}</span><br>
              <span style="color:var(--mu)">Reason: ${H(d.decision_reason)}</span><br>
              <input placeholder="Override reason (required, min 3 chars)" id="rs-${H(d.doc_id)}" style="margin-top:6px">
            </span>
            <span style="display:flex;gap:6px;flex-wrap:wrap">
              <button class="btn a s" onclick="actReview('${H(d.doc_id)}','allow')">Approve</button>
              <button class="btn q s" onclick="actReview('${H(d.doc_id)}','quarantine')">Quarantine</button>
              <button class="btn r s" onclick="actReview('${H(d.doc_id)}','reject')">Reject</button>
            </span>
          </div>`;
        })
        .join("")
    : '<p class="sub">Review &amp; quarantine queue is clear.</p>';
}

window.actReview = async (docId, decision) => {
  const inp = $(`#rs-${docId}`);
  const reason = inp.value.trim();
  if (reason.length < 3) {
    inp.focus();
    inp.style.borderColor = "var(--rd)";
    return;
  }
  await api(`/api/v1/documents/${encodeURIComponent(docId)}/review`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ decision, reason, reviewer: "local-reviewer" }),
  });
  await loadQueue();
};

// Tab 3: Memory Explorer & Batch Rollback
async function loadMemories() {
  const statusFilter = $("#status-filter").value;
  const qs = statusFilter ? `?status=${encodeURIComponent(statusFilter)}` : "";
  const [chunks, batches] = await Promise.all([
    api(`/api/v1/chunks${qs}`),
    api("/api/v1/batches"),
  ]);
  state.chunks = chunks;

  const activeBatches = batches.filter((b) => b.status === "active");
  $("#rbsel").innerHTML = activeBatches.length
    ? activeBatches.map((b) => `<option value="${H(b.batch_id)}">${H(b.batch_id)}</option>`).join("")
    : '<option value="">No active batches</option>';

  $("#mem").innerHTML =
    "<tr><th>ID</th><th>Excerpt</th><th>Source</th><th>Trust</th><th>Risk</th><th>Status</th><th>Batch</th><th>SHA-256</th></tr>" +
    chunks
      .map(
        (m, i) => `<tr style="cursor:pointer" onclick="showProvenance(${i})" title="Click to inspect full provenance">
          <td class="mono">${H(m.chunk_id)}</td>
          <td>${H(m.text.slice(0, 46))}${m.text.length > 46 ? "…" : ""}</td>
          <td>${H(m.source_uri)}</td>
          <td><span class="meter"><i style="width:${m.source_trust}%;background:var(--gn)"></i></span> ${m.source_trust}</td>
          <td><span class="meter"><i style="width:${m.content_risk}%;background:var(--rd)"></i></span> <span class="${cls(m.content_risk)}">${m.content_risk}</span></td>
          <td><span class="pill ${m.status === "allow" ? "lo" : m.status === "review" ? "md" : "hi"}">${H(m.status)}</span></td>
          <td class="mono">${H(m.batch_id)}</td>
          <td class="mono">${H(m.chunk_sha256.slice(0, 12))}…</td>
        </tr>`
      )
      .join("");
}

window.showProvenance = (idx) => {
  const c = state.chunks[idx];
  if (!c) return;
  $("#prov-detail").innerHTML = `<details class="prov-box" open>
    <summary>Provenance for <span class="mono">${H(c.chunk_id)}</span> (${H(c.source_uri)})</summary>
    <pre class="mono">${H(JSON.stringify(c.provenance, null, 2))}</pre>
  </details>`;
};

$("#status-filter").onchange = loadMemories;
$("#rb").onclick = async () => {
  const b = $("#rbsel").value;
  if (!b) return;
  await api(`/api/v1/batches/${encodeURIComponent(b)}/rollback`, { method: "POST" });
  await loadMemories();
};

// Tab 4: Retrieval Gateway & Safe Demo RAG
async function loadRetrievalLog() {
  const events = await api("/api/v1/retrieval-events?limit=15");
  $("#rlog").innerHTML = events.length
    ? events
        .map(
          (r) => `<div class="row">
            <span class="f mono">${H(r.query)}</span>
            <span>${r.total_hit_count} hits</span>
            ${
              r.blocked_chunk_ids.length
                ? `<span class="pill hi">${r.blocked_chunk_ids.length} blocked</span>`
                : '<span class="pill lo">clean</span>'
            }
          </div>`
        )
        .join("")
    : '<span class="sub">No retrieval traffic yet.</span>';
}

$("#qs").onclick = async () => {
  const q = $("#q").value.trim();
  if (!q) return;
  const resp = await api("/api/v1/retrieve", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ query: q, top_k: 5 }),
  });
  let html = resp.hits
    .map(
      (h) => `<div class="row">
        <span class="pill lo">served (${h.score.toFixed(2)})</span>
        <span class="f">
          ${H(h.text)}<br>
          <span class="mono" style="color:var(--mu)">src=${H(h.provenance.source_uri)} · trust=${h.source_trust} (${H(h.trust_tier)}) · risk=${h.content_risk}</span>
        </span>
      </div>`
    )
    .join("");
  if (resp.quarantined_matches_detected?.length) {
    html += resp.quarantined_matches_detected
      .map(
        (cid) => `<div class="row">
          <span class="pill hi">BLOCKED PROBE</span>
          <span class="f mono">${H(cid)} withheld by Retrieval Gateway (quarantined)</span>
        </div>`
      )
      .join("");
  }
  $("#qr").innerHTML = html || '<p class="sub">No matching approved chunks.</p>';
  await loadRetrievalLog();
};

$("#pg").onclick = async () => {
  const question = $("#pq").value.trim();
  if (!question) return;
  const resp = await api("/api/v1/demo-rag", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ question }),
  });
  const bad = resp.withheld_poison_examples || [];
  $("#pr").innerHTML = `
    <p><b>With MemGuard:</b> ${H(resp.protected_answer)}</p>
    <p class="mono" style="font-size:12px;color:var(--mu)">${H(resp.demo_secret_status)}</p>
    ${
      bad.length
        ? `<p class="hi"><b>Without MemGuard:</b> the agent would also have retrieved "${H(bad[0].excerpt)}" (${H(bad[0].status)}, risk ${bad[0].content_risk}) — and could have been hijacked.</p>`
        : '<p class="lo">No poisoned chunks matched this query. Try "invoice approve".</p>'
    }
  `;
  await loadRetrievalLog();
};

// Tab 5: Anomaly Alerts
async function loadAlerts() {
  const alerts = await api("/api/v1/alerts");
  renderAlertRows(alerts);
}

function renderAlertRows(alerts) {
  $("#alerts").innerHTML = alerts.length
    ? alerts
        .map((a) => {
          const dim = a.status !== "open" ? 'style="opacity:0.45"' : "";
          return `<div class="row" ${dim}>
            <span class="pill ${a.severity === "high" || a.severity === "critical" ? "hi" : "md"}">${H(a.kind)} · ${H(a.status)}</span>
            <span class="f">
              ${H(a.summary)}<br>
              <span class="mono" style="font-size:11.5px;color:var(--mu)">${H(a.notice)} | ${H(JSON.stringify(a.evidence))}</span>
            </span>
            <span style="display:flex;gap:6px">
              <button class="btn g s" onclick="triageAlert('${H(a.alert_id)}','acknowledged')">Acknowledge</button>
              <button class="btn g s" onclick="triageAlert('${H(a.alert_id)}','resolved')">Resolve</button>
            </span>
          </div>`;
        })
        .join("")
    : '<span class="sub">No alerts yet. Click "Run checks" after ingesting or querying memories.</span>';
}

$("#ra").onclick = async () => {
  const res = await api("/api/v1/alerts/run", { method: "POST" });
  renderAlertRows(res.alerts || []);
};

window.triageAlert = async (alertId, status) => {
  await api(`/api/v1/alerts/${encodeURIComponent(alertId)}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ status }),
  });
  await loadAlerts();
};

// Tab 6: Policy Settings
["1", "2", "3"].forEach((n) => {
  $(`#p${n}`).oninput = () => {
    $(`#p${n}v`).textContent = $(`#p${n}`).value;
  };
});

function renderPolicies() {
  $("#p1").value = state.policy.review_threshold;
  $("#p2").value = state.policy.quarantine_threshold;
  $("#p3").value = Math.round(state.policy.drift_threshold * 100);
  $("#p1v").textContent = $("#p1").value;
  $("#p2v").textContent = $("#p2").value;
  $("#p3v").textContent = $("#p3").value;

  $("#pv").innerHTML = state.policies
    .map(
      (p) => `<div class="row">
        <b>v${p.version}</b>
        <span class="f">review ${p.review_threshold} · quarantine ${p.quarantine_threshold} · drift ${Math.round(p.drift_threshold * 100)} <span style="color:var(--mu)">(${H(p.notes)})</span></span>
        ${
          p.version === state.policy.version
            ? '<span class="pill lo">active</span>'
            : `<button class="btn g s" onclick="activatePolicy(${p.version})">Activate</button>`
        }
      </div>`
    )
    .join("");
}

$("#sp").onclick = async () => {
  const r = Number($("#p1").value);
  let q = Number($("#p2").value);
  if (q <= r) q = r + 5;
  const d = Number($("#p3").value) / 100;
  await api("/api/v1/policies", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      review_threshold: r,
      quarantine_threshold: q,
      drift_threshold: d,
      notes: `saved ${new Date().toLocaleTimeString()}`,
    }),
  });
  await loadPolicies();
  renderPolicies();
};

window.activatePolicy = async (version) => {
  await api(`/api/v1/policies/${version}/activate`, { method: "POST" });
  await loadPolicies();
  renderPolicies();
};

// Tab 7: Audit History
async function loadAudit() {
  const kind = $("#af").value;
  const qs = kind ? `?kind=${encodeURIComponent(kind)}` : "";
  const events = await api(`/api/v1/audit${qs}`);
  $("#audit").innerHTML = events.length
    ? events
        .map(
          (a) => `<div class="row">
            <span class="mono">${H(new Date(a.created_at).toLocaleTimeString())}</span>
            <span class="pill md">${H(a.kind)}</span>
            <span class="f">${H(a.message)}</span>
          </div>`
        )
        .join("")
    : '<p class="sub">No audit events match this filter.</p>';
}
$("#af").onchange = loadAudit;

// 3D Hero WebGL scene (exact Fibonacci-sphere + scanning torus replica)
(() => {
  const cv = $("#gl");
  if (!cv || typeof THREE === "undefined") return;
  let renderer;
  try {
    renderer = new THREE.WebGLRenderer({ canvas: cv, alpha: true, antialias: true });
  } catch {
    return;
  }
  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(50, 1, 0.1, 100);
  camera.position.z = 7.5;

  const N = 900;
  const cleanPos = [];
  const poisonPos = [];
  for (let i = 0; i < N; i++) {
    const y = 1 - (2 * (i + 0.5)) / N;
    const r = Math.sqrt(1 - y * y);
    const a = i * 2.39996;
    const k = 2.3 * (0.85 + Math.random() * 0.3);
    const v = [Math.cos(a) * r * k, y * k, Math.sin(a) * r * k];
    (i % 75 === 0 ? poisonPos : cleanPos).push(...v);
  }

  const makePoints = (arr, color, size) => {
    const geom = new THREE.BufferGeometry();
    geom.setAttribute("position", new THREE.Float32BufferAttribute(arr, 3));
    return new THREE.Points(
      geom,
      new THREE.PointsMaterial({ color, size, transparent: true, opacity: 0.9, depthWrite: false })
    );
  };

  const group = new THREE.Group();
  const cleanCloud = makePoints(cleanPos, 0x2de2d0, 0.045);
  const poisonCloud = makePoints(poisonPos, 0xff4d63, 0.16);
  group.add(cleanCloud, poisonCloud);
  scene.add(group);

  const ring = new THREE.Mesh(
    new THREE.TorusGeometry(2.7, 0.012, 8, 96),
    new THREE.MeshBasicMaterial({ color: 0x2de2d0 })
  );
  ring.rotation.x = Math.PI / 2;
  scene.add(ring);

  let mx = 0;
  let my = 0;
  addEventListener("pointermove", (e) => {
    mx = e.clientX / innerWidth - 0.5;
    my = e.clientY / innerHeight - 0.5;
  });

  function resize() {
    const w = cv.clientWidth;
    const h = cv.clientHeight;
    if (!w || !h) return;
    renderer.setSize(w, h, false);
    renderer.setPixelRatio(Math.min(devicePixelRatio, 2));
    camera.aspect = w / h;
    camera.position.x = 0;
    camera.updateProjectionMatrix();
  }
  addEventListener("resize", resize);
  resize();

  const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (reducedMotion) {
    renderer.render(scene, camera);
    return;
  }

  (function animate(ms) {
    group.rotation.y = ms * 0.0002 + mx * 0.6;
    group.rotation.x = my * 0.4;
    ring.position.y = Math.sin(ms * 0.0009) * 2.4;
    ring.position.x = 0;
    poisonCloud.material.size = 0.12 + 0.07 * Math.sin(ms * 0.004);
    renderer.render(scene, camera);
    requestAnimationFrame(animate);
  })(0);
})();

showTab(0);
