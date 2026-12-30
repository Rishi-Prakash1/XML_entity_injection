// DocForge front-end — view routing, convert (the attack surface), and batch queue.
const $ = (id) => document.getElementById(id);

/* ---------------- View routing ---------------- */
function showView(name) {
  const views = ["convert", "batch", "api", "docs"];
  if (!views.includes(name)) name = "convert";
  document.querySelectorAll(".view").forEach((v) =>
    v.classList.toggle("hidden", v.getAttribute("data-view") !== name));
  document.querySelectorAll(".top-nav a").forEach((a) =>
    a.classList.toggle("active", a.getAttribute("data-view") === name));
  if (location.hash.slice(1) !== name) history.replaceState(null, "", "#" + name);
}
document.querySelector(".top-nav").addEventListener("click", (e) => {
  const a = e.target.closest("[data-view]");
  if (a) { e.preventDefault(); showView(a.getAttribute("data-view")); }
});
window.addEventListener("hashchange", () => showView(location.hash.slice(1)));

/* ---------------- Convert (unchanged attack surface) ---------------- */
const drop = $("drop"), fileInput = $("file"), src = $("src");
$("browse").addEventListener("click", (e) => { e.preventDefault(); fileInput.click(); });
drop.addEventListener("click", () => fileInput.click());
["dragenter", "dragover"].forEach((ev) =>
  drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("hot"); }));
["dragleave", "drop"].forEach((ev) =>
  drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("hot"); }));

let pickedFile = null;
drop.addEventListener("drop", (e) => { if (e.dataTransfer.files[0]) { pickedFile = e.dataTransfer.files[0]; showPicked(); } });
fileInput.addEventListener("change", () => { if (fileInput.files[0]) { pickedFile = fileInput.files[0]; showPicked(); } });
function showPicked() {
  drop.querySelector(".dz-inner").innerHTML =
    `<div class="dz-icon">📄</div><p><strong>${pickedFile.name}</strong></p>` +
    `<p class="muted small">${(pickedFile.size/1024).toFixed(1)} KB · ready to process</p>`;
}

$("convert").addEventListener("click", async () => {
  const result = $("result"), pill = $("statusPill"), meta = $("meta"),
        warnWrap = $("warnWrap"), warn = $("warn");
  result.classList.remove("hidden");
  pill.textContent = "processing…"; pill.className = "status-pill";
  meta.innerHTML = ""; warnWrap.classList.add("hidden");

  try {
    let res;
    if (pickedFile) {
      const fd = new FormData();
      fd.append("document", pickedFile);
      res = await fetch("/api/convert.php", { method: "POST", body: fd });
    } else {
      res = await fetch("/api/convert.php", {
        method: "POST", headers: { "Content-Type": "application/xml" }, body: src.value,
      });
    }
    const data = await res.json();
    const ok = data.status === "processed";
    pill.textContent = ok ? "processed" : "error";
    pill.className = "status-pill " + (ok ? "ok" : "err");

    const rows = [];
    if (data.format) rows.push(["Format", data.format]);
    if (data.root) rows.push(["Root element", data.root]);
    if (data.elements != null) rows.push(["Elements", data.elements]);
    if (data.message) rows.push(["Message", data.message]);
    meta.innerHTML = rows.map(([k, v]) => `<dt>${k}</dt><dd>${String(v).replace(/</g,"&lt;")}</dd>`).join("");

    if (Array.isArray(data.warnings) && data.warnings.length) {
      warnWrap.classList.remove("hidden");
      warn.textContent = data.warnings.join("\n");
    }
  } catch (e) {
    pill.textContent = "error"; pill.className = "status-pill err";
    meta.innerHTML = `<dt>Error</dt><dd>${e}</dd>`;
  }
});

/* ---------------- Batch queue (client-side) ---------------- */
const TARGET_LABEL = { pdf: "→ PDF", png: "→ PNG", meta: "Inspect headers" };
let jobs = [];
function renderJobs() {
  const tb = $("jobs");
  if (!jobs.length) {
    tb.innerHTML = '<tr class="empty"><td colspan="4">No jobs queued yet.</td></tr>';
  } else {
    tb.innerHTML = jobs.map((j, i) => `
      <tr>
        <td class="doc">${j.name.replace(/</g,"&lt;")}</td>
        <td>${TARGET_LABEL[j.target] || j.target}</td>
        <td><span class="st ${j.status}">${j.status}</span></td>
        <td><button class="x" data-del="${i}" title="Remove">×</button></td>
      </tr>`).join("");
  }
  $("jobCount").textContent = `${jobs.length} job${jobs.length === 1 ? "" : "s"} queued`;
}
$("batchAdd").addEventListener("click", () => {
  const name = $("batchName").value.trim();
  if (!name) { $("batchName").focus(); return; }
  jobs.push({ name, target: $("batchTarget").value, status: "queued" });
  $("batchName").value = "";
  renderJobs();
});
$("batchName").addEventListener("keydown", (e) => { if (e.key === "Enter") $("batchAdd").click(); });
$("jobs").addEventListener("click", (e) => {
  const del = e.target.closest("[data-del]");
  if (del) { jobs.splice(+del.getAttribute("data-del"), 1); renderJobs(); }
});
$("batchRun").addEventListener("click", () => {
  jobs.forEach((j) => { j.status = "running"; });
  renderJobs();
  jobs.forEach((j, i) => setTimeout(() => { j.status = "done"; renderJobs(); }, 500 + i * 400));
});
renderJobs();

/* ---------------- Boot ---------------- */
showView(location.hash.slice(1) || "convert");
