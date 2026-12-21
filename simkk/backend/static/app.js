"use strict";
// SIMKK: antarmuka web tanpa kerangka kerja. Semua teks dinamis dipasang lewat textContent (bukan innerHTML),
// sehingga isi kode temuan yang berpotensi berbahaya tidak pernah dieksekusi.
const $app = document.getElementById("app");
const STATUSES = ["Terbuka", "Diproses", "Diperbaiki", "False positive", "Risiko diterima"];
const NEED_REASON = ["False positive", "Risiko diterima"];
const LEVELS = ["Kritis", "Tinggi", "Sedang", "Rendah"];
let S = { token: null, user: null };
try { S.token = sessionStorage.getItem("simkk_token"); } catch (e) {}

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v == null) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "value") el.value = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of kids.flat()) if (c != null && c !== false) el.append(c.nodeType ? c : document.createTextNode(String(c)));
  return el;
}
const fmt = (iso) => iso ? new Date(iso).toLocaleString("id-ID", { dateStyle: "medium", timeStyle: "short" }) : "-";
const fmtDurasi = (d) => d == null ? "-" : d < 60 ? d.toFixed(1).replace(".", ",") + " dtk" : `${Math.floor(d / 60)} mnt ${Math.round(d % 60)} dtk`;
const PERIKSA = { "": "Belum diperiksa", benar: "Benar (TP)", salah: "Salah (FP)" };
const badge = (lvl) => h("span", { class: "badge r-" + lvl }, lvl);
function toast(msg) { const t = h("div", { class: "toast" }, msg); document.body.append(t); setTimeout(() => t.remove(), 3200 + msg.length * 60); }

async function api(path, opt = {}) {
  const headers = { ...(opt.headers || {}) };
  if (S.token) headers.Authorization = "Bearer " + S.token;
  if (opt.json !== undefined) { headers["Content-Type"] = "application/json"; opt.body = JSON.stringify(opt.json); }
  const r = await fetch("/api" + path, { method: opt.method || "GET", headers, body: opt.body });
  if (r.status === 401 && S.token && !path.startsWith("/auth/login")) { keluar(false); throw new Error("Sesi berakhir, silakan masuk lagi"); }
  if (opt.raw) return r;
  let data = null; try { data = await r.json(); } catch (e) {}
  if (!r.ok) throw new Error(typeof (data && data.detail) === "string" ? data.detail : (data && data.detail ? "Isian tidak valid" : (data && data.galat ? "Pemindaian gagal: " + data.galat : "Galat " + r.status)));
  return data;
}
function keluar(panggil = true) {
  if (panggil && S.token) api("/auth/logout", { method: "POST" }).catch(() => {});
  S = { token: null, user: null };
  try { sessionStorage.removeItem("simkk_token"); } catch (e) {}
  location.hash = "#/masuk"; render();
}
const isAdmin = () => S.user && S.user.peran === "admin";

// ---------- kerangka ----------
function shell(aktif, ...isi) {
  const nav = [["#/", "Dasbor", "dasbor"], ["#/mesin", "Mesin analisis", "mesin"]];
  if (isAdmin()) nav.push(["#/pengguna", "Pengguna", "pengguna"]);
  return h("div", {},
    h("header", { class: "top" }, h("a", { class: "logo", href: "#/" }, "SIMKK"),
      h("nav", {}, nav.map(([href, t, k]) => h("a", { href, class: aktif === k ? "on" : "" }, t))),
      h("span", { class: "who" }, `${S.user.nama} (${S.user.peran})`), h("button", { onclick: () => keluar() }, "Keluar")),
    h("main", {}, ...isi));
}
function mount(node) { $app.replaceChildren(node); window.scrollTo(0, 0); }
function banner() {
  return h("div", { class: "banner" }, h("b", {}, "Catatan: "), "keluaran model adalah indikasi untuk ditinjau manusia, bukan bukti kerentanan. Status “False positive” dan “Risiko diterima” wajib disertai alasan dan tercatat di riwayat.");
}

// ---------- masuk ----------
function pageLogin() {
  const err = h("div", { class: "err" });
  const nama = h("input", { autocomplete: "username", required: true }), sandi = h("input", { type: "password", autocomplete: "current-password", required: true });
  const f = h("form", { class: "card login", onsubmit: async (e) => {
    e.preventDefault(); err.textContent = "";
    try {
      const d = await api("/auth/login", { method: "POST", json: { nama: nama.value.trim(), sandi: sandi.value } });
      S.token = d.token; S.user = { nama: d.nama, peran: d.peran };
      try { sessionStorage.setItem("simkk_token", d.token); } catch (e2) {}
      location.hash = "#/"; render();
    } catch (x) { err.textContent = x.message; }
  } }, h("h1", {}, "SIMKK"), h("p", { class: "sub" }, "Sistem Informasi Manajemen Kerentanan Kode"),
    h("label", {}, "Nama pengguna"), nama, h("label", {}, "Sandi"), sandi, err, h("button", { class: "primary", style: "width:100%;margin-top:8px" }, "Masuk"));
  mount(f);
}

// ---------- dasbor ----------
async function pageDasbor() {
  const [projects, eng] = await Promise.all([api("/projects"), api("/engine")]);
  const tot = { Kritis: 0, Tinggi: 0, Sedang: 0, Rendah: 0 };
  projects.forEach(p => LEVELS.forEach(l => tot[l] += p.menurut_risiko[l]));
  const gateCls = { lulus: "g-lulus", gagal: "g-gagal", "belum dipindai": "g-belum" };
  const rows = projects.map(p => h("tr", { class: "klik", onclick: () => location.hash = "#/proyek/" + p.id },
    h("td", {}, h("b", {}, p.nama), h("div", { class: "muted small" }, "cabang " + p.branch)),
    h("td", {}, h("b", { class: gateCls[p.gate] }, p.gate.toUpperCase())),
    h("td", {}, p.temuan_aktif), h("td", {}, LEVELS.map(l => p.menurut_risiko[l] ? h("span", { class: "badge r-" + l, style: "margin-right:4px" }, `${l} ${p.menurut_risiko[l]}`) : null)),
    h("td", { class: "small" }, fmt(p.pemindaian_terakhir))));
  mount(shell("dasbor",
    h("div", { class: "toolbar" }, h("div", { style: "flex:1" }, h("h1", {}, "Dasbor"), h("p", { class: "sub", style: "margin:0" }, "Ringkasan kerentanan dan status security gate tiap proyek.")),
      isAdmin() && h("button", { class: "primary", onclick: formProyek }, "+ Proyek baru")),
    banner(),
    eng.cadangan ? h("div", { class: "banner" }, h("b", {}, "Mesin aktif: " + eng.aktif + ". "), "Model CodeBERT hasil fine-tuning belum terpasang di server ini; pemindaian memakai mesin cadangan. ", h("a", { href: "#/mesin" }, "Lihat detail")) : null,
    h("div", { class: "grid g4" }, [["Proyek", projects.length, ""], ...LEVELS.map(l => [l + " (aktif)", tot[l], "r-" + l])].map(([t, v, c]) =>
      h("div", { class: "card stat" }, h("b", { class: c }, v), h("span", {}, t)))),
    h("h2", {}, "Proyek"),
    projects.length ? h("table", {}, h("thead", {}, h("tr", {}, ["Proyek", "Security gate", "Temuan aktif", "Menurut risiko", "Pemindaian terakhir"].map(x => h("th", {}, x)))), h("tbody", {}, rows))
      : h("div", { class: "card muted" }, isAdmin() ? "Belum ada proyek. Klik “+ Proyek baru”." : "Belum ada proyek. Minta administrator menambahkannya.")));
}

function drawer(judul, ...isi) {
  const bg = h("div", { class: "drawer-bg" }), d = h("aside", { class: "drawer", role: "dialog", "aria-label": judul });
  const tutup = () => { bg.remove(); d.remove(); };
  bg.addEventListener("click", tutup);
  d.append(h("div", { class: "toolbar" }, h("h1", { style: "flex:1" }, judul), h("button", { onclick: tutup }, "Tutup")), ...isi.flat().filter(x => x != null && x !== false));
  document.body.append(bg, d);
  return tutup;
}

// Tabel yang dapat diurutkan: klik judul kolom untuk naik/turun. cols: [{label, val(row), num?}]
const RANK = { Kritis: 0, Tinggi: 1, Sedang: 2, Rendah: 3 };
function sortableTable(cols, data, renderRow, def) {
  let st = def || { i: -1, dir: 1 };
  const tbody = h("tbody", {}), tr = h("tr", {});
  const ths = cols.map((c, i) => { const th = h("th", { class: "sortable", tabindex: "0", role: "columnheader", onclick: () => ord(i), onkeydown: (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); ord(i); } } }, c.label, " ", h("span", { class: "arr" })); tr.append(th); return th; });
  function ord(i) { st = { i, dir: st.i === i ? -st.dir : 1 }; draw(); }
  function draw() {
    const rows = data.slice();
    if (st.i >= 0) { const c = cols[st.i]; rows.sort((a, b) => { const x = c.val(a), y = c.val(b); const r = typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y), "id", { numeric: true }); return r * st.dir || a.id - b.id; }); }
    tbody.replaceChildren(...rows.map(renderRow));
    ths.forEach((th, i) => { th.setAttribute("aria-sort", st.i === i ? (st.dir > 0 ? "ascending" : "descending") : "none"); th.querySelector(".arr").textContent = st.i === i ? (st.dir > 0 ? "▲" : "▼") : ""; });
  }
  draw();
  return h("table", {}, h("thead", {}, tr), tbody);
}

function field(label, input) { return h("div", {}, h("label", {}, label), input); }

function formProyek() {
  const err = h("div", { class: "err" });
  const i = { nama: h("input", { required: true }), path: h("input", { placeholder: "/data/repo/aplikasi (salinan read-only)" }), url: h("input", { placeholder: "https://github.com/pemilik/repo.git (opsional)" }),
    branch: h("input", { value: "master" }), token: h("input", { value: Array.from(crypto.getRandomValues(new Uint8Array(18))).map(b => b.toString(16).padStart(2, "0")).join("") }) };
  const tutup = drawer("Proyek baru", h("form", { onsubmit: async (e) => {
    e.preventDefault(); err.textContent = "";
    try {
      const d = await api("/projects", { method: "POST", json: { nama: i.nama.value.trim(), repo_path: i.path.value.trim(), repo_url: i.url.value.trim(), branch: i.branch.value.trim() || "master", token: i.token.value.trim() } });
      tutup(); location.hash = "#/proyek/" + d.id; toast("Proyek dibuat");
    } catch (x) { err.textContent = x.message; }
  } }, field("Nama proyek", i.nama), field("Folder repositori di server (dibaca saja)", i.path), field("atau URL repositori (clone dangkal sementara)", i.url),
    field("Cabang", i.branch), field("Token pipeline CI/CD (rahasia, min. 8 karakter)", i.token), err, h("button", { class: "primary" }, "Simpan")));
}

// ---------- proyek ----------
async function pageProyek(pid, tab) {
  const p = await api("/projects/" + pid);
  const tabs = [["temuan", "Temuan"], ["pemindaian", "Pemindaian"], ["evaluasi", "Evaluasi"], ["laporan", "Laporan"], ["integrasi", "Integrasi & pengaturan"]];
  const body = h("div", {});
  const gateCls = { lulus: "g-lulus", gagal: "g-gagal", "belum dipindai": "g-belum" };
  const btnScan = h("button", { class: "primary", onclick: async (ev) => {
    ev.target.disabled = true; ev.target.textContent = "Memindai…";
    try { const r = await api(`/projects/${pid}/scan`, { method: "POST" }); toast(`Pemindaian selesai: ${r.unit} unit diperiksa`); }
    catch (x) { toast(x.message); }
    render();
  } }, "Pindai sekarang");
  mount(shell("dasbor",
    h("p", { class: "small" }, h("a", { href: "#/" }, "← Dasbor")),
    h("div", { class: "toolbar" }, h("div", { style: "flex:1" }, h("h1", {}, p.nama),
      h("p", { class: "sub", style: "margin:0" }, "Security gate: ", h("b", { class: gateCls[p.gate] }, p.gate.toUpperCase()), ` · ${p.temuan_aktif} temuan aktif · pemindaian terakhir ${fmt(p.pemindaian_terakhir)}`)), btnScan),
    h("div", { class: "tabs" }, tabs.map(([k, t]) => h("a", { href: `#/proyek/${pid}/${k}`, class: tab === k ? "on" : "" }, t))), body));
  if (tab === "pemindaian") await tabPemindaian(body, pid);
  else if (tab === "evaluasi") await tabEvaluasi(body, p);
  else if (tab === "laporan") tabLaporan(body, p);
  else if (tab === "integrasi") await tabIntegrasi(body, p);
  else await tabTemuan(body, p);
}

async function tabTemuan(body, p) {
  const sel = (opts) => h("select", {}, h("option", { value: "" }, opts[0]), opts.slice(1).map(o => Array.isArray(o) ? h("option", { value: o[0] }, o[1]) : h("option", { value: o }, o)));
  const fR = sel(["Semua risiko", ...LEVELS]), fS = sel(["Semua status", ...STATUSES]), fJ = sel(["Semua jenis", ["sqli", "SQL injection"], ["xss", "XSS"]]), fA = sel(["Aktif dan tidak aktif", ["true", "Hanya aktif"], ["false", "Hanya tidak aktif"]]), fP = sel(["Semua pemeriksaan", ["belum", "Belum diperiksa"], ["benar", "Benar (TP)"], ["salah", "Salah (FP)"]]);
  fA.value = "true";
  const out = h("div", {});
  async function muat() {
    const q = new URLSearchParams(); [["risiko", fR], ["status", fS], ["jenis", fJ], ["aktif", fA], ["pemeriksaan", fP]].forEach(([k, el]) => el.value && q.set(k, el.value));
    const fs = await api(`/projects/${p.id}/findings?` + q);
    out.replaceChildren(fs.length ? sortableTable([
        { label: "Risiko", val: f => RANK[f.risiko] }, { label: "Jenis", val: f => f.jenis }, { label: "Lokasi", val: f => f.berkas + ":" + String(f.baris).padStart(6, "0") },
        { label: "Keyakinan", val: f => f.keyakinan }, { label: "Status", val: f => STATUSES.indexOf(f.status) }, { label: "Penugasan", val: f => f.penugasan || "" }, { label: "Pemeriksaan", val: f => ["", "benar", "salah"].indexOf(f.pemeriksaan) }], fs,
        f => h("tr", { class: "klik", onclick: () => detailTemuan(f.id, muat) },
          h("td", {}, badge(f.risiko)), h("td", {}, f.jenis), h("td", { class: "mono" }, `${f.berkas}:${f.baris}`, h("div", { class: "muted" }, f.unit)),
          h("td", {}, f.keyakinan.toFixed(2)), h("td", {}, f.status + (f.aktif ? "" : " (tidak aktif)")), h("td", {}, f.penugasan || "-"), h("td", {}, f.pemeriksaan ? h("span", { class: "chk c-" + f.pemeriksaan }, PERIKSA[f.pemeriksaan]) : h("span", { class: "muted" }, "-"))))
      : h("div", { class: "card muted" }, "Tidak ada temuan untuk filter ini. Jalankan pemindaian bila belum pernah."));
  }
  [fR, fS, fJ, fA, fP].forEach(el => el.addEventListener("change", muat));
  body.append(banner(), h("div", { class: "toolbar" }, fR, fS, fJ, fA, fP), out);
  await muat();
}

async function detailTemuan(fid, setelah) {
  const f = await api("/findings/" + fid);
  const err = h("div", { class: "err" });
  const st = h("select", {}, STATUSES.map(s => h("option", { value: s }, s))); st.value = f.status;
  const alasan = h("textarea", { rows: 2, placeholder: "Wajib untuk False positive / Risiko diterima" }, f.alasan || "");
  const tugas = h("input", { value: f.penugasan || "", placeholder: "Nama penanggung jawab" });
  const per = h("select", {}, Object.entries(PERIKSA).map(([v, t]) => h("option", { value: v }, t))); per.value = f.pemeriksaan || "";
  const catat = h("textarea", { rows: 2, placeholder: "Wajib bila Salah (FP): tulis alasan singkat, mis. berkas konfigurasi tanpa kueri SQL" }, f.catatan_pemeriksaan || "");
  const c = f.cuplikan || {}, hit = new Set(f.bukti || []);
  const kode = h("pre", { class: "code" }, (c.baris || []).map((ln, i) => h("div", { class: hit.has((c.mulai || 1) + i) ? "hit" : "" }, h("span", { class: "n" }, (c.mulai || 1) + i), h("span", { class: "t" }, ln))));
  const tutup = drawer(`Temuan #${f.id}`,
    h("p", {}, badge(f.risiko), " ", h("b", {}, f.jenis), h("span", { class: "muted" }, ` · keyakinan model ${f.keyakinan.toFixed(2)}`)),
    h("p", { class: "mono" }, `${f.berkas}:${f.baris}  (${f.unit})`),
    h("h2", {}, "Mengapa tingkat risikonya ini"), h("p", {}, f.penjelasan_risiko),
    h("h2", {}, "Penjelasan temuan"), f.alasan_deteksi.length ? h("div", { class: "expl" }, f.alasan_deteksi.map(x => typeof x === "string"
        ? h("p", {}, x) : h("div", { class: "ex" + (x.judul === "Status bukti" && x.isi.startsWith("Hanya") ? " warn" : "") }, h("b", {}, x.judul), h("p", {}, x.isi)))) : h("p", { class: "muted" }, "Tidak ada."),
    h("h2", {}, "Kode (baris bukti disorot)"), c.baris ? kode : h("p", { class: "muted" }, "Cuplikan tidak tersedia."), c.terpotong ? h("p", { class: "small muted" }, "Cuplikan dipotong pada 80 baris.") : null,
    h("h2", {}, "Tinjauan manusia"),
    h("form", { onsubmit: async (e) => {
      e.preventDefault(); err.textContent = "";
      if (NEED_REASON.includes(st.value) && !alasan.value.trim()) { err.textContent = "Alasan wajib diisi untuk status " + st.value; return; }
      if (per.value === "salah" && !catat.value.trim()) { err.textContent = "Catatan pemeriksaan wajib diisi bila hasilnya Salah (FP)"; return; }
      try { await api("/findings/" + fid, { method: "PATCH", json: { status: st.value, alasan: alasan.value, penugasan: tugas.value.trim(), pemeriksaan: per.value, catatan_pemeriksaan: catat.value } }); tutup(); toast("Tersimpan"); setelah(); }
      catch (x) { err.textContent = x.message; }
    } }, field("Status", st), field("Alasan", alasan), field("Penugasan", tugas),
      h("h2", {}, "Pemeriksaan manual (untuk evaluasi mesin)"), h("p", { class: "small muted" }, "Nilai berdasarkan kode, bukan berdasarkan keyakinan model. Benar (TP) = kerentanan nyata; Salah (FP) = positif palsu."),
      field("Hasil pemeriksaan", per), field("Catatan pemeriksaan", catat), f.diperiksa_oleh ? h("p", { class: "small muted" }, "Diperiksa oleh " + f.diperiksa_oleh) : null,
      err, h("button", { class: "primary", style: "margin-top:8px" }, "Simpan")),
    h("h2", {}, "Riwayat"), h("ul", { class: "hist" }, f.riwayat.map(r => h("li", {}, h("time", {}, fmt(r.waktu)), " · ", h("b", {}, r.pelaku), " · ", r.teks))));
}

async function tabPemindaian(body, pid) {
  const rows = await api(`/projects/${pid}/scans`);
  const rin = (s) => s.jumlah_temuan == null ? h("span", { class: "muted" }, "-") : h("span", {}, h("b", {}, s.jumlah_temuan), " ", ...LEVELS.map(l => s.per_risiko[l] ? h("span", { class: "badge r-" + l, style: "margin-right:3px" }, `${l} ${s.per_risiko[l]}`) : null));
  body.append(rows.length ? h("table", {}, h("thead", {}, h("tr", {}, ["#", "Waktu", "Pemicu", "Mesin", "Unit", "Durasi", "Temuan", "Status"].map(x => h("th", {}, x)))),
    h("tbody", {}, rows.map(s => h("tr", {}, h("td", {}, s.id), h("td", { class: "small" }, fmt(s.mulai)), h("td", {}, s.pemicu),
      h("td", {}, s.mesin, s.cadangan ? h("span", { class: "muted small" }, " (cadangan)") : null),
      h("td", {}, `${s.unit}` + (s.unit_terpotong ? ` (${s.unit_terpotong} dipotong 512 token)` : "")),
      h("td", {}, fmtDurasi(s.durasi_detik)), h("td", {}, rin(s)),
      h("td", {}, s.status === "gagal" ? h("span", { class: "g-gagal" }, "gagal: " + s.galat) : s.status))))) : h("div", { class: "card muted" }, "Belum ada pemindaian."));
}

async function tabEvaluasi(body, p) {
  const d = await api(`/projects/${p.id}/evaluasi`);
  const pres = (s) => s.presisi == null ? "-" : `${(s.presisi * 100).toFixed(1).replace(".", ",")}% (${(s.presisi_ci95[0] * 100).toFixed(0)}–${(s.presisi_ci95[1] * 100).toFixed(0)}%)`;
  async function unduh() {
    const r = await api(`/projects/${p.id}/evaluasi?format=csv`, { raw: true });
    if (!r.ok) return toast("Gagal membuat berkas");
    const a = h("a", { href: URL.createObjectURL(await r.blob()), download: `simkk-pemeriksaan-${p.id}.csv` }); document.body.append(a); a.click(); a.remove();
  }
  body.append(
    h("p", { class: "sub" }, `Diperiksa manual: ${d.diperiksa_total} dari ${d.temuan_aktif} temuan aktif. Buka sebuah temuan lalu isi “Pemeriksaan manual”.`),
    d.pemindaian.length ? h("table", {}, h("thead", {}, h("tr", {}, ["#", "Mesin", "Unit", "Durasi", "Temuan", "Diperiksa", "Benar (TP)", "Salah (FP)", "Presisi (CI 95%)"].map(x => h("th", {}, x)))),
      h("tbody", {}, d.pemindaian.map(s => h("tr", {}, h("td", {}, s.id), h("td", {}, s.mesin), h("td", {}, s.unit), h("td", {}, fmtDurasi(s.durasi_detik)),
        h("td", {}, s.jumlah_temuan == null ? "-" : s.jumlah_temuan), h("td", {}, s.jumlah_temuan == null ? "-" : s.diperiksa), h("td", {}, s.benar), h("td", {}, s.salah), h("td", {}, pres(s)))))) : h("div", { class: "card muted" }, "Belum ada pemindaian yang selesai."),
    h("p", { class: "small muted" }, d.catatan, " Pemindaian yang dibuat sebelum fitur ini tidak memiliki rincian (tanda -); pindai ulang tiap mesin sekali."),
    h("div", { class: "toolbar" }, h("h2", { style: "flex:1;margin:0" }, "Hasil pemeriksaan manual"), h("button", { onclick: unduh, disabled: !d.pemeriksaan.length }, "Unduh CSV (Tabel hasil pemeriksaan)")),
    d.pemeriksaan.length ? sortableTable([
      { label: "No", val: r => r.no }, { label: "Berkas", val: r => r.berkas }, { label: "Fungsi", val: r => r.fungsi }, { label: "Jenis", val: r => r.jenis }, { label: "Risiko", val: r => RANK[r.risiko] },
      { label: "Mesin", val: r => r.mesin }, { label: "Hasil", val: r => r.hasil }, { label: "Keterangan", val: r => r.keterangan }], d.pemeriksaan.map(r => ({ ...r, id: r.no })),
      r => h("tr", { class: "klik", onclick: () => detailTemuan(r.id, () => render()) }, h("td", {}, r.no), h("td", { class: "mono" }, `${r.berkas}:${r.baris}`), h("td", {}, r.fungsi), h("td", {}, r.jenis),
        h("td", {}, badge(r.risiko)), h("td", { class: "small" }, r.mesin), h("td", {}, r.hasil), h("td", { class: "small" }, r.keterangan || "-")))
      : h("div", { class: "card muted" }, "Belum ada temuan yang diperiksa."));
}

function tabLaporan(body, p) {
  const f = { dari: h("input", { type: "date" }), sampai: h("input", { type: "date" }),
    jenis: h("select", {}, h("option", { value: "" }, "Semua"), h("option", { value: "sqli" }, "SQL injection"), h("option", { value: "xss" }, "XSS")),
    status: h("select", {}, h("option", { value: "" }, "Semua"), STATUSES.map(s => h("option", { value: s }, s))) };
  const prev = h("div", {});
  const qs = (fmtx) => { const q = new URLSearchParams({ format: fmtx }); Object.entries(f).forEach(([k, el]) => el.value && q.set(k, el.value)); return q; };
  async function unduh(fmtx, nama) {
    const r = await api(`/projects/${p.id}/report?` + qs(fmtx), { raw: true });
    if (!r.ok) return toast("Gagal membuat laporan");
    const a = h("a", { href: URL.createObjectURL(await r.blob()), download: nama }); document.body.append(a); a.click(); a.remove();
  }
  async function lihat() {
    const r = await api(`/projects/${p.id}/report?` + qs("json"));
    prev.replaceChildren(h("h2", {}, "Laporan kerentanan: " + r.proyek.nama), h("p", { class: "small muted" }, "Dibuat " + fmt(r.dibuat) + (r.pemindaian_terakhir ? ` · mesin ${r.pemindaian_terakhir.mesin}` : "")),
      h("p", {}, `Temuan aktif ${r.temuan_aktif}: `, LEVELS.map(l => h("span", { class: "badge r-" + l, style: "margin-right:6px" }, `${l} ${r.menurut_risiko[l]}`))),
      h("p", { class: "small" }, "Menurut status: " + STATUSES.map(s => `${s} ${r.menurut_status[s]}`).join(" · ")),
      r.temuan.length ? sortableTable([
        { label: "#", val: t => t.id }, { label: "Lokasi", val: t => t.berkas + ":" + String(t.baris).padStart(6, "0") }, { label: "Jenis", val: t => t.jenis },
        { label: "Risiko", val: t => RANK[t.risiko] }, { label: "Status", val: t => STATUSES.indexOf(t.status) }, { label: "Penugasan", val: t => t.penugasan || "" }], r.temuan,
        t => h("tr", {}, h("td", {}, t.id), h("td", { class: "mono" }, `${t.berkas}:${t.baris}`), h("td", {}, t.jenis), h("td", {}, t.risiko), h("td", {}, t.status), h("td", {}, t.penugasan || "-"))) : h("p", { class: "muted" }, "Tidak ada temuan pada filter ini."),
      h("p", { class: "small muted" }, r.catatan));
  }
  body.append(h("div", { class: "card noprint" }, h("div", { class: "row" }, field("Dari tanggal", f.dari), field("Sampai tanggal", f.sampai), field("Jenis", f.jenis), field("Status", f.status)),
    h("div", { class: "toolbar", style: "margin:14px 0 0" }, h("button", { class: "primary", onclick: lihat }, "Tampilkan"), h("button", { onclick: () => unduh("csv", `simkk-laporan-${p.id}.csv`) }, "Unduh CSV"),
      h("button", { onclick: () => unduh("md", `simkk-laporan-${p.id}.md`) }, "Unduh Markdown"), h("button", { onclick: async () => { await lihat(); window.print(); } }, "Cetak / simpan PDF"))), prev);
  lihat();
}

async function tabIntegrasi(body, p) {
  const origin = location.origin;
  body.append(h("h2", { style: "margin-top:0" }, "Pipeline CI/CD (KF-08)"),
    h("div", { class: "card" }, h("p", { class: "small" }, "Pipeline memanggil ", h("code", { class: "k" }, `POST ${origin}/api/webhook/${p.id}`), " untuk memindai, lalu ", h("code", { class: "k" }, `GET ${origin}/api/projects/${p.id}/gate`),
      " untuk keputusan: HTTP 200 = lulus, HTTP 409 = gagal (ada temuan Kritis/Tinggi berstatus Terbuka/Diproses)."),
      isAdmin() ? h("pre", { class: "snip" }, `# contoh langkah pipeline (GitHub Actions / skrip shell)
curl -fsS -X POST ${origin}/api/webhook/${p.id} -H "Authorization: Bearer $SIMKK_TOKEN"
curl -fsS ${origin}/api/projects/${p.id}/gate -H "Authorization: Bearer $SIMKK_TOKEN"   # keluar non-nol bila 409`) : h("p", { class: "muted small" }, "Token pipeline hanya terlihat oleh administrator.")));
  if (!isAdmin()) return;
  const err = h("div", { class: "err" });
  const v = { nama: h("input", { value: p.nama }), path: h("input", { value: p.repo_path }), url: h("input", { value: p.repo_url }), branch: h("input", { value: p.branch }),
    token: h("input", { value: p.token }), mesin: h("select", {}, h("option", { value: "auto" }, "Otomatis (CodeBERT bila terpasang)"), h("option", { value: "heuristik" }, "Paksa heuristik source-sink")),
    gr: h("input", { value: p.github_repo, placeholder: "pemilik/repositori-privat" }), gb: h("input", { value: p.github_branch }), gp: h("input", { value: p.github_path }),
    auto: h("input", { type: "checkbox", style: "width:auto" }) };
  v.mesin.value = p.mesin; v.auto.checked = p.sync_otomatis;
  const sinkLog = h("div", {});
  async function muatLog() {
    const l = await api(`/projects/${p.id}/sync`);
    sinkLog.replaceChildren(l.length ? h("ul", { class: "hist" }, l.map(x => h("li", {}, h("time", {}, fmt(x.waktu)), " · ", h("b", { class: x.status === "berhasil" ? "ok" : "g-gagal" }, x.status), " · ", x.pesan, (x.tautan || []).filter(u => /^https:\/\/github\.com\//.test(u)).map(u => [" ", h("a", { href: u, target: "_blank", rel: "noopener noreferrer" }, "berkas")])))) : h("p", { class: "muted small" }, "Belum ada sinkronisasi."));
  }
  body.append(h("h2", {}, "Pengaturan proyek"), h("form", { class: "card", onsubmit: async (e) => {
    e.preventDefault(); err.textContent = "";
    try { await api("/projects/" + p.id, { method: "PATCH", json: { nama: v.nama.value, repo_path: v.path.value, repo_url: v.url.value, branch: v.branch.value, token: v.token.value, mesin: v.mesin.value,
      github_repo: v.gr.value.trim(), github_branch: v.gb.value.trim() || "main", github_path: v.gp.value.trim(), sync_otomatis: v.auto.checked } }); toast("Pengaturan disimpan"); render(); }
    catch (x) { err.textContent = x.message; }
  } }, h("div", { class: "row" }, field("Nama", v.nama), field("Cabang", v.branch)), h("div", { class: "row" }, field("Folder repositori (read-only)", v.path), field("URL repositori", v.url)),
    h("div", { class: "row" }, field("Token pipeline", v.token), field("Mesin analisis", v.mesin)),
    h("h2", {}, "Sinkronisasi ke GitHub privat (KF-09)"),
    h("p", { class: "small muted" }, "Yang dikirim hanya metadata temuan (berkas, unit, baris, risiko, status) sebagai simkk-laporan.json dan .md, tanpa isi kode. Token GitHub diatur di server lewat variabel SIMKK_GITHUB_TOKEN dan tidak disimpan di basis data."),
    h("div", { class: "row" }, field("Repositori tujuan", v.gr), field("Cabang tujuan", v.gb), field("Folder tujuan", v.gp)),
    h("label", {}, v.auto, " Sinkronkan otomatis setelah setiap pemindaian berhasil"), err,
    h("div", { class: "toolbar", style: "margin-top:12px" }, h("button", { class: "primary" }, "Simpan pengaturan"),
      h("button", { type: "button", onclick: async (ev) => { ev.target.disabled = true; try { const r = await api(`/projects/${p.id}/sync`, { method: "POST" }); toast(r.pesan); } catch (x) { toast(x.message); } ev.target.disabled = false; muatLog(); } }, "Sinkronkan sekarang"))),
    h("h3", {}, "Riwayat sinkronisasi"), sinkLog,
    h("h2", {}, "Zona hapus"), h("button", { class: "danger", onclick: async () => { if (confirm(`Hapus proyek “${p.nama}” beserta semua temuan dan riwayatnya?`)) { await api("/projects/" + p.id, { method: "DELETE" }); location.hash = "#/"; toast("Proyek dihapus"); } } }, "Hapus proyek"));
  muatLog();
}

// ---------- mesin ----------
async function pageMesin() {
  const e = await api("/engine");
  const row = (a, b, c, d) => h("tr", {}, h("td", {}, a), h("td", {}, b), h("td", {}, c), h("td", {}, d));
  mount(shell("mesin", h("h1", {}, "Mesin analisis"), h("p", { class: "sub" }, "Mesin yang dipakai setiap pemindaian tercatat di riwayat pemindaian."),
    h("div", { class: "card" }, h("p", {}, "Mesin aktif: ", h("b", {}, e.aktif)),
      h("p", { class: "small muted" }, e.model_ditemukan ? "Folder model ditemukan." : "Folder model CodeBERT belum ditemukan di server. Letakkan hasil fine-tuning (folder codebert-simkk) di backend/models/ atau atur SIMKK_MODEL_DIR, lalu mulai ulang server."),
      e.galat_muat ? h("p", { class: "g-gagal small" }, "Galat memuat model: " + e.galat_muat) : null),
    h("h2", {}, "Hasil evaluasi model pada data uji penulis"),
    h("p", { class: "small muted" }, "Sumber: fine-tuning CodeBERT di Kaggle pada CVEfixes v1.0.8, 3.368 fungsi uji (split per repositori). Angka ini adalah hasil nyata, bukan target."),
    h("table", {}, h("thead", {}, h("tr", {}, ["Metode", "Precision makro", "Recall makro", "F1 makro (CI 95%)"].map(x => h("th", {}, x)))),
      h("tbody", {}, row("CodeBERT (fine-tuned)", "0,389", "0,424", "0,377 (0,249–0,491)"), row("Heuristik source-sink", "0,677", "0,473", "0,494 (0,315–0,571)"), row("TF-IDF + regresi logistik", "-", "-", "0,418"))),
    h("div", { class: "banner", style: "margin-top:14px" }, h("b", {}, "Cara membaca: "), "pada data publik ini CodeBERT belum lebih baik daripada heuristik, dan selisihnya tidak signifikan secara statistik (interval kepercayaan saling tumpang). Karena itu SIMKK tidak memblokir pipeline dari keyakinan model semata: setiap temuan ditinjau manusia, keputusan dicatat, dan pengaturan proyek memungkinkan memaksa mesin heuristik.")));
}

// ---------- pengguna ----------
async function pagePengguna() {
  if (!isAdmin()) { location.hash = "#/"; return; }
  const us = await api("/users"), err = h("div", { class: "err" });
  const v = { n: h("input", { required: true }), s: h("input", { type: "password", minlength: 8, required: true }), p: h("select", {}, h("option", { value: "developer" }, "developer"), h("option", { value: "admin" }, "admin")) };
  mount(shell("pengguna", h("h1", {}, "Pengguna"), h("p", { class: "sub" }, "Admin mengelola proyek, repositori, dan pengguna. Developer menelusuri temuan dan memperbarui status."),
    h("table", {}, h("thead", {}, h("tr", {}, ["Nama", "Peran", "Status", ""].map(x => h("th", {}, x)))), h("tbody", {}, us.map(u => h("tr", {}, h("td", {}, u.nama), h("td", {}, u.peran), h("td", {}, u.aktif ? "aktif" : "nonaktif"),
      h("td", {}, h("button", { onclick: async () => { const s = prompt(`Sandi baru untuk ${u.nama} (min. 8 karakter):`); if (s) { try { await api(`/users/${u.id}/sandi`, { method: "PUT", json: { sandi: s } }); toast("Sandi diganti"); } catch (x) { toast(x.message); } } } }, "Ganti sandi"), " ",
        h("button", { onclick: async () => { try { await api(`/users/${u.id}/aktif?aktif=${!u.aktif}`, { method: "PUT" }); render(); } catch (x) { toast(x.message); } } }, u.aktif ? "Nonaktifkan" : "Aktifkan")))))),
    h("h2", {}, "Tambah pengguna"), h("form", { class: "card", onsubmit: async (e) => { e.preventDefault(); err.textContent = ""; try { await api("/users", { method: "POST", json: { nama: v.n.value.trim(), sandi: v.s.value, peran: v.p.value } }); toast("Pengguna ditambahkan"); render(); } catch (x) { err.textContent = x.message; } } },
      h("div", { class: "row" }, field("Nama pengguna", v.n), field("Sandi (min. 8 karakter)", v.s), field("Peran", v.p)), err, h("button", { class: "primary", style: "margin-top:10px" }, "Tambah"))));
}

// ---------- router ----------
async function render() {
  const hash = location.hash || "#/";
  if (!S.token) { if (hash !== "#/masuk") location.hash = "#/masuk"; return pageLogin(); }
  try {
    if (!S.user) S.user = await api("/auth/me");
    if (hash === "#/masuk") { location.hash = "#/"; return; }
    const m = hash.match(/^#\/proyek\/(\d+)(?:\/(\w+))?/);
    if (m) await pageProyek(+m[1], m[2] || "temuan");
    else if (hash === "#/mesin") await pageMesin();
    else if (hash === "#/pengguna") await pagePengguna();
    else await pageDasbor();
  } catch (x) { if (S.token) mount(shell("", h("div", { class: "card" }, h("b", { class: "g-gagal" }, "Terjadi kesalahan: "), x.message))); }
}
window.addEventListener("hashchange", render);
render();
