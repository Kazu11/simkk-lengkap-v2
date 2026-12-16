"""Fine-tuning CodeBERT tiga kelas (aman, sqli, xss) dari CVEfixes, sesuai subbab 3.1.5-3.1.7 proposal.

Fungsi murni (data, split, metrik, bootstrap, McNemar) tidak butuh torch dan diuji offline.
Bagian pelatihan memuat torch/transformers hanya saat train() dipanggil (disarankan di Colab dengan GPU).
"""
from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent / "shared"))
from heuristic import predict_label  # noqa: E402
from preprocess import normalize_ws, strip_comments  # noqa: E402

LABELS = ["aman", "sqli", "xss"]
LABEL2ID = {l: i for i, l in enumerate(LABELS)}
CWE2LABEL = {"CWE-89": "sqli", "CWE-79": "xss"}
SEED = 42
MODEL_NAME = "microsoft/codebert-base"

# ---------------------------------------------------------------- data CVEfixes
QUERY = """
SELECT mc.method_change_id AS id, mc.code AS code, mc.before_change AS before_change,
       fc.programming_language AS lang, fc.filename AS filename,
       cc.cwe_id AS cwe, f.cve_id AS cve, f.repo_url AS repo
FROM method_change mc
JOIN file_change fc ON mc.file_change_id = fc.file_change_id
JOIN fixes f ON fc.hash = f.hash
JOIN cwe_classification cc ON f.cve_id = cc.cve_id
WHERE cc.cwe_id IN ('CWE-79','CWE-89') AND fc.programming_language IN ('PHP','JavaScript')
"""
EXPECTED = {"method_change": {"method_change_id", "file_change_id", "code", "before_change"},
            "file_change": {"file_change_id", "hash", "programming_language", "filename"},
            "fixes": {"cve_id", "hash", "repo_url"}, "cwe_classification": {"cve_id", "cwe_id"}}


# ------------------------------------------------- impor dump CVEfixes (hemat disk)
_NEED = {"method_change": ["method_change_id", "file_change_id", "code", "before_change"],
         "file_change": ["file_change_id", "hash", "programming_language", "filename"],
         "fixes": ["cve_id", "hash", "repo_url"],
         "cwe_classification": ["cve_id", "cwe_id"]}
_STARTERS = ("INSERT INTO", "CREATE ", "COMMIT", "BEGIN", "PRAGMA", "DELETE", "DROP", "ANALYZE", "END")
_NAME = r'(?:"([^"]+)"|`([^`]+)`|\[([^\]]+)\]|(\w+))'


def import_dump_filtered(zip_path: str, member: str, db_path: str, log=print, commit_every: int = 20000) -> dict:
    """Impor dump .sql.gz CVEfixes ke SQLite KECIL: hanya 4 tabel dan kolom yang dipakai QUERY.
    Kolom besar (kode seluruh berkas, diff) dan tabel lain dibuang saat dibaca, sehingga disk dan RAM hemat.
    Tidak butuh CLI sqlite3. Mengembalikan jumlah baris per tabel."""
    import gzip
    import os
    import re
    import time
    import zipfile

    re_cre = re.compile(r"^\s*CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?" + _NAME, re.I)
    re_ins = re.compile(r"^\s*INSERT\s+INTO\s+" + _NAME, re.I)
    tmp = db_path + ".part"
    if os.path.exists(tmp):
        os.remove(tmp)
    disk = sqlite3.connect(tmp, isolation_level=None)
    disk.execute("PRAGMA journal_mode=OFF")
    disk.execute("PRAGMA synchronous=OFF")
    mem = sqlite3.connect(":memory:", isolation_level=None)
    created, stats = set(), {t: 0 for t in _NEED}
    n = [0]
    t0 = time.time()
    disk.execute("BEGIN")

    def q(cols):
        return ", ".join('"%s"' % c for c in cols)

    def handle(stmt: str):
        head = stmt.lstrip()[:300]
        m = re_cre.match(head)
        if m:
            t = next(g for g in m.groups() if g)
            if t in _NEED:
                mem.execute(stmt)
                disk.execute('CREATE TABLE "%s" (%s)' % (t, q(_NEED[t])))
                created.add(t)
            return
        m = re_ins.match(head)
        if m:
            t = next(g for g in m.groups() if g)
            if t in created:
                mem.execute(stmt)
                cols = _NEED[t]
                rows = mem.execute('SELECT %s FROM "%s"' % (q(cols), t)).fetchall()
                disk.executemany('INSERT INTO "%s" (%s) VALUES (%s)' % (t, q(cols), ",".join("?" * len(cols))), rows)
                mem.execute('DELETE FROM "%s"' % t)
                stats[t] += len(rows)
        n[0] += 1
        if n[0] % commit_every == 0:
            disk.execute("COMMIT")
            disk.execute("BEGIN")
            log(f"  {n[0]} pernyataan dibaca, {int(time.time() - t0)} dtk, baris: {stats}")

    buf: list[str] = []
    with zipfile.ZipFile(zip_path) as z, z.open(member) as raw, \
            gzip.open(raw, "rt", encoding="utf-8", errors="replace", newline="") as f:
        for line in f:
            if not buf:
                if not line.strip() or line.startswith("--"):
                    continue
            elif line.startswith(_STARTERS) and sqlite3.complete_statement("".join(buf)):
                handle("".join(buf))
                buf = []
            buf.append(line)
        if buf and sqlite3.complete_statement("".join(buf)):
            handle("".join(buf))
    disk.execute("COMMIT")
    missing = [t for t in _NEED if t not in created]
    if missing:
        disk.close()
        raise RuntimeError(f"Tabel tidak ditemukan di dump: {missing}")
    for ddl in ('CREATE INDEX ix_fc_id ON file_change(file_change_id)', 'CREATE INDEX ix_fc_hash ON file_change(hash)',
                'CREATE INDEX ix_fx_hash ON fixes(hash)', 'CREATE INDEX ix_fx_cve ON fixes(cve_id)',
                'CREATE INDEX ix_cc_cve ON cwe_classification(cve_id)', 'CREATE INDEX ix_mc_fc ON method_change(file_change_id)'):
        disk.execute(ddl)
    disk.close()
    mem.close()
    os.replace(tmp, db_path)
    return stats


def inspect_schema(db_path: str):
    """Cetak tabel/kolom CVEfixes dan laporkan kolom yang tidak sesuai harapan. Jalankan dulu sebelum build."""
    con = sqlite3.connect(db_path)
    problems = []
    for t, cols in EXPECTED.items():
        have = {r[1] for r in con.execute(f"PRAGMA table_info({t})")}
        if not have:
            problems.append(f"tabel {t} tidak ada")
        elif cols - have:
            problems.append(f"tabel {t}: kolom hilang {sorted(cols - have)} (ada: {sorted(have)})")
    con.close()
    return problems


def load_cvefixes(db_path: str) -> pd.DataFrame:
    problems = inspect_schema(db_path)
    if problems:
        raise RuntimeError("Skema CVEfixes tidak sesuai: " + "; ".join(problems) + ". Sesuaikan QUERY.")
    con = sqlite3.connect(db_path)
    df = pd.read_sql_query(QUERY, con)
    con.close()
    return df


def build_dataset(raw: pd.DataFrame) -> pd.DataFrame:
    """Label: fungsi SEBELUM perbaikan = jenis CWE-nya; fungsi SESUDAH perbaikan = aman.
    Bersihkan komentar dan whitespace, buang kosong dan duplikat, buang kode yang berlabel bertentangan."""
    df = raw.copy()
    before = df["before_change"].astype(str).str.lower().isin(["true", "1"])
    df["label"] = np.where(before, df["cwe"].map(CWE2LABEL), "aman")
    df["code_clean"] = df["code"].fillna("").map(lambda c: normalize_ws(strip_comments(c)))
    df = df[df["code_clean"].str.len() > 0].copy()
    df["h"] = df["code_clean"].map(lambda c: hashlib.sha1(c.encode()).hexdigest())
    conflict = df.groupby("h")["label"].nunique()
    df = df[~df["h"].isin(conflict[conflict > 1].index)]
    df = df.drop_duplicates("h").reset_index(drop=True)
    df["y"] = df["label"].map(LABEL2ID)
    df["group"] = df["repo"].fillna("?")  # semua fungsi satu repositori (dan CVE-nya) berada di satu bagian split
    return df[["id", "code_clean", "label", "y", "lang", "cve", "repo", "group"]]


def load_dataset_streaming(db_path: str, chunksize: int = 20000, log=print) -> pd.DataFrame:
    """Hasil sama dengan build_dataset(load_cvefixes(db)) tetapi hemat RAM: baca per potongan, bersihkan,
    dedup dan buang kode berlabel bertentangan secara bertahap, dan tidak pernah menahan kolom `code` mentah."""
    problems = inspect_schema(db_path)
    if problems:
        raise RuntimeError("Skema CVEfixes tidak sesuai: " + "; ".join(problems) + ". Sesuaikan QUERY.")
    keep = ["id", "code_clean", "label", "y", "lang", "cve", "repo", "group"]
    first_label: dict[str, str] = {}
    conflict: set[str] = set()
    parts, n_raw = [], 0
    con = sqlite3.connect(db_path)
    try:
        for ch in pd.read_sql_query(QUERY, con, chunksize=chunksize):
            n_raw += len(ch)
            before = ch["before_change"].astype(str).str.lower().isin(["true", "1"])
            ch["label"] = np.where(before, ch["cwe"].map(CWE2LABEL), "aman")
            ch["code_clean"] = ch["code"].fillna("").map(lambda c: normalize_ws(strip_comments(c)))
            ch = ch.drop(columns=["code"])
            ch = ch[ch["code_clean"].str.len() > 0]
            ch["h"] = ch["code_clean"].map(lambda c: hashlib.sha1(c.encode()).hexdigest())
            keep_rows = []
            for h, lab in zip(ch["h"], ch["label"]):
                if h in first_label:
                    if first_label[h] != lab:
                        conflict.add(h)
                    keep_rows.append(False)
                else:
                    first_label[h] = lab
                    keep_rows.append(True)
            ch = ch[np.array(keep_rows, dtype=bool)]
            ch["y"] = ch["label"].map(LABEL2ID)
            ch["group"] = ch["repo"].fillna("?")
            parts.append(ch[keep + ["h"]])
            log(f"  dibaca {n_raw} baris, unik sementara {len(first_label)}")
    finally:
        con.close()
    df = pd.concat(parts, ignore_index=True) if parts else pd.DataFrame(columns=keep + ["h"])
    df = df[~df["h"].isin(conflict)].reset_index(drop=True)
    return df[keep]


def split_dataset(df: pd.DataFrame, seed: int = SEED, ratios=(0.8, 0.1, 0.1), big_share: float = 0.03, log=print):
    """Pembagian latih/validasi/uji 80:10:10 per KELOMPOK (repositori) dengan menjaga proporsi kelas.

    Tidak ada repositori yang terbelah antar bagian, kecuali repositori yang sangat besar (lebih dari `big_share`
    dari seluruh data): repositori itu dikelompokkan per CVE agar bagian validasi dan uji tidak kosong.
    Kelompok ditempatkan secara serakah (terbesar dulu) ke bagian yang paling kekurangan data per kelas,
    deterministik menurut `seed`. Mengembalikan (latih, validasi, uji)."""
    n = len(df)
    grp = df["group"].astype(str)
    size = grp.map(grp.value_counts())
    if "cve" in df.columns:
        big = size > big_share * n
        if big.any():
            log(f"  {grp[big].nunique()} repositori > {big_share:.0%} data dipecah per CVE: {sorted(grp[big].unique())[:5]}")
            grp = grp.where(~big, grp + "|" + df["cve"].astype(str))
    y = df["y"].to_numpy()
    k = len(LABELS)
    onehot = np.eye(k, dtype=float)[y]
    gm = pd.DataFrame(onehot, columns=range(k))
    gm["g"] = grp.to_numpy()
    counts = gm.groupby("g").sum()
    names = counts.index.to_numpy()
    mat = counts.to_numpy()
    rng = np.random.default_rng(seed)
    order = np.lexsort((rng.permutation(len(names)), -mat.sum(1)))   # terbesar dulu, seri diacak oleh seed
    target = np.outer(np.asarray(ratios, dtype=float), mat.sum(0))    # (bagian, kelas)
    cur = np.zeros_like(target)
    where = np.zeros(len(names), dtype=int)
    for i in order:
        cost = (((cur + mat[i]) - target) / np.maximum(target, 1.0)) ** 2
        cost = np.where((cur + mat[i]) > target, cost, -1e-9 * (target - cur - mat[i]))  # utamakan yang masih kurang
        j = int(np.argmin(cost.sum(1)))
        where[i] = j
        cur[j] += mat[i]
    part = pd.Series(where, index=names).reindex(grp.to_numpy()).to_numpy()
    out = [df[part == j].reset_index(drop=True) for j in range(3)]
    log("  ukuran bagian (latih/validasi/uji): " + "/".join(str(len(o)) for o in out))
    return out[0], out[1], out[2]


def class_weights(y) -> list[float]:
    y = np.asarray(y)
    n, k = len(y), len(LABELS)
    return [float(n / (k * max(1, (y == c).sum()))) for c in range(k)]


# ---------------------------------------------------------------- metrik
def macro_scores(y_true, y_pred):
    from sklearn.metrics import precision_recall_fscore_support

    p, r, f, _ = precision_recall_fscore_support(y_true, y_pred, labels=[0, 1, 2], average="macro", zero_division=0)
    return {"precision": float(p), "recall": float(r), "f1": float(f)}


def bootstrap_ci(y_true, y_pred, groups, n_boot: int = 1000, seed: int = SEED):
    """Interval kepercayaan 95% (persentil) dengan resampling per KELOMPOK repositori, bukan per sampel."""
    y_true, y_pred, groups = np.asarray(y_true), np.asarray(y_pred), np.asarray(groups)
    uniq = np.unique(groups)
    idx = {g: np.where(groups == g)[0] for g in uniq}
    rng = np.random.default_rng(seed)
    res = {"precision": [], "recall": [], "f1": []}
    for _ in range(n_boot):
        pick = rng.choice(uniq, size=len(uniq), replace=True)
        ii = np.concatenate([idx[g] for g in pick])
        s = macro_scores(y_true[ii], y_pred[ii])
        for k in res:
            res[k].append(s[k])
    return {k: (float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5))) for k, v in res.items()}


def mcnemar_exact(y_true, pred_a, pred_b):
    """Uji McNemar eksak (binomial, dua sisi) pada benar/salah per sampel. b: A benar & B salah; c: A salah & B benar."""
    y_true, a, b_ = np.asarray(y_true), np.asarray(pred_a), np.asarray(pred_b)
    ok_a, ok_b = a == y_true, b_ == y_true
    b, c = int((ok_a & ~ok_b).sum()), int((~ok_a & ok_b).sum())
    n = b + c
    if n == 0:
        return {"b": b, "c": c, "p": 1.0}
    k = min(b, c)
    p = min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n)
    return {"b": b, "c": c, "p": p}


def length_buckets(df: pd.DataFrame, y_pred, n_tokens) -> dict:
    """F1 makro untuk fungsi pendek (<=510 token) vs panjang (>510): mengukur dampak pemotongan 512 token."""
    y_pred, n_tokens = np.asarray(y_pred), np.asarray(n_tokens)
    out = {}
    for name, m in (("pendek", n_tokens <= 510), ("panjang", n_tokens > 510)):
        out[name] = {"n": int(m.sum()), **(macro_scores(df["y"].values[m], y_pred[m]) if m.sum() else {})}
    return out


# ---------------------------------------------------------------- pelatihan (butuh torch)
def train(train_df, val_df, out_dir: str, epochs: int = 3, batch: int = 8, grad_accum: int = 2, lr: float = 2e-5,
          wd: float = 0.01, warmup: float = 0.1, max_len: int = 512, seed: int = SEED):
    import inspect

    import torch
    from torch import nn
    from transformers import (AutoModelForSequenceClassification, AutoTokenizer, DataCollatorWithPadding, Trainer,
                              TrainingArguments, set_seed)

    set_seed(seed)
    tok = AutoTokenizer.from_pretrained(MODEL_NAME)
    model = AutoModelForSequenceClassification.from_pretrained(
        MODEL_NAME, num_labels=3, id2label=dict(enumerate(LABELS)), label2id=LABEL2ID)

    class DS(torch.utils.data.Dataset):
        """Tokenisasi per contoh saat dibutuhkan (bukan sekaligus di awal) agar RAM tetap kecil."""

        def __init__(self, d):
            self.x = list(d["code_clean"])
            self.y = [int(v) for v in d["y"]]

        def __len__(self):
            return len(self.y)

        def __getitem__(self, i):
            enc = tok(self.x[i], truncation=True, max_length=max_len)
            return {"input_ids": enc["input_ids"], "attention_mask": enc["attention_mask"], "labels": self.y[i]}

    w = torch.tensor(class_weights(train_df["y"]), dtype=torch.float)

    class WeightedTrainer(Trainer):  # cross-entropy berbobot kelas untuk data tidak seimbang
        def compute_loss(self, model, inputs, return_outputs=False, **kw):
            labels = inputs.pop("labels")
            out = model(**inputs)
            loss = nn.CrossEntropyLoss(weight=w.to(out.logits.device))(out.logits, labels)
            return (loss, out) if return_outputs else loss

    def metrics(p):
        return {"f1_macro": macro_scores(p.label_ids, p.predictions.argmax(-1))["f1"]}

    kw = dict(output_dir=out_dir, num_train_epochs=epochs, per_device_train_batch_size=batch, per_device_eval_batch_size=32,
              gradient_accumulation_steps=grad_accum, learning_rate=lr, weight_decay=wd,
              save_strategy="epoch", load_best_model_at_end=True, metric_for_best_model="f1_macro", greater_is_better=True,
              save_total_limit=1, seed=seed, fp16=torch.cuda.is_available(), report_to="none")
    params = inspect.signature(TrainingArguments.__init__).parameters
    if "warmup_ratio" in params:                      # transformers lama
        kw["warmup_ratio"] = warmup
    else:                                             # transformers baru: hitung langkah warmup sendiri (10% dari total langkah)
        import math
        steps = math.ceil(len(train_df) / (batch * grad_accum)) * epochs
        kw["warmup_steps"] = max(1, math.ceil(warmup * steps))
    key = "eval_strategy" if "eval_strategy" in inspect.signature(TrainingArguments.__init__).parameters else "evaluation_strategy"
    kw[key] = "epoch"
    tr = WeightedTrainer(model=model, args=TrainingArguments(**kw), train_dataset=DS(train_df), eval_dataset=DS(val_df),
                         data_collator=DataCollatorWithPadding(tok), compute_metrics=metrics)
    # lanjutkan otomatis dari checkpoint terakhir bila sesi Colab sebelumnya terputus
    ckpts = sorted(Path(out_dir).glob("checkpoint-*"), key=lambda q: int(q.name.split("-")[1]))
    tr.train(resume_from_checkpoint=str(ckpts[-1]) if ckpts else None)
    final = Path(out_dir) / "codebert-simkk"
    tr.save_model(str(final))
    tok.save_pretrained(str(final))
    json.dump(dict(enumerate(LABELS)), open(final / "labels.json", "w"))
    return tr, tok, final


def predict(model_dir: str, texts, max_len: int = 512, batch: int = 32):
    """Prediksi memakai model tersimpan; mengembalikan (id_kelas, keyakinan, jumlah_token_sebelum_pemotongan)."""
    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    tok = AutoTokenizer.from_pretrained(model_dir)
    model = AutoModelForSequenceClassification.from_pretrained(model_dir).eval()
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    model.to(dev)
    texts = list(texts)
    ids, conf = [], []
    for i in range(0, len(texts), batch):
        x = tok(texts[i:i + batch], truncation=True, max_length=max_len, padding=True, return_tensors="pt").to(dev)
        with torch.no_grad():
            p = torch.softmax(model(**x).logits, -1)
        ids += p.argmax(-1).tolist()
        conf += p.max(-1).values.tolist()
    ntok = [len(tok(t, add_special_tokens=False, truncation=False)["input_ids"]) for t in texts]
    return np.array(ids), np.array(conf), np.array(ntok)


def evaluate(model_dir: str, test_df: pd.DataFrame, out_json: str | None = None):
    """Evaluasi di data uji: metrik makro + CI bootstrap, pembanding heuristik, McNemar, dan dampak panjang kode."""
    from sklearn.metrics import classification_report, confusion_matrix

    y = test_df["y"].values
    pred, conf, ntok = predict(model_dir, test_df["code_clean"])
    heur = np.array([LABEL2ID[predict_label(c)] for c in test_df["code_clean"]])
    res = {
        "codebert": {"skor": macro_scores(y, pred), "ci95": bootstrap_ci(y, pred, test_df["group"]),
                     "confusion": confusion_matrix(y, pred, labels=[0, 1, 2]).tolist(),
                     "laporan": classification_report(y, pred, labels=[0, 1, 2], target_names=LABELS, zero_division=0, output_dict=True)},
        "heuristik": {"skor": macro_scores(y, heur), "ci95": bootstrap_ci(y, heur, test_df["group"]),
                      "confusion": confusion_matrix(y, heur, labels=[0, 1, 2]).tolist()},
        "mcnemar_codebert_vs_heuristik": mcnemar_exact(y, pred, heur),
        "dampak_panjang": length_buckets(test_df, pred, ntok),
        "persen_di_atas_510_token": float((ntok > 510).mean() * 100),
        "n_uji": int(len(test_df)),
    }
    if out_json:
        json.dump(res, open(out_json, "w"), indent=2, ensure_ascii=False)
    return res


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True, help="Jalur CVEfixes.db (SQLite)")
    ap.add_argument("--out", default="hasil")
    ap.add_argument("--inspect", action="store_true", help="Hanya periksa skema lalu keluar")
    a = ap.parse_args()
    if a.inspect:
        print(inspect_schema(a.db) or "Skema sesuai")
        sys.exit()
    data = build_dataset(load_cvefixes(a.db))
    tr_df, va_df, te_df = split_dataset(data)
    print(data["label"].value_counts().to_dict(), len(tr_df), len(va_df), len(te_df))
    _, _, final = train(tr_df, va_df, a.out)
    print(json.dumps(evaluate(str(final), te_df, f"{a.out}/evaluasi.json"), indent=2, ensure_ascii=False))
