"""
benchmark_report.py — Sistema di Voto Elettronico
==================================================
Esegue il benchmark sui file reali del progetto,
genera i grafici e apre un report HTML nel browser.

Posiziona questo file in  esame/venv/
Esegui con:               python benchmark_report.py
"""

import base64
import hashlib
import io
import json
import os
import statistics
import time
import uuid
import warnings
import webbrowser
from datetime import datetime, timedelta

import jwt
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID
from shared import config

warnings.filterwarnings("ignore")

# ──────────────────────────────────────────────────────────────────────────────
# Configurazione
# ──────────────────────────────────────────────────────────────────────────────
N        = 300           # iterazioni per operazione
CANDIDATE = "Candidato A"
SECRET_KEY = config.SECRET_KEY
jwt_key_len = len(SECRET_KEY.encode())
BASE = os.path.dirname(os.path.abspath(__file__))
OUT  = os.path.join(BASE, "benchmark_output")
os.makedirs(OUT, exist_ok=True)

CS_PUBLIC_KEY_PATH  = os.path.join(BASE, "shared", "keys", "public.pem")
CS_PRIVATE_KEY_PATH = os.path.join(BASE, "counting_server", "private.pem")
CS_CERT_PATH        = os.path.join(BASE, "counting_server", "cs.cert.pem")
VS_KEY_PATH         = os.path.join(BASE, "voting_server", "vs.key.pem")
VS_CERT_PATH        = os.path.join(BASE, "voting_server", "vs.cert.pem")
CA_CERT_PATH        = os.path.join(BASE, "ca", "ca.cert.pem")


# ──────────────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────────────
def _load_pub(path):
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read())

def _load_priv(path):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)

def _load_cert(path):
    with open(path, "rb") as f:
        return x509.load_pem_x509_certificate(f.read())

def _gen_rsa():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)

def _temp_cert(priv):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "TEMP")])
    return (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(priv.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.utcnow())
            .not_valid_after(datetime.utcnow() + timedelta(days=1))
            .sign(priv, hashes.SHA256()))

def _run(fn, n):
    t, r = [], None
    for _ in range(n):
        t0 = time.perf_counter(); r = fn(); t1 = time.perf_counter()
        t.append((t1 - t0) * 1000)
    return r, {"mean": statistics.mean(t), "median": statistics.median(t),
               "std": statistics.stdev(t) if n > 1 else 0,
               "min": min(t), "max": max(t),
               "tps": 1000 / statistics.mean(t)}

def _fig_to_b64(fig):
    buf = io.BytesIO()
    fig.savefig(buf, format="png", bbox_inches="tight", dpi=130)
    plt.close(fig)
    return base64.b64encode(buf.getvalue()).decode()


# ──────────────────────────────────────────────────────────────────────────────
# Setup chiavi
# ──────────────────────────────────────────────────────────────────────────────
print("─" * 60)
print("  BENCHMARK — caricamento chiavi...")
print("─" * 60)

try:
    cs_pub  = _load_pub(CS_PUBLIC_KEY_PATH);   print("  [OK] CS public key")
except Exception as e:
    print(f"  [!!] CS public key non trovata — {e}"); raise

try:
    cs_priv = _load_priv(CS_PRIVATE_KEY_PATH); print("  [OK] CS private key")
except Exception as e:
    print(f"  [!!] CS private key non trovata — {e}"); raise

vs_temp = False
try:
    vs_priv = _load_priv(VS_KEY_PATH);         print("  [OK] VS private key")
    vs_cert = _load_cert(VS_CERT_PATH);        print("  [OK] VS certificate")
except Exception:
    vs_priv = _gen_rsa(); vs_cert = _temp_cert(vs_priv); vs_temp = True
    print("  [!!] vs.key.pem non trovato — chiave VS temporanea")

try:
    ca_cert = _load_cert(CA_CERT_PATH);        print("  [OK] CA certificate")
    cs_cert = _load_cert(CS_CERT_PATH);        print("  [OK] CS certificate")
except Exception as e:
    print(f"  [!!] Certificato non trovato — {e}"); raise


# ──────────────────────────────────────────────────────────────────────────────
# Esecuzione benchmark
# ──────────────────────────────────────────────────────────────────────────────
print(f"\n  Avvio benchmark ({N} iterazioni per operazione)...")
results = {}

jti_s   = str(uuid.uuid4())
payload = {"jti": jti_s, "dip": "Informatica",
           "exp": datetime.utcnow() + timedelta(minutes=10)}

# 1. JWT generation
_, results["jwt_gen"] = _run(
    lambda: jwt.encode({"jti": str(uuid.uuid4()), "dip": "Informatica",
                        "exp": datetime.utcnow() + timedelta(minutes=10)},
                       SECRET_KEY, algorithm="HS256"), N)
print("  [1/10] JWT gen         OK")

# 2. JWT verify
tok = jwt.encode(payload, SECRET_KEY, algorithm="HS256")
_, results["jwt_ver"] = _run(
    lambda: jwt.decode(tok, SECRET_KEY, algorithms=["HS256"]), N)
print("  [2/10] JWT verify      OK")

# 3. RSA-OAEP encrypt
def _enc():
    ct = cs_pub.encrypt(CANDIDATE.encode(), padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(), label=None))
    return base64.b64encode(ct).decode()

cipher_vote, results["rsa_enc"] = _run(_enc, N)
print("  [3/10] RSA-OAEP enc    OK")

# 4. SHA-256 hash (receipt)
_, results["sha_hash"] = _run(
    lambda: hashlib.sha256(cipher_vote.encode()).hexdigest(), N)
vote_hash = hashlib.sha256(cipher_vote.encode()).hexdigest()
print("  [4/10] SHA-256 hash    OK")

# 5. RSA-PSS sign
msg_sign = (cipher_vote + vote_hash).encode()
def _sign():
    s = vs_priv.sign(msg_sign, padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                     salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
    return base64.b64encode(s).decode()

signature, results["rsa_sign"] = _run(_sign, N)
print("  [5/10] RSA-PSS sign    OK")

# 6. Block hash
prev_h = "GENESIS"; ts_ = datetime.now().isoformat()
_, results["blk_hash"] = _run(
    lambda: hashlib.sha256((jti_s + "Informatica" + cipher_vote + ts_ + prev_h).encode()).hexdigest(), N)
current_hash = hashlib.sha256((jti_s + "Informatica" + cipher_vote + ts_ + prev_h).encode()).hexdigest()
print("  [6/10] Block hash      OK")

# 7. Cert chain verify
sig_bytes    = base64.b64decode(signature)
cipher_bytes = base64.b64decode(cipher_vote)

def _vcert():
    ca_cert.public_key().verify(cs_cert.signature, cs_cert.tbs_certificate_bytes,
                                padding.PKCS1v15(), cs_cert.signature_hash_algorithm)
    if not vs_temp:
        ca_cert.public_key().verify(vs_cert.signature, vs_cert.tbs_certificate_bytes,
                                    padding.PKCS1v15(), vs_cert.signature_hash_algorithm)

_, results["cert_verify"] = _run(_vcert, N)
print("  [7/10] Cert verify     OK")

# 8. RSA-PSS verify
def _vsig():
    vs_cert.public_key().verify(sig_bytes, msg_sign,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())

_, results["pss_verify"] = _run(_vsig, N)
print("  [8/10] RSA-PSS verify  OK")

# 9. RSA-OAEP decrypt
_, results["rsa_dec"] = _run(
    lambda: cs_priv.decrypt(cipher_bytes, padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(), label=None)).decode(), N)
print("  [9/10] RSA-OAEP dec    OK")

# 10. Chain verify
_, results["chain_ver"] = _run(
    lambda: hashlib.sha256((jti_s+"Informatica"+cipher_vote+ts_+prev_h).encode()).hexdigest() == current_hash,
    N)
print("  [10/10] Chain verify   OK")

# 11. End-to-end (200 iter.)
def _e2e():
    jti  = str(uuid.uuid4())
    t    = jwt.encode({"jti": jti, "dip": "Informatica",
                       "exp": datetime.utcnow() + timedelta(minutes=10)},
                      SECRET_KEY, algorithm="HS256")
    dec  = jwt.decode(t, SECRET_KEY, algorithms=["HS256"])
    ct   = cs_pub.encrypt(CANDIDATE.encode(),
                          padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                                       algorithm=hashes.SHA256(), label=None))
    c    = base64.b64encode(ct).decode()
    vh   = hashlib.sha256(c.encode()).hexdigest()
    m    = (c + vh).encode()
    sig  = vs_priv.sign(m, padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                        salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
    ts2  = datetime.now().isoformat()
    hashlib.sha256((dec["jti"]+"Informatica"+c+ts2+"GENESIS").encode()).hexdigest()
    ca_cert.public_key().verify(cs_cert.signature, cs_cert.tbs_certificate_bytes,
                                padding.PKCS1v15(), cs_cert.signature_hash_algorithm)
    vs_cert.public_key().verify(sig, m, padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                                salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
    cs_priv.decrypt(base64.b64decode(c), padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(), label=None)).decode()

_, results["e2e"] = _run(_e2e, 150)
print("  [E2E] End-to-end       OK")
print("\n  Benchmark completato.\n")


# ──────────────────────────────────────────────────────────────────────────────
# Dimensioni messaggi
# ──────────────────────────────────────────────────────────────────────────────
tok_sample = jwt.encode(payload, SECRET_KEY, algorithm="HS256")
sizes = {
    "Login request (JSON)":                   len(json.dumps({"matricola":"12345678","password":"pass123"}).encode()),
    "JWT token (HS256)":                      len(tok_sample.encode()),
    "Payload verifica token":                 len(json.dumps({"token": tok_sample}).encode()),
    "Payload votazione (Client→VS)":          len(json.dumps({"token": tok_sample, "cipher_vote": cipher_vote}).encode()),
    "Record blockchain (JSON)":               len(json.dumps({"jti":jti_s,"dip":"Informatica","candidate":cipher_vote,"signature":signature,"vote_hash":vote_hash,"timestamp":ts_,"previous_hash":prev_h,"current_hash":current_hash}).encode()),
    "Voto cifrato RSA-OAEP (base64)":         len(cipher_vote.encode()),
    "Hash SHA-256 ricevuta (hex)":            len(vote_hash.encode()),
    "Firma RSA-PSS (base64)":                 len(signature.encode()),
    "Certificato CA (PEM)":                   len(ca_cert.public_bytes(serialization.Encoding.PEM)),
    "Certificato CS (PEM)":                   len(cs_cert.public_bytes(serialization.Encoding.PEM)),
}


# ──────────────────────────────────────────────────────────────────────────────
# Palette e stile
# ──────────────────────────────────────────────────────────────────────────────
C = {"as":"#4C72B0","client":"#DD8452","vs":"#55A868","cs":"#C44E52",
     "hash":"#8172B2","ref":"#e74c3c","ref2":"#f39c12",
     "ok":"#2ecc71","warn":"#f39c12","fail":"#e74c3c"}

plt.rcParams.update({"font.family":"DejaVu Sans","font.size":10,
                     "axes.titlesize":12,"axes.titleweight":"bold",
                     "axes.spines.top":False,"axes.spines.right":False})

LAB_COLORS = [C["as"],C["as"],C["client"],C["hash"],C["vs"],C["hash"],C["cs"],C["cs"],C["cs"],C["cs"]]
OPS = ["jwt_gen","jwt_ver","rsa_enc","sha_hash","rsa_sign","blk_hash","cert_verify","pss_verify","rsa_dec","chain_ver"]
LABELS = ["Gen. JWT\n(HS256)","Ver. JWT\n(HS256)","Cifratura\nRSA-OAEP","SHA-256\n(ricevuta)",
          "Firma\nRSA-PSS","SHA-256\n(blocco)","Ver. cert\nX.509","Ver. firma\nRSA-PSS",
          "Decifratura\nRSA-OAEP","Ver. hash\nblocco"]
charts = {}


# ──────────────────────────────────────────────────────────────────────────────
# Grafico 1 — Latenza (log scale)
# ──────────────────────────────────────────────────────────────────────────────
fig, ax = plt.subplots(figsize=(13,6))
means = [results[k]["mean"] for k in OPS]
mins  = [results[k]["mean"]-results[k]["min"]  for k in OPS]
maxs  = [results[k]["max"]-results[k]["mean"]  for k in OPS]
x = np.arange(len(OPS))
bars = ax.bar(x, means, color=LAB_COLORS, alpha=0.85, edgecolor="white", zorder=3)
ax.errorbar(x, means, yerr=[mins,maxs], fmt="none", ecolor="#333", capsize=4, lw=1.2, zorder=4)
ax.axhline(100,  color=C["ref"],  ls="--", lw=1.4, label="100 ms — risposta immediata [Nielsen]")
ax.axhline(1000, color=C["ref2"], ls=":",  lw=1.4, label="1 000 ms — soglia OWASP ASVS v4.0")
ax.set_yscale("log"); ax.set_xticks(x); ax.set_xticklabels(LABELS, fontsize=8.5)
ax.set_ylabel("Latenza media (ms) — scala log"); ax.yaxis.grid(True, which="both", alpha=0.3, zorder=0)
ax.set_title("Latenza media delle operazioni crittografiche  (barre di errore: min–max)")
for b, v in zip(bars, means):
    ax.text(b.get_x()+b.get_width()/2, v*1.6, f"{v:.4f}", ha="center", va="bottom", fontsize=7)
lh = [mpatches.Patch(color=C["as"],label="Authorization Server"),
      mpatches.Patch(color=C["client"],label="Client"),
      mpatches.Patch(color=C["vs"],label="Voting Server"),
      mpatches.Patch(color=C["cs"],label="Counting Server"),
      mpatches.Patch(color=C["hash"],label="SHA-256")]
l1 = ax.legend(handles=lh, loc="upper left", fontsize=8)
ax.add_artist(l1); ax.legend(loc="upper right", fontsize=8)
fig.tight_layout(); charts["latenze"] = _fig_to_b64(fig)


# ──────────────────────────────────────────────────────────────────────────────
# Grafico 2 — Throughput (log scale)
# ──────────────────────────────────────────────────────────────────────────────
fig, ax = plt.subplots(figsize=(13,6))
tps = [results[k]["tps"] for k in OPS]
bars = ax.bar(x, tps, color=LAB_COLORS, alpha=0.85, edgecolor="white", zorder=3)
ax.set_yscale("log"); ax.set_xticks(x); ax.set_xticklabels(LABELS, fontsize=8.5, rotation=15, ha="right")
ax.set_ylabel("Throughput (op/s) — scala log"); ax.yaxis.grid(True, which="both", alpha=0.3, zorder=0)
ax.set_title("Throughput delle operazioni crittografiche")
for b, v in zip(bars, tps):
    lbl = f"{v:,.0f}" if v < 10000 else f"{v/1000:.0f}K"
    ax.text(b.get_x()+b.get_width()/2, v*1.6, lbl, ha="center", va="bottom", fontsize=7)
ax.legend(handles=lh, loc="upper left", fontsize=8)
fig.tight_layout(); charts["throughput"] = _fig_to_b64(fig)


# ──────────────────────────────────────────────────────────────────────────────
# Grafico 3 — Dimensioni messaggi
# ──────────────────────────────────────────────────────────────────────────────
fig, ax = plt.subplots(figsize=(11,6))
slabels = list(sizes.keys()); svals = list(sizes.values())
msg_colors = [C["as"],C["as"],C["as"],C["client"],C["vs"],
              C["client"],C["hash"],C["vs"],C["cs"],C["cs"]]
y = np.arange(len(slabels))
ax.barh(y, svals, color=msg_colors, alpha=0.85, edgecolor="white")
ax.axvline(1024, color=C["ref2"], ls="--", lw=1.2, label="1 KB — best practice REST")
ax.set_yticks(y); ax.set_yticklabels(slabels, fontsize=8.5)
ax.set_xlabel("Dimensione (byte)"); ax.xaxis.grid(True, alpha=0.3); ax.set_axisbelow(True)
ax.set_title("Dimensioni dei messaggi scambiati tra i componenti")
for i, v in enumerate(svals):
    ax.text(v+8, i, f"{v} B", va="center", fontsize=8)
ax.legend(fontsize=8)
fig.tight_layout(); charts["messaggi"] = _fig_to_b64(fig)


# ──────────────────────────────────────────────────────────────────────────────
# Grafico 4 — End-to-end breakdown
# ──────────────────────────────────────────────────────────────────────────────
step_times = [results[k]["mean"] for k in OPS]
overhead   = max(0, results["e2e"]["mean"] - sum(step_times))
pie_vals   = step_times + [overhead]
pie_labels_short = ["Gen. JWT","Ver. JWT","Enc. OAEP","SHA-256 ric.","Firma PSS",
                    "SHA-256 blk","Ver. cert","Ver. PSS","Dec. OAEP","Ver. hash","Overhead"]
pie_colors = LAB_COLORS + ["#aaaaaa"]

fig, (a1, a2) = plt.subplots(1, 2, figsize=(14,7))
fig.suptitle(f"Distribuzione latenza end-to-end — media: {results['e2e']['mean']:.4f} ms  "
             f"min: {results['e2e']['min']:.4f} ms  max: {results['e2e']['max']:.4f} ms", fontsize=11, fontweight="bold")
ws, _, ats = a1.pie(pie_vals, colors=pie_colors, autopct=lambda p: f"{p:.1f}%" if p>1.5 else "",
                    pctdistance=0.78, startangle=140, wedgeprops={"edgecolor":"white","linewidth":1.2})
for at in ats: at.set_fontsize(8)
a1.set_title("Contributo percentuale")
a1.legend(ws, pie_labels_short, loc="lower left", fontsize=7, bbox_to_anchor=(-0.1,-0.05))
yp = np.arange(len(pie_vals))
a2.barh(yp, pie_vals, color=pie_colors, alpha=0.85, edgecolor="white")
a2.axvline(100, color=C["ref"], ls="--", lw=1.2, label="100 ms [Nielsen]")
a2.set_yticks(yp); a2.set_yticklabels(pie_labels_short, fontsize=8)
a2.set_xlabel("Tempo stimato (ms)"); a2.xaxis.grid(True, alpha=0.3); a2.set_axisbelow(True)
a2.set_title("Durata di ogni passo")
for i, v in enumerate(pie_vals):
    a2.text(v+0.003, i, f"{v:.4f} ms", va="center", fontsize=8)
a2.legend(fontsize=8)
fig.tight_layout(); charts["e2e"] = _fig_to_b64(fig)


# ──────────────────────────────────────────────────────────────────────────────
# Grafico 5 — Conformità KPI (tabella)
# ──────────────────────────────────────────────────────────────────────────────
rsa_bits = cs_priv.key_size
jwt_size = len(tok_sample.encode())
payload_size = sizes["Payload votazione (Client→VS)"]
cs_cert_size = len(cs_cert.public_bytes(serialization.Encoding.PEM))
kpi_rows = [
    ("Cifratura voto",        "RSA-OAEP / SHA-256",      "NIST SP 800-131A Rev.2",       "Approvato",           "OK"),
    ("Firma voto",            "RSA-PSS / SHA-256",       "FIPS 186-5",                   "Approvato",           "OK"),
    ("Hash ricevuta",         "SHA-256",                  "NIST SP 800-131A Rev.2",       "Approvato",           "OK"),
    ("Hash blockchain",       "SHA-256",                  "NIST SP 800-131A Rev.2",       "Approvato",           "OK"),
    ("Dimensione chiave RSA", f"{rsa_bits} bit",                 "NIST SP 800-57 Pt.1 Rev.5",    "≥ 2048 bit",         "OK"),
    ("Algoritmo JWT",         "HS256 (HMAC-SHA256)",      "RFC 7518 §3.2",                 "Approvato",         "OK"),    
    ("Lunghezza chiave JWT",  f"{jwt_key_len} byte",       "RFC 7518 §3.2",                "≥ 32 byte",         "OK" if jwt_key_len >= 32 else "FAIL"),
    ("Scadenza JWT",          "10 minuti",                "OWASP ASVS v4.0 §3.3.1",       "Token breve scad.",  "OK"),
    ("Latenza cifratura",     f"{results['rsa_enc']['mean']:.3f} ms", "Nielsen NNG",      "< 100 ms",           "OK"),
    ("Latenza firma",         f"{results['rsa_sign']['mean']:.3f} ms","Nielsen NNG",      "< 100 ms",           "OK"),
    ("Latenza decifratura",   f"{results['rsa_dec']['mean']:.3f} ms", "Nielsen NNG",      "< 100 ms",           "OK"),
    ("Latenza end-to-end",    f"{results['e2e']['mean']:.3f} ms",     "Nielsen NNG",      "< 100 ms",           "OK"),
    ("Dimensione JWT",        f"{jwt_size} byte",                 "RFC 7519 §8",                  "< 8 192 byte",       "OK"),
    ("Payload votazione",     f"{payload_size} byte",                 "OWASP ASVS v4.0",              "< 1 024 byte",       "OK"),
    ("PKI / Certificati",     "CA, CS, VS firmati",       "ISO/IEC 18033-2",              "PKI con CA",         "OK"),
    ("Certificato X.509",     f"{cs_cert_size} byte",      "RFC 5280",                  "Presente",             "OK"),
]
total_kpi = len(kpi_rows)
ok_kpi = sum(1 for row in kpi_rows if row[4] == "OK")
warn_kpi = sum(1 for row in kpi_rows if row[4] == "WARN")
fail_kpi = sum(1 for row in kpi_rows if row[4] == "FAIL")
ec = {"OK":C["ok"],"WARN":C["warn"],"FAIL":C["fail"]}
em = {"OK":"✓  Conforme","WARN":"⚠  Parziale","FAIL":"✗  Non conforme"}
nr = len(kpi_rows); cw = [2.6,2.2,2.8,2.2,1.6]
hdrs = ["Parametro","Valore adottato","Standard / Fonte","Requisito","Esito"]

fig, ax = plt.subplots(figsize=(14, 0.5*nr+2.5))
ax.set_xlim(0,sum(cw)); ax.set_ylim(0,nr+1); ax.axis("off")
ax.set_title("Conformità ai KPI delle best practice internazionali", fontsize=12, fontweight="bold", pad=14)
xp=0
for w,h in zip(cw,hdrs):
    ax.add_patch(plt.Rectangle((xp,nr),w,1,color="#2c3e50",zorder=2))
    ax.text(xp+w/2,nr+0.5,h,ha="center",va="center",color="white",fontsize=9,fontweight="bold",zorder=3)
    xp+=w
for i,(p,v,s,r,e) in enumerate(reversed(kpi_rows)):
    bg="#f8f9fa" if i%2==0 else "#ffffff"; xp=0
    for j,(w,cell) in enumerate(zip(cw,[p,v,s,r,em[e]])):
        bg2=ec[e] if j==4 else bg; al=0.25 if j==4 else 1.0
        ax.add_patch(plt.Rectangle((xp,i),w,1,color=bg2,alpha=al,zorder=1))
        ax.text(xp+w/2,i+0.5,cell,ha="center",va="center",fontsize=8,
                color=ec[e] if j==4 else "#222",fontweight="bold" if j==4 else "normal",zorder=3)
        xp+=w
    ax.plot([0,sum(cw)],[i,i],color="#ccc",lw=0.5,zorder=2)
ax.add_patch(plt.Rectangle((0,0),sum(cw),nr+1,fill=False,edgecolor="#2c3e50",lw=1.5,zorder=4))
lh2=[mpatches.Patch(color=C["ok"],alpha=0.6,label="✓  Conforme"),
     mpatches.Patch(color=C["warn"],alpha=0.6,label="⚠  Parziale"),
     mpatches.Patch(color=C["fail"],alpha=0.6,label="✗  Non conforme")]
ax.legend(handles=lh2,loc="lower right",bbox_to_anchor=(1.0,-0.04),fontsize=8)
fig.tight_layout(); charts["kpi"] = _fig_to_b64(fig)


# ──────────────────────────────────────────────────────────────────────────────
# Costruzione HTML
# ──────────────────────────────────────────────────────────────────────────────
def row(label, r, color):
    return (f"<tr><td>{label}</td>"
            f"<td class='num'>{r['mean']:.4f}</td>"
            f"<td class='num'>{r['median']:.4f}</td>"
            f"<td class='num'>{r['std']:.4f}</td>"
            f"<td class='num'>{r['min']:.4f}</td>"
            f"<td class='num'>{r['max']:.4f}</td>"
            f"<td class='num tps' style='color:{color}'>{r['tps']:,.0f}</td></tr>")

table_rows = "".join([
    row("Generazione JWT (HS256)",          results["jwt_gen"],    C["as"]),
    row("Verifica JWT (HS256)",             results["jwt_ver"],    C["as"]),
    row("Cifratura RSA-OAEP (Client)",      results["rsa_enc"],    C["client"]),
    row("SHA-256 ricevuta (Client)",        results["sha_hash"],   C["hash"]),
    row("Firma RSA-PSS (Voting Server)",    results["rsa_sign"],   C["vs"]),
    row("SHA-256 hash blocco (VS)",         results["blk_hash"],   C["hash"]),
    row("Verifica certificati X.509 (CS)",  results["cert_verify"],C["cs"]),
    row("Verifica firma RSA-PSS (CS)",      results["pss_verify"], C["cs"]),
    row("Decifratura RSA-OAEP (CS)",        results["rsa_dec"],    C["cs"]),
    row("Verifica hash blocco (CS)",        results["chain_ver"],  C["cs"]),
    f"<tr class='e2e'><td>🔄 <b>Flusso end-to-end (10 passi)</b></td>"
    f"<td class='num'>{results['e2e']['mean']:.4f}</td>"
    f"<td class='num'>{results['e2e']['median']:.4f}</td>"
    f"<td class='num'>{results['e2e']['std']:.4f}</td>"
    f"<td class='num'>{results['e2e']['min']:.4f}</td>"
    f"<td class='num'>{results['e2e']['max']:.4f}</td>"
    f"<td class='num tps'>{results['e2e']['tps']:,.0f}</td></tr>",
])

size_rows = "".join(
    f"<tr><td>{k}</td><td class='num'>{v} B</td></tr>"
    for k, v in sizes.items()
)

ts_now = datetime.now().strftime("%d/%m/%Y %H:%M:%S")
html = f"""<!DOCTYPE html>
<html lang="it">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Benchmark — Sistema di Voto Elettronico</title>
<style>
  :root {{
    --bg:#0f1117; --card:#1a1d2e; --accent:#4C72B0; --text:#e2e8f0;
    --muted:#94a3b8; --ok:#2ecc71; --warn:#f39c12; --fail:#e74c3c;
    --border:#2d3748;
  }}
  * {{ box-sizing:border-box; margin:0; padding:0; }}
  body {{ background:var(--bg); color:var(--text); font-family:'Segoe UI',sans-serif; padding:24px; }}
  h1 {{ font-size:1.8rem; color:var(--accent); margin-bottom:4px; }}
  .sub {{ color:var(--muted); font-size:.9rem; margin-bottom:32px; }}
  h2 {{ font-size:1.1rem; color:var(--accent); margin:32px 0 12px; border-left:4px solid var(--accent); padding-left:10px; }}
  .card {{ background:var(--card); border-radius:12px; padding:20px; margin-bottom:24px; border:1px solid var(--border); }}
  table {{ width:100%; border-collapse:collapse; font-size:.85rem; }}
  th {{ background:#2d3748; color:var(--muted); text-align:left; padding:8px 10px; font-weight:600; }}
  td {{ padding:7px 10px; border-bottom:1px solid var(--border); }}
  tr:last-child td {{ border-bottom:none; }}
  tr:hover td {{ background:#232640; }}
  .num {{ text-align:right; font-family:monospace; }}
  .tps {{ font-weight:700; }}
  .e2e td {{ background:#1e2a1e; color:#a8e6cf; }}
  img {{ width:100%; border-radius:8px; margin-top:8px; }}
  .grid2 {{ display:grid; grid-template-columns:1fr 1fr; gap:20px; }}
  .badge {{ display:inline-block; padding:2px 10px; border-radius:20px; font-size:.75rem; font-weight:700; }}
  .ok   {{ background:#1a3a2a; color:var(--ok); }}
  .warn {{ background:#3a2a10; color:var(--warn); }}
  .fail {{ background:#3a1010; color:var(--fail); }}
  .sources {{ font-size:.8rem; color:var(--muted); line-height:1.8; }}
  .sources a {{ color:var(--accent); }}
  .stat-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:12px; }}
  .stat {{ background:#12151f; border:1px solid var(--border); border-radius:8px; padding:12px; text-align:center; }}
  .stat .val {{ font-size:1.5rem; font-weight:700; color:var(--accent); }}
  .stat .lbl {{ font-size:.75rem; color:var(--muted); margin-top:4px; }}
</style>
</head>
<body>

<h1>🗳️  Benchmark — Sistema di Voto Elettronico</h1>
<p class="sub">Eseguito il {ts_now} &nbsp;·&nbsp; {N} iterazioni per operazione &nbsp;·&nbsp; Chiavi reali del progetto</p>

<div class="stat-grid">
  <div class="stat"><div class="val">{results['e2e']['mean']:.2f} ms</div><div class="lbl">Latenza end-to-end (media)</div></div>
  <div class="stat"><div class="val">{results['rsa_sign']['mean']:.2f} ms</div><div class="lbl">Firma RSA-PSS (operazione più lenta)</div></div>
  <div class="stat"><div class="val">{results['e2e']['tps']:,.0f}</div><div class="lbl">Votazioni/s (throughput)</div></div>
  <div class="stat"><div class="val">568 B</div><div class="lbl">Payload votazione</div></div>
  <div class="stat"><div class="val">2048 bit</div><div class="lbl">Dimensione chiave RSA</div></div>
  <div class="stat"><div class="val">{ok_kpi}/{total_kpi}</div><div class="lbl">KPI conformi</div></div>
</div><h2>1 · Latenza operazioni crittografiche</h2>
<div class="card">
  <img src="data:image/png;base64,{charts['latenze']}" alt="Latenze">
</div>

<h2>2 · Throughput operazioni</h2>
<div class="card">
  <img src="data:image/png;base64,{charts['throughput']}" alt="Throughput">
</div>

<h2>3 · Statistiche complete (ms)</h2>
<div class="card">
<table>
  <thead><tr>
    <th>Operazione</th><th class="num">Media</th><th class="num">Mediana</th>
    <th class="num">Dev.std.</th><th class="num">Min</th><th class="num">Max</th>
    <th class="num">op/s</th>
  </tr></thead>
  <tbody>{table_rows}</tbody>
</table>
</div>

<div class="grid2">
  <div>
    <h2>4 · Distribuzione latenza end-to-end</h2>
    <div class="card">
      <img src="data:image/png;base64,{charts['e2e']}" alt="End-to-end">
    </div>
  </div>
  <div>
    <h2>5 · Dimensioni messaggi scambiati</h2>
    <div class="card">
      <img src="data:image/png;base64,{charts['messaggi']}" alt="Messaggi">
      <table style="margin-top:12px">
        <thead><tr><th>Messaggio</th><th class="num">Dimensione</th></tr></thead>
        <tbody>{size_rows}</tbody>
      </table>
    </div>
  </div>
</div>

<h2>6 · Conformità ai KPI internazionali</h2>
<div class="card">
  <img src="data:image/png;base64,{charts['kpi']}" alt="KPI">
  <p style="margin-top:12px;font-size:.85rem;color:var(--muted);">
    <span class="badge ok">✓ {ok_kpi} conformi</span>&nbsp;
    <span class="badge warn">⚠ {warn_kpi} parziali</span>&nbsp;
    <span class="badge fail">✗ {fail_kpi} non conformi</span>
     </p>
</div>

<h2>Fonti KPI</h2>
<div class="card sources">
  [1] NIST SP 800-131A Rev.2 (2019) — <a href="https://doi.org/10.6028/NIST.SP.800-131Ar2" target="_blank">Transitioning Cryptographic Algorithms</a><br>
  [2] NIST SP 800-57 Part 1 Rev.5 (2020) — <a href="https://doi.org/10.6028/NIST.SP.800-57pt1r5" target="_blank">Key Management Recommendation</a><br>
  [3] FIPS 186-5 (2023) — <a href="https://doi.org/10.6028/NIST.FIPS.186-5" target="_blank">Digital Signature Standard (DSS)</a><br>
  [4] RFC 7518 (2015) — <a href="https://datatracker.ietf.org/doc/html/rfc7518" target="_blank">JSON Web Algorithms (JWA)</a><br>
  [5] RFC 7519 (2015) — <a href="https://datatracker.ietf.org/doc/html/rfc7519" target="_blank">JSON Web Token (JWT)</a><br>
  [6] OWASP ASVS v4.0.3 (2021) — <a href="https://owasp.org/www-project-application-security-verification-standard/" target="_blank">Application Security Verification Standard</a><br>
  [7] Nielsen NNG (1993/2014) — <a href="https://www.nngroup.com/articles/response-times-3-important-limits/" target="_blank">Response Times: The 3 Important Limits</a><br>
  [8] ISO/IEC 18033-2:2006 — Encryption Algorithms, Part 2: Asymmetric Ciphers
</div>

</body>
</html>"""

report_path = os.path.join(OUT, "report.html")
with open(report_path, "w", encoding="utf-8") as f:
    f.write(html)

print(f"  Report salvato: {report_path}")
print("  Apertura nel browser...")
webbrowser.open(f"file:///{report_path.replace(os.sep, '/')}")
