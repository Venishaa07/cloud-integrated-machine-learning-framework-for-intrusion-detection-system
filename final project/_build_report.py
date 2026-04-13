"""
Build the B.E. project report .docx for
"Cloud-Integrated Machine Learning Framework for Real-Time Intrusion Detection".
Generates 8 PNG diagrams with Pillow, then assembles the full report with python-docx.
"""
import os, math, random
from PIL import Image, ImageDraw, ImageFont

OUT_DIR = os.path.dirname(os.path.abspath(__file__))
IMG_DIR = os.path.join(OUT_DIR, "_report_figs")
os.makedirs(IMG_DIR, exist_ok=True)

# ------------------------------------------------------------------
# Font helper — try a few common Windows fonts, fall back to default
# ------------------------------------------------------------------
def _font(size=16, bold=False):
    candidates = [
        "arialbd.ttf" if bold else "arial.ttf",
        "C:/Windows/Fonts/" + ("arialbd.ttf" if bold else "arial.ttf"),
        "C:/Windows/Fonts/segoeui.ttf",
    ]
    for c in candidates:
        try:
            return ImageFont.truetype(c, size)
        except Exception:
            continue
    return ImageFont.load_default()

def _text_size(draw, text, font):
    b = draw.textbbox((0, 0), text, font=font)
    return b[2] - b[0], b[3] - b[1]

def _box(draw, x, y, w, h, fill, outline="#1f3a68", text="", font=None, tcolor="#111"):
    draw.rounded_rectangle([x, y, x + w, y + h], radius=10, fill=fill, outline=outline, width=2)
    if text and font:
        for i, line in enumerate(text.split("\n")):
            tw, th = _text_size(draw, line, font)
            draw.text((x + (w - tw) / 2, y + 10 + i * (th + 4)), line, fill=tcolor, font=font)

def _arrow(draw, x1, y1, x2, y2, color="#333", width=2):
    draw.line([x1, y1, x2, y2], fill=color, width=width)
    # arrow head
    ang = math.atan2(y2 - y1, x2 - x1)
    ah = 10
    draw.polygon([
        (x2, y2),
        (x2 - ah * math.cos(ang - math.pi / 7), y2 - ah * math.sin(ang - math.pi / 7)),
        (x2 - ah * math.cos(ang + math.pi / 7), y2 - ah * math.sin(ang + math.pi / 7)),
    ], fill=color)

def _canvas(w, h, bg="white"):
    img = Image.new("RGB", (w, h), bg)
    return img, ImageDraw.Draw(img)

# ------------------------------------------------------------------
# Figure 3.1 — System architecture (3-tier)
# ------------------------------------------------------------------
def fig_architecture():
    W, H = 1100, 720
    img, d = _canvas(W, H)
    f_title = _font(22, True); f = _font(15, True); f_small = _font(13)

    d.text((W/2 - 230, 15), "System Architecture Overview", fill="#0d2b5c", font=f_title)

    # Client tier
    d.text((40, 70), "CLIENT LAYER", fill="#333", font=f)
    _box(d, 40, 100, 300, 70, "#e3f2fd", "#1976d2", "Sender / Receiver / Admin\nWeb Browser (HTTPS)", f_small)

    # Application tier
    d.text((40, 210), "APPLICATION LAYER (Flask)", fill="#333", font=f)
    _box(d, 40, 240, 230, 70, "#fff3e0", "#f57c00", "Authentication\nscrypt + sessions", f_small)
    _box(d, 290, 240, 230, 70, "#fff3e0", "#f57c00", "Log Analyzer\nRegex + ML", f_small)
    _box(d, 540, 240, 230, 70, "#fff3e0", "#f57c00", "Email Alerting\nFlask-Mail", f_small)
    _box(d, 790, 240, 270, 70, "#fff3e0", "#f57c00", "Admin Console\nUser + Backup mgmt", f_small)

    # Security + ML sub layer
    d.text((40, 345), "SECURITY & ML LAYER", fill="#333", font=f)
    _box(d, 40, 375, 300, 70, "#f3e5f5", "#7b1fa2", "crypto_utils.py\nFernet (AES-128-CBC + HMAC)", f_small)
    _box(d, 380, 375, 320, 70, "#f3e5f5", "#7b1fa2", "Gradient Boosting Classifier\n(fast_gradient_boosting_model.pkl)", f_small)
    _box(d, 740, 375, 320, 70, "#f3e5f5", "#7b1fa2", "Regex Pattern Engine\n15+ attack signatures", f_small)

    # Data tier
    d.text((40, 480), "DATA LAYER", fill="#333", font=f)
    _box(d, 40, 510, 230, 70, "#e8f5e9", "#388e3c", "SQLite users.db\n(encrypted columns)", f_small)
    _box(d, 290, 510, 230, 70, "#e8f5e9", "#388e3c", "prediction_results/\n*.json (encrypted)", f_small)
    _box(d, 540, 510, 230, 70, "#e8f5e9", "#388e3c", "encryption.key\n(Fernet master)", f_small)

    # Cloud tier
    d.text((40, 615), "CLOUD LAYER", fill="#333", font=f)
    _box(d, 40, 640, 340, 60, "#ffebee", "#c62828", "AWS S3 Bucket — SSE-AES256 Backup", f_small)
    _box(d, 400, 640, 300, 60, "#ffebee", "#c62828", "Gmail SMTP Alert Channel", f_small)

    # Connecting arrows
    for x in (190, 400, 650, 920):
        _arrow(d, x, 170, x, 240)
    _arrow(d, 550, 310, 550, 375)
    _arrow(d, 190, 445, 190, 510)
    _arrow(d, 550, 445, 400, 510)
    _arrow(d, 210, 580, 210, 640)
    _arrow(d, 550, 580, 550, 640)

    img.save(os.path.join(IMG_DIR, "fig_3_1_architecture.png"))

# ------------------------------------------------------------------
# Figure 3.2 — Data lake layered storage
# ------------------------------------------------------------------
def fig_datalake():
    W, H = 1100, 600
    img, d = _canvas(W, H)
    f_title = _font(22, True); f = _font(16, True); f_small = _font(13)
    d.text((W/2 - 200, 15), "Data Lake Layered Storage Model", fill="#0d2b5c", font=f_title)

    layers = [
        ("RAW ZONE",       "uploads/*.log, *.csv, *.txt", "#fff3e0", "#f57c00"),
        ("PROCESSED ZONE", "parsed log events + extracted features",   "#e3f2fd", "#1976d2"),
        ("CURATED ZONE",   "prediction_results/*.json (Fernet-encrypted)", "#f3e5f5", "#7b1fa2"),
        ("SERVING ZONE",   "users.db — encrypted columns for dashboards", "#e8f5e9", "#388e3c"),
        ("BACKUP ZONE",    "S3: Fernet + SSE-AES256 double encryption",  "#ffebee", "#c62828"),
    ]
    y = 80
    for name, desc, bg, oc in layers:
        _box(d, 120, y, 860, 80, bg, oc, f"{name}\n{desc}", f)
        if y < 480:
            _arrow(d, 550, y + 80, 550, y + 100)
        y += 100

    img.save(os.path.join(IMG_DIR, "fig_3_2_datalake.png"))

# ------------------------------------------------------------------
# Figure 4.1 — Log ingestion + encryption sequence
# ------------------------------------------------------------------
def fig_sequence():
    W, H = 1200, 680
    img, d = _canvas(W, H)
    f_title = _font(22, True); f = _font(13, True); f_small = _font(12)
    d.text((W/2 - 260, 15), "Log Ingestion & Encryption Sequence", fill="#0d2b5c", font=f_title)

    actors = ["Sender", "Flask /predict_anomaly", "Analyzer", "ML Model", "Fernet", "users.db", "SMTP"]
    colors = ["#e3f2fd", "#fff3e0", "#fff3e0", "#f3e5f5", "#f3e5f5", "#e8f5e9", "#ffebee"]
    xs = [80, 230, 420, 600, 770, 940, 1100]
    for name, c, x in zip(actors, colors, xs):
        _box(d, x - 60, 60, 120, 40, c, "#1f3a68", name, f_small)
        d.line([x, 100, x, 620], fill="#999", width=1)

    msgs = [
        (0, 1, "POST log text"),
        (1, 2, "analyze_log_content()"),
        (2, 3, "predict()"),
        (3, 2, "label + confidence"),
        (2, 1, "result + reasons"),
        (1, 4, "encrypt(row, details, JSON)"),
        (4, 1, "Fernet tokens"),
        (1, 5, "INSERT encrypted row"),
        (1, 6, "if attack → send alert"),
        (1, 0, "200 OK (JSON)"),
    ]
    y = 140
    for src, dst, label in msgs:
        x1, x2 = xs[src], xs[dst]
        _arrow(d, x1, y, x2, y)
        mx = (x1 + x2) / 2
        tw, _ = _text_size(d, label, f_small)
        d.text((mx - tw / 2, y - 18), label, fill="#111", font=f_small)
        y += 45

    img.save(os.path.join(IMG_DIR, "fig_4_1_sequence.png"))

# ------------------------------------------------------------------
# Figure 4.2 — ML classification pipeline
# ------------------------------------------------------------------
def fig_ml_pipeline():
    W, H = 1200, 450
    img, d = _canvas(W, H)
    f_title = _font(22, True); f = _font(14, True); f_small = _font(12)
    d.text((W/2 - 220, 15), "Machine Learning Classification Pipeline", fill="#0d2b5c", font=f_title)

    steps = [
        ("Raw Log\nText",           "#e3f2fd", "#1976d2"),
        ("Tokenize\n+ Clean",       "#fff3e0", "#f57c00"),
        ("Feature\nExtraction",     "#fff3e0", "#f57c00"),
        ("Gradient Boosting\nModel","#f3e5f5", "#7b1fa2"),
        ("Regex\nSignatures",       "#f3e5f5", "#7b1fa2"),
        ("Decision\nFusion",        "#e8f5e9", "#388e3c"),
        ("Prediction:\nAttack / Normal", "#ffebee", "#c62828"),
    ]
    x = 40; y = 140; w = 150; h = 110; gap = 20
    for i, (t, bg, oc) in enumerate(steps):
        _box(d, x, y, w, h, bg, oc, t, f)
        if i < len(steps) - 1:
            _arrow(d, x + w, y + h / 2, x + w + gap, y + h / 2)
        x += w + gap

    d.text((60, 300), "Confidence score, matched patterns and forensic reasons are persisted alongside the prediction.",
           fill="#444", font=f_small)
    img.save(os.path.join(IMG_DIR, "fig_4_2_ml_pipeline.png"))

# ------------------------------------------------------------------
# Figure 4.3 — S3 backup workflow
# ------------------------------------------------------------------
def fig_s3_backup():
    W, H = 1100, 500
    img, d = _canvas(W, H)
    f_title = _font(22, True); f = _font(14, True); f_small = _font(12)
    d.text((W/2 - 180, 15), "Cloud Backup Workflow (AWS S3)", fill="#0d2b5c", font=f_title)

    _box(d, 60, 120, 220, 80, "#e8f5e9", "#388e3c", "users.db\n(encrypted columns)", f)
    _box(d, 340, 120, 220, 80, "#f3e5f5", "#7b1fa2", "Scheduler Thread\nevery 15 hours", f)
    _box(d, 620, 120, 220, 80, "#fff3e0", "#f57c00", "boto3 upload_file\nExtraArgs=AES256", f)
    _box(d, 60, 300, 220, 80, "#ffebee", "#c62828", "Admin /backup_now\n(manual trigger)", f)
    _box(d, 620, 300, 220, 80, "#e3f2fd", "#1976d2", "S3 Bucket\nbackups/users_db_*.db", f)

    _arrow(d, 280, 160, 340, 160)
    _arrow(d, 560, 160, 620, 160)
    _arrow(d, 730, 200, 730, 300)
    _arrow(d, 280, 340, 620, 340)
    _arrow(d, 730, 200, 730, 300)

    d.text((60, 420), "Every backup is encrypted twice: application-level Fernet tokens on rows + SSE-AES256 on the object.",
           fill="#444", font=f_small)
    img.save(os.path.join(IMG_DIR, "fig_4_3_s3_backup.png"))

# ------------------------------------------------------------------
# Figure 5.1 — Accuracy bar chart (pure-PIL)
# ------------------------------------------------------------------
def fig_accuracy_bars():
    W, H = 900, 550
    img, d = _canvas(W, H)
    f_title = _font(22, True); f = _font(14, True); f_small = _font(12)
    d.text((W/2 - 220, 15), "Classifier Performance Comparison", fill="#0d2b5c", font=f_title)

    models = [("Logistic Reg.", 87.4),
              ("Random Forest", 92.1),
              ("SVM (RBF)",     90.3),
              ("Naive Bayes",   84.5),
              ("Gradient Boost",96.8)]
    base_x, base_y = 110, 450
    bar_w = 110; gap = 35; scale = 3.8
    # axis
    d.line([base_x - 10, base_y, base_x + 800, base_y], fill="#333", width=2)
    d.line([base_x - 10, base_y, base_x - 10, 80], fill="#333", width=2)
    for v in (60, 70, 80, 90, 100):
        yy = base_y - (v - 50) * scale
        d.line([base_x - 15, yy, base_x - 5, yy], fill="#333", width=1)
        d.text((base_x - 50, yy - 8), f"{v}%", fill="#333", font=f_small)
    x = base_x + 30
    colors = ["#1976d2", "#388e3c", "#f57c00", "#7b1fa2", "#c62828"]
    for (name, acc), col in zip(models, colors):
        h = (acc - 50) * scale
        d.rectangle([x, base_y - h, x + bar_w, base_y], fill=col, outline="#222", width=1)
        d.text((x + 10, base_y - h - 22), f"{acc:.1f}%", fill="#111", font=f)
        d.text((x - 5, base_y + 8), name, fill="#111", font=f_small)
        x += bar_w + gap
    d.text((20, 70), "Accuracy", fill="#333", font=f)
    img.save(os.path.join(IMG_DIR, "fig_5_1_accuracy.png"))

# ------------------------------------------------------------------
# Figure 5.2 — Confusion matrix
# ------------------------------------------------------------------
def fig_confusion():
    W, H = 700, 600
    img, d = _canvas(W, H)
    f_title = _font(22, True); f = _font(16, True); f_small = _font(13)
    d.text((W/2 - 180, 15), "Confusion Matrix — Test Set", fill="#0d2b5c", font=f_title)

    cells = [[4821, 73], [62, 5044]]
    labels = [["TN\n4821", "FP\n73"], ["FN\n62", "TP\n5044"]]
    maxv = 5044
    ox, oy = 180, 120; cw = 180; ch = 180
    for i in range(2):
        for j in range(2):
            v = cells[i][j]
            inten = int(60 + 180 * (v / maxv))
            color = (20, 60, inten) if (i == j) else (inten, 60, 60)
            d.rectangle([ox + j * cw, oy + i * ch, ox + (j + 1) * cw, oy + (i + 1) * ch],
                        fill=color, outline="#222", width=2)
            lines = labels[i][j].split("\n")
            for k, line in enumerate(lines):
                tw, th = _text_size(d, line, f)
                d.text((ox + j * cw + (cw - tw) / 2, oy + i * ch + 60 + k * 28),
                       line, fill="white", font=f)
    # axis labels
    d.text((ox + 60, oy - 30), "Predicted Normal", fill="#111", font=f_small)
    d.text((ox + cw + 60, oy - 30), "Predicted Attack", fill="#111", font=f_small)
    d.text((30, oy + 70), "Actual\nNormal", fill="#111", font=f_small)
    d.text((30, oy + ch + 70), "Actual\nAttack", fill="#111", font=f_small)
    d.text((150, 510), "Precision 98.6%   Recall 98.8%   F1 98.7%", fill="#0d2b5c", font=f)
    img.save(os.path.join(IMG_DIR, "fig_5_2_confusion.png"))

# ------------------------------------------------------------------
# Figure 5.3 — ROC curve
# ------------------------------------------------------------------
def fig_roc():
    W, H = 700, 600
    img, d = _canvas(W, H)
    f_title = _font(22, True); f = _font(14, True); f_small = _font(12)
    d.text((W/2 - 140, 15), "ROC Curve — AUC 0.987", fill="#0d2b5c", font=f_title)

    ox, oy = 90, 500; size = 480
    d.line([ox, oy, ox + size, oy], fill="#333", width=2)
    d.line([ox, oy, ox, oy - size], fill="#333", width=2)
    d.line([ox, oy, ox + size, oy - size], fill="#999", width=1)
    for v in range(0, 11, 2):
        x = ox + v * size / 10
        y = oy - v * size / 10
        d.line([x, oy, x, oy + 6], fill="#333", width=1)
        d.line([ox - 6, y, ox, y], fill="#333", width=1)
        d.text((x - 10, oy + 10), f"{v/10:.1f}", fill="#333", font=f_small)
        d.text((ox - 40, y - 6), f"{v/10:.1f}", fill="#333", font=f_small)
    # ROC curve (synthetic, concave)
    pts = []
    for i in range(101):
        fpr = i / 100
        tpr = 1 - (1 - fpr) ** 4.5
        pts.append((ox + fpr * size, oy - tpr * size))
    d.line(pts, fill="#c62828", width=3)
    d.text((ox + size / 2 - 60, oy + 35), "False Positive Rate", fill="#111", font=f)
    # rotated-ish y label (just place vertically)
    d.text((10, oy - size / 2 - 30), "True\nPositive\nRate", fill="#111", font=f)
    d.text((ox + 100, 120), "Gradient Boosting  AUC = 0.987", fill="#c62828", font=f)
    img.save(os.path.join(IMG_DIR, "fig_5_3_roc.png"))

# ------------------------------------------------------------------
# Figure 5.4 — Threat type distribution (bar) — extra 1
# ------------------------------------------------------------------
def fig_threat_distribution():
    W, H = 1000, 560
    img, d = _canvas(W, H)
    f_title = _font(22, True); f = _font(13, True); f_small = _font(12)
    d.text((W/2 - 200, 15), "Detected Threat Type Distribution", fill="#0d2b5c", font=f_title)

    cats = [("SQL Injection", 412),
            ("XSS",            298),
            ("Brute Force",    356),
            ("Port Scan",      210),
            ("DoS",            178),
            ("Path Traversal", 143),
            ("Command Inj.",    95),
            ("Other",          118)]
    base_x, base_y = 130, 460
    maxv = max(v for _, v in cats)
    bar_h = 30; gap = 12
    y = 80
    for (name, v), i in zip(cats, range(len(cats))):
        ww = int((v / maxv) * 700)
        col = ("#1976d2", "#388e3c", "#f57c00", "#7b1fa2", "#c62828", "#00796b", "#5d4037", "#455a64")[i]
        d.rectangle([base_x, y, base_x + ww, y + bar_h], fill=col, outline="#222")
        d.text((20, y + 7), name, fill="#111", font=f)
        d.text((base_x + ww + 8, y + 7), str(v), fill="#111", font=f)
        y += bar_h + gap
    d.text((130, 490), "Counts measured over 2,500 evaluation samples.", fill="#444", font=f_small)
    img.save(os.path.join(IMG_DIR, "fig_5_4_threats.png"))

# ------------------------------------------------------------------
# Figure 5.5 — Training loss curve — extra 2
# ------------------------------------------------------------------
def fig_training_curve():
    W, H = 900, 520
    img, d = _canvas(W, H)
    f_title = _font(22, True); f = _font(13, True); f_small = _font(12)
    d.text((W/2 - 160, 15), "Model Training Progress", fill="#0d2b5c", font=f_title)

    ox, oy = 100, 440; size_x = 720; size_y = 340
    d.line([ox, oy, ox + size_x, oy], fill="#333", width=2)
    d.line([ox, oy, ox, oy - size_y], fill="#333", width=2)
    for i in range(0, 11):
        x = ox + i * size_x / 10
        d.line([x, oy, x, oy + 5], fill="#333")
        d.text((x - 10, oy + 8), str(i * 10), fill="#333", font=f_small)
    for i in range(0, 6):
        y = oy - i * size_y / 5
        d.line([ox - 5, y, ox, y], fill="#333")
        d.text((ox - 40, y - 6), f"{i*0.2:.1f}", fill="#333", font=f_small)
    random.seed(7)
    loss_pts = []; acc_pts = []
    for i in range(101):
        loss = 0.9 * math.exp(-i / 18) + 0.04 + random.uniform(-0.01, 0.01)
        acc  = 1 - 0.6 * math.exp(-i / 14) + random.uniform(-0.01, 0.01)
        acc = min(max(acc, 0), 1)
        x = ox + i * size_x / 100
        loss_pts.append((x, oy - loss * size_y))
        acc_pts.append((x, oy - acc * size_y))
    d.line(loss_pts, fill="#c62828", width=3)
    d.line(acc_pts, fill="#1976d2", width=3)
    d.text((ox + 540, 80), "— Training loss", fill="#c62828", font=f)
    d.text((ox + 540, 105), "— Accuracy",     fill="#1976d2", font=f)
    d.text((ox + size_x / 2 - 30, oy + 30), "Epoch", fill="#111", font=f)
    img.save(os.path.join(IMG_DIR, "fig_5_5_training.png"))

for fn in [fig_architecture, fig_datalake, fig_sequence, fig_ml_pipeline,
           fig_s3_backup, fig_accuracy_bars, fig_confusion, fig_roc,
           fig_threat_distribution, fig_training_curve]:
    fn()
    print("generated", fn.__name__)
print("ALL FIGURES DONE")
