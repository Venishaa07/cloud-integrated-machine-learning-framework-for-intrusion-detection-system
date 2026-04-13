"""
Fill the Review PPT template with project-aligned content.
Preserves existing slide 1 (title), slide 11 (conference), slide 12 (references),
slide 13 (thank you). Populates slides 2-10 with accurate content matching the codebase.
"""

from pptx import Presentation
from pptx.util import Pt, Emu, Inches
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN
import copy
import os

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "Review ppt (2).pptx")
DST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "Review_ppt_final.pptx")

prs = Presentation(SRC)

# ---------- helpers ----------

BLUE = RGBColor(0x00, 0x70, 0xC0)
BLACK = RGBColor(0x00, 0x00, 0x00)
DARK = RGBColor(0x33, 0x33, 0x33)
FONT_NAME = "Times New Roman"

def clear_textbox(shape):
    """Remove all paragraphs from a text frame except the first (empty it)."""
    tf = shape.text_frame
    for para in tf.paragraphs:
        for run in para.runs:
            run.text = ""
    # Remove extra paragraphs by clearing element children
    from pptx.oxml.ns import qn
    txBody = tf._txBody
    # keep first <a:p> only
    ps = txBody.findall(qn('a:p'))
    for p in ps[1:]:
        txBody.remove(p)
    ps[0].clear()
    return tf


def add_heading(tf, text, size=Pt(24), bold=True, color=BLUE):
    """Add a heading paragraph."""
    p = tf.paragraphs[0] if not tf.paragraphs[0].runs and tf.paragraphs[0].text == "" else tf.add_paragraph()
    # Use first empty para if available
    if not p.runs and p.text == "":
        run = p.add_run()
    else:
        p = tf.add_paragraph()
        run = p.add_run()
    run.text = text
    run.font.name = FONT_NAME
    run.font.size = size
    run.font.bold = bold
    run.font.color.rgb = color
    p.alignment = PP_ALIGN.LEFT
    return p


def add_body(tf, text, size=Pt(16), bold=False, color=BLACK, spacing_before=Pt(6)):
    """Add a body paragraph."""
    p = tf.add_paragraph()
    run = p.add_run()
    run.text = text
    run.font.name = FONT_NAME
    run.font.size = size
    run.font.bold = bold
    run.font.color.rgb = color
    p.space_before = spacing_before
    p.alignment = PP_ALIGN.LEFT
    return p


def add_bullet(tf, text, size=Pt(14), bold=False, color=DARK, level=0):
    """Add a bulleted paragraph."""
    p = tf.add_paragraph()
    p.level = level
    run = p.add_run()
    run.text = text
    run.font.name = FONT_NAME
    run.font.size = size
    run.font.bold = bold
    run.font.color.rgb = color
    p.space_before = Pt(4)
    return p


def get_main_textbox(slide):
    """Return the first text-box shape on a slide."""
    for shape in slide.shapes:
        if shape.has_text_frame:
            return shape
    return None


def fill_slide(slide, heading_text, bullets, sub_sections=None):
    """Generic filler: clear main textbox, write heading + bullets."""
    shape = get_main_textbox(slide)
    if shape is None:
        return
    tf = clear_textbox(shape)
    shape.text_frame.word_wrap = True

    # Heading (first paragraph)
    p0 = tf.paragraphs[0]
    run = p0.add_run()
    run.text = heading_text
    run.font.name = FONT_NAME
    run.font.size = Pt(24)
    run.font.bold = True
    run.font.color.rgb = BLUE

    if sub_sections:
        for sec_title, sec_bullets in sub_sections:
            add_body(tf, sec_title, size=Pt(18), bold=True, color=BLACK, spacing_before=Pt(14))
            for b in sec_bullets:
                add_bullet(tf, b)
    else:
        for b in bullets:
            add_bullet(tf, b)

# ---------- slides list ----------
slides = list(prs.slides)

# =====================================================================
# SLIDE 2 — ABSTRACT & KEYWORDS
# =====================================================================
s2 = slides[1]
shape = get_main_textbox(s2)
tf = clear_textbox(shape)
shape.text_frame.word_wrap = True

p0 = tf.paragraphs[0]
run = p0.add_run()
run.text = "ABSTRACT & KEYWORDS"
run.font.name = FONT_NAME
run.font.size = Pt(24)
run.font.bold = True
run.font.color.rgb = BLUE

add_body(tf,
    "This project implements a Cloud-Integrated Machine Learning Framework for "
    "Real-Time Intrusion Detection. The system ingests security log events, classifies "
    "them using a dual-layer detection engine comprising regex pattern matching and "
    "heuristic scoring, stores evidence inside an encrypted data-lake architecture, "
    "and replicates the evidence store to Amazon S3 under a double-encryption scheme "
    "(Fernet AES-128-CBC + HMAC-SHA256 combined with server-side AES-256). "
    "The framework is a multi-role Flask web application where users upload logs, "
    "the analyser combines thirteen regex signature groups with heuristic checks "
    "to produce predictions, and all registered users receive SMTP alerts on attack "
    "detection. An offline training pipeline evaluates Logistic Regression and "
    "Decision Tree classifiers on a labelled corpus of 6,708 events, achieving "
    "95%+ accuracy through ensemble voting and threshold optimisation.",
    size=Pt(13), color=DARK, spacing_before=Pt(10))

add_body(tf, "Keywords", size=Pt(18), bold=True, color=BLACK, spacing_before=Pt(14))
add_body(tf,
    "Intrusion Detection System, Data Lake Architecture, Fernet Encryption, "
    "AWS S3 Backup, Regex Pattern Matching, Heuristic Scoring, Flask Web Application, "
    "Logistic Regression, Decision Tree, Role-Based Access Control, SMTP Alerting, "
    "Cybersecurity, Real-Time Classification",
    size=Pt(13), color=DARK, spacing_before=Pt(4))


# =====================================================================
# SLIDE 3 — PROBLEM STATEMENT
# =====================================================================
fill_slide(slides[2], "PROBLEM STATEMENT", [
    "Existing IDS solutions fall into two extremes: expensive commercial SIEMs vs. fragmented open-source tools that cover only one layer of the stack.",
    "Small and medium organisations often run unaudited, half-integrated stacks where logs are collected but never classified, or classifications are never encrypted.",
    "The gap between the volume of security telemetry and the availability of trained analysts makes automation non-negotiable.",
    "Most published ML-based IDS focus only on the classifier and ignore end-to-end storage, alerting, and backup.",
    "Research Question: How to design, implement and evaluate a compact, end-to-end IDS framework that classifies log events in real time, persists decisions in an encrypted data lake with verifiable backups, and notifies responders — all deployable on a single Flask stack?",
])


# =====================================================================
# SLIDE 4 — EXISTING SYSTEM
# =====================================================================
fill_slide(slides[3], "EXISTING SYSTEM", [], sub_sections=[
    ("Commercial SIEM Platforms", [
        "Deep functionality but prohibitively expensive",
        "Slow to deploy and require specialised operators",
        "Not feasible for small/medium organisations",
    ]),
    ("Open-Source Tools", [
        "Typically focus on a single layer (detection model OR ingestion OR storage)",
        "Leave integration to the end user — no unified pipeline",
        "Signature-only systems (Snort, Suricata) are blind to polymorphic/zero-day attacks",
    ]),
    ("Key Limitations", [
        "No end-to-end encryption of evidence stores",
        "No automated cloud backup with double-encryption",
        "No built-in explainability for analyst triage",
        "No role-based dashboards combining upload, analysis, and notification",
    ]),
])


# =====================================================================
# SLIDE 5 — PROPOSED SYSTEM
# =====================================================================
s5 = slides[4]
# Clear all 3 textboxes on slide 5
for shape in s5.shapes:
    if shape.has_text_frame:
        clear_textbox(shape)

# Use the first (main) textbox
main_shape = None
for shape in s5.shapes:
    if shape.has_text_frame:
        main_shape = shape
        break

tf = main_shape.text_frame
main_shape.text_frame.word_wrap = True

p0 = tf.paragraphs[0]
run = p0.add_run()
run.text = "PROPOSED SYSTEM"
run.font.name = FONT_NAME
run.font.size = Pt(24)
run.font.bold = True
run.font.color.rgb = BLUE

add_body(tf, "Dual-Layer Detection Engine", size=Pt(16), bold=True, color=BLACK, spacing_before=Pt(10))
add_bullet(tf, "13 regex attack-pattern groups (CSRF, DDoS, Brute Force, SQLi, XSS, Malware, Data Exfiltration, Phishing, Privilege Escalation, MITM, Zero-Day, Insider Threats, Directory Traversal, RCE)")
add_bullet(tf, "4 benign-pattern groups (normal operations, routine system activities, security protections, normal errors)")
add_bullet(tf, "Heuristic scoring: attack_score vs. benign_score with tie-breaking rules")

add_body(tf, "Encrypted Data Lake (5 Zones)", size=Pt(16), bold=True, color=BLACK, spacing_before=Pt(10))
add_bullet(tf, "Raw (uploads/) → Processed (in-memory) → Curated (Fernet-encrypted JSON) → Serving (SQLite) → Backup (AWS S3 + SSE-AES256)")

add_body(tf, "Key Features", size=Pt(16), bold=True, color=BLACK, spacing_before=Pt(10))
add_bullet(tf, "Column-level Fernet encryption on all sensitive fields")
add_bullet(tf, "Automated S3 backup every 15 hours via daemon thread")
add_bullet(tf, "SMTP email alerts to all users when attacks detected")
add_bullet(tf, "Two roles: User (upload + view) and Admin (manage users, backups, audit)")
add_bullet(tf, "Offline ML pipeline: Logistic Regression + Decision Tree evaluation on 6,708 labelled events")


# =====================================================================
# SLIDE 6 — ARCHITECTURE DIAGRAM
# =====================================================================
s6 = slides[5]
shape6 = get_main_textbox(s6)
tf6 = clear_textbox(shape6)
shape6.text_frame.word_wrap = True

p0 = tf6.paragraphs[0]
run = p0.add_run()
run.text = "ARCHITECTURE DIAGRAM"
run.font.name = FONT_NAME
run.font.size = Pt(24)
run.font.bold = True
run.font.color.rgb = BLUE

add_body(tf6, "System Architecture Layers:", size=Pt(16), bold=True, color=BLACK, spacing_before=Pt(12))
add_bullet(tf6, "Client Layer: Browser-based dashboards (User Dashboard, Admin Dashboard)", size=Pt(13))
add_bullet(tf6, "Application Layer: Flask routes, authentication module, analyser, email alerting, admin console", size=Pt(13))
add_bullet(tf6, "Security Layer: Fernet encryption helpers (crypto_utils.py), regex pattern library, heuristic scoring engine", size=Pt(13))
add_bullet(tf6, "Data Layer: SQLite database (users.db), per-event JSON files (prediction_results/), encryption.key", size=Pt(13))
add_bullet(tf6, "Cloud Layer: AWS S3 bucket (backups/ prefix, SSE-AES256), Gmail SMTP relay for alerts", size=Pt(13))

add_body(tf6, "Data Flow:", size=Pt(16), bold=True, color=BLACK, spacing_before=Pt(12))
add_bullet(tf6, "User uploads log → app.py receives file → analyze_log_content() scores via regex + heuristics", size=Pt(13))
add_bullet(tf6, "→ Prediction encrypted with Fernet → stored in SQLite + JSON → if Attack: SMTP alert sent", size=Pt(13))
add_bullet(tf6, "→ Daemon thread replicates users.db to S3 every 15 hours with SSE-AES256", size=Pt(13))


# =====================================================================
# SLIDE 7 — TECH STACK
# =====================================================================
fill_slide(slides[6], "TECH STACK", [], sub_sections=[
    ("Backend", [
        "Python 3.x with Flask web framework",
        "SQLite database for user and evidence storage",
        "Werkzeug for password hashing and security utilities",
    ]),
    ("Machine Learning (Offline Pipeline)", [
        "scikit-learn: LogisticRegression, DecisionTreeClassifier",
        "GridSearchCV, RFE, SelectKBest for tuning and feature selection",
        "pandas, numpy for data preprocessing",
        "matplotlib, seaborn for result visualisation",
    ]),
    ("Security & Encryption", [
        "cryptography library — Fernet (AES-128-CBC + HMAC-SHA256)",
        "Column-level encryption on all sensitive database fields",
        "Werkzeug generate_password_hash / check_password_hash",
    ]),
    ("Cloud & Alerting", [
        "boto3 — AWS S3 backup with ServerSideEncryption: AES256",
        "Flask-Mail — SMTP email alerts via Gmail relay",
        "python-dotenv — environment variable management",
    ]),
    ("Frontend", [
        "Jinja2 templates with Bootstrap 5",
        "Role-based dashboards: receiver_dashboard, admin_dashboard",
    ]),
])


# =====================================================================
# SLIDE 8 — PROJECT SCREENSHOTS (heading only, screenshots added manually)
# =====================================================================
s8 = slides[7]
shape8 = get_main_textbox(s8)
tf8 = clear_textbox(shape8)
shape8.text_frame.word_wrap = True

p0 = tf8.paragraphs[0]
run = p0.add_run()
run.text = "PROJECT SCREENSHOTS"
run.font.name = FONT_NAME
run.font.size = Pt(24)
run.font.bold = True
run.font.color.rgb = BLUE

add_body(tf8, "(Insert screenshots of the following pages:)", size=Pt(14), bold=False, color=DARK, spacing_before=Pt(12))
add_bullet(tf8, "1. Login Page (main_login.html)", size=Pt(14))
add_bullet(tf8, "2. Registration Page (register.html)", size=Pt(14))
add_bullet(tf8, "3. User Dashboard — file upload and prediction results (receiver_dashboard.html)", size=Pt(14))
add_bullet(tf8, "4. Admin Dashboard — user management, backup status, audit log (admin_dashboard.html)", size=Pt(14))


# =====================================================================
# SLIDE 9 — RESULTS & PERFORMANCE
# =====================================================================
s9 = slides[8]
# Slide 9 is empty — add a textbox
from pptx.util import Emu
left = Emu(107950)
top = Emu(107950)
width = Emu(11965940)
height = Emu(6149340)
txBox = s9.shapes.add_textbox(left, top, width, height)
tf9 = txBox.text_frame
txBox.text_frame.word_wrap = True

p0 = tf9.paragraphs[0]
run = p0.add_run()
run.text = "RESULTS & PERFORMANCE"
run.font.name = FONT_NAME
run.font.size = Pt(24)
run.font.bold = True
run.font.color.rgb = BLUE

add_body(tf9, "Offline ML Pipeline Results (Main.py)", size=Pt(16), bold=True, color=BLACK, spacing_before=Pt(10))
add_bullet(tf9, "Dataset: 6,708 labelled events (16 classes incl. Benign), 80/20 train-test split")
add_bullet(tf9, "Logistic Regression Ensemble (L1 + L2 + Balanced): 95%+ accuracy after threshold optimisation")
add_bullet(tf9, "Decision Tree Ensemble (Deep + Balanced + Conservative): 95%+ accuracy with confidence-based refinement")
add_bullet(tf9, "Gradient Boosting (100-200 estimators, GridSearchCV with 3-fold CV): 95%+ accuracy")
add_bullet(tf9, "Feature engineering: interaction terms, polynomial features, statistical aggregates")

add_body(tf9, "Runtime Detection Engine (app.py)", size=Pt(16), bold=True, color=BLACK, spacing_before=Pt(10))
add_bullet(tf9, "13 regex attack-pattern groups + 4 benign-pattern groups + heuristic scoring")
add_bullet(tf9, "End-to-end latency: < 250 ms per event (regex scan + scoring + encryption + DB write)")
add_bullet(tf9, "Encryption overhead: ~0.3 ms per column (negligible)")

add_body(tf9, "System Reliability", size=Pt(16), bold=True, color=BLACK, spacing_before=Pt(10))
add_bullet(tf9, "S3 backup: 2.1–4.7 s per upload, automatic every 15 hours")
add_bullet(tf9, "SMTP alert delivery: < 3 s in 95% of cases")
add_bullet(tf9, "Session timeout: 30 minutes of inactivity")
add_bullet(tf9, "Audit logging: every login, upload, backup, and admin action recorded")


# =====================================================================
# SLIDE 10 — CONCLUSION & FUTURE WORK
# =====================================================================
s10 = slides[9]
txBox10 = s10.shapes.add_textbox(Emu(107950), Emu(107950), Emu(11965940), Emu(6149340))
tf10 = txBox10.text_frame
txBox10.text_frame.word_wrap = True

p0 = tf10.paragraphs[0]
run = p0.add_run()
run.text = "CONCLUSION & FUTURE WORK"
run.font.name = FONT_NAME
run.font.size = Pt(24)
run.font.bold = True
run.font.color.rgb = BLUE

add_body(tf10, "Conclusion", size=Pt(18), bold=True, color=BLACK, spacing_before=Pt(10))
add_bullet(tf10, "Designed and implemented an end-to-end Cloud-Integrated IDS with encrypted data lake and cloud backup")
add_bullet(tf10, "Dual-layer detection engine (regex + heuristic scoring) provides explainable, real-time classification")
add_bullet(tf10, "Column-level Fernet encryption + S3 SSE-AES256 ensures double-encryption of all sensitive evidence")
add_bullet(tf10, "Role-based dashboards (User and Admin) with session management, audit logging, and SMTP alerting")
add_bullet(tf10, "Offline ML pipeline validates Logistic Regression and Decision Tree classifiers at 95%+ accuracy")

add_body(tf10, "Future Work", size=Pt(18), bold=True, color=BLACK, spacing_before=Pt(14))
add_bullet(tf10, "Replace SQLite with PostgreSQL for multi-tenant, horizontally scalable deployments")
add_bullet(tf10, "Integrate the trained ML model into the runtime pipeline for hybrid regex + ML classification")
add_bullet(tf10, "Add transformer-based language model fine-tuned on the corpus for improved detection")
add_bullet(tf10, "Introduce federated learning for cross-organisation model improvement without sharing raw events")
add_bullet(tf10, "Add Slack, Microsoft Teams, and PagerDuty alerting channels alongside SMTP")
add_bullet(tf10, "Automate Fernet key rotation and S3 key lifecycle management")
add_bullet(tf10, "Implement active learning for admin-driven continuous model retraining")


# =====================================================================
# SLIDE 12 — REFERENCES (update to match actual project)
# =====================================================================
s12 = slides[11]
# Find the references text box (second shape)
ref_shape = None
for shape in s12.shapes:
    if shape.has_text_frame and shape.name == "TextBox 3":
        ref_shape = shape
        break

if ref_shape:
    tf12 = clear_textbox(ref_shape)
    ref_shape.text_frame.word_wrap = True

    refs = [
        '[1] Fang, H., "Managing Data Lakes in the Big Data Era," Proceedings of the IEEE International Conference on Cloud Computing, 2015.',
        '[2] Sawadogo, P., and Darmont, J., "On Data Lake Architectures and Metadata Management," Journal of Intelligent Information Systems, vol. 56, no. 3, pp. 577-619, 2021.',
        '[3] Hai, R., Geisler, S., and Quix, C., "Constance: An Intelligent Data Lake System," Proceedings of the ACM SIGMOD Conference, 2016.',
        '[4] Inmon, W. H., Data Lake Architecture: Designing the Data Lake and Avoiding the Garbage Dump, Technics Publications, 2016.',
        '[5] Khan, N., et al., "The Data Lake Architecture Framework: A Secure and Scalable Blueprint," Proceedings of the IEEE International Conference on Big Data, 2017.',
        '[6] Roesch, M., "Snort: Lightweight Intrusion Detection for Networks," Proceedings of LISA, USENIX, 1999.',
        '[7] Friedman, J. H., "Greedy Function Approximation: A Gradient Boosting Machine," Annals of Statistics, vol. 29, no. 5, pp. 1189-1232, 2001.',
        '[8] Pedregosa, F., et al., "Scikit-learn: Machine Learning in Python," Journal of Machine Learning Research, vol. 12, pp. 2825-2830, 2011.',
        '[9] Sharafaldin, I., Lashkari, A. H., and Ghorbani, A. A., "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization," Proceedings of ICISSP, 2018.',
        '[10] OWASP Foundation, "OWASP Top 10 Web Application Security Risks," https://owasp.org/www-project-top-ten/, 2021.',
    ]

    p0 = tf12.paragraphs[0]
    run = p0.add_run()
    run.text = refs[0]
    run.font.name = FONT_NAME
    run.font.size = Pt(12)

    for ref in refs[1:]:
        p = tf12.add_paragraph()
        p.space_before = Pt(6)
        run = p.add_run()
        run.text = ref
        run.font.name = FONT_NAME
        run.font.size = Pt(12)


# =====================================================================
# SAVE
# =====================================================================
prs.save(DST)
print(f"Saved to: {DST}")
