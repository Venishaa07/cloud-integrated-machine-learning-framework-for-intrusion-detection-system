# Security Analysis System — Architecture

## High-level component diagram

```mermaid
flowchart TB
    subgraph Client["Client (Browser)"]
        U1["Sender User"]
        U2["Receiver User"]
        U3["Admin User"]
    end

    subgraph Flask["Flask Application (app.py) — localhost:5000"]
        direction TB

        subgraph Routes["HTTP Routes"]
            R1["/main_login<br/>/register<br/>/logout"]
            R2["/sender_dashboard<br/>/predict_anomaly"]
            R3["/receiver_dashboard<br/>/get_prediction_details<br/>/download_prediction"]
            R4["/admin_dashboard<br/>/admin/create_user<br/>/admin/backup_now<br/>/admin/list_backups"]
        end

        subgraph Core["Core Modules"]
            C1["crypto_utils.py<br/>Fernet AES-128-CBC<br/>+ HMAC-SHA256"]
            C2["analyze_log_content<br/>Regex + ML model"]
            C3["s3_backup.py<br/>boto3 scheduler"]
            C4["Email Alert<br/>flask-mail"]
        end
    end

    subgraph LocalStorage["Local Storage"]
        DB[("users.db<br/>SQLite<br/>(encrypted cols)")]
        JSON["prediction_results/<br/>*.json (encrypted)"]
        KEY["encryption.key<br/>(Fernet key)"]
        ML["fast_gradient_boosting<br/>_model.pkl"]
    end

    subgraph External["External Services"]
        SMTP["Gmail SMTP<br/>smtp.gmail.com:587"]
        S3["AWS S3 Bucket<br/>cloud-intregrated-<br/>final-project<br/>(AES-256 SSE)"]
    end

    U1 -->|"HTTPS form POST"| R1
    U1 -->|"Upload log"| R2
    U2 -->|"View predictions"| R3
    U3 -->|"Manage users + backups"| R4

    R1 -->|"check_password_hash<br/>scrypt"| DB
    R2 -->|"1. classify"| C2
    C2 -->|"load model"| ML
    R2 -->|"2. encrypt"| C1
    C1 -->|"read key"| KEY
    R2 -->|"3. write row"| DB
    R2 -->|"4. write JSON"| JSON
    R2 -->|"5. if attack<br/>alert"| C4
    C4 -->|"decrypt receiver<br/>emails"| DB
    C4 -->|"SMTP send"| SMTP
    SMTP -->|"deliver email"| U2

    R3 -->|"SELECT"| DB
    R3 -->|"decrypt row"| C1
    R3 -->|"read + decrypt"| JSON
    R4 -->|"SELECT *"| DB
    R4 -->|"decrypt all"| C1

    C3 -->|"every 15 hours<br/>+ manual trigger"| DB
    C3 -->|"upload_file<br/>SSE-AES256"| S3

    classDef client fill:#e3f2fd,stroke:#1976d2,color:#000
    classDef flask fill:#fff3e0,stroke:#f57c00,color:#000
    classDef storage fill:#f3e5f5,stroke:#7b1fa2,color:#000
    classDef external fill:#e8f5e9,stroke:#388e3c,color:#000

    class U1,U2,U3 client
    class R1,R2,R3,R4,C1,C2,C3,C4 flask
    class DB,JSON,KEY,ML storage
    class SMTP,S3 external
```

## Data flow — log submission & classification

```mermaid
sequenceDiagram
    participant S as Sender (Browser)
    participant F as Flask /predict_anomaly
    participant A as analyze_log_content
    participant M as fast_gradient_boosting_model.pkl
    participant E as crypto_utils.encrypt
    participant DB as users.db (files table)
    participant J as prediction_results/*.json
    participant Mail as Gmail SMTP
    participant R as Receiver (inbox)

    S->>F: POST log text
    F->>A: analyze_log_content(text)
    A->>M: load & predict
    M-->>A: prediction + confidence
    A->>A: run attack regex patterns
    A-->>F: (prediction, confidence, reasons, details)

    F->>E: encrypt(filename, content, link, details)
    E-->>F: Fernet tokens
    F->>DB: INSERT INTO files (...encrypted...)

    F->>E: encrypt(JSON prediction)
    E-->>F: Fernet token
    F->>J: write encrypted JSON file

    alt prediction == "Attack"
        F->>DB: SELECT email FROM users WHERE role='receiver'
        DB-->>F: encrypted emails
        F->>E: decrypt(emails)
        F->>Mail: send_attack_alert_email(...)
        Mail->>R: deliver alert email
    end

    F-->>S: JSON response (prediction, confidence)
```

## Data flow — encryption at rest

```mermaid
flowchart LR
    subgraph Plain["Plaintext (only in RAM)"]
        P1["log content"]
        P2["filename"]
        P3["email"]
    end

    subgraph Fernet["Fernet Encryption"]
        direction TB
        K["encryption.key<br/>32 bytes"]
        AES["AES-128-CBC<br/>random IV"]
        HMAC["HMAC-SHA256"]
        K --> AES
        K --> HMAC
        AES --> T["token: gAAAAA..."]
        HMAC --> T
    end

    subgraph Storage["Encrypted at rest"]
        DB[("users.db<br/>files, users")]
        JSON["prediction_results/<br/>*.json"]
    end

    subgraph Cloud["Cloud backup"]
        S3["s3://cloud-intregrated-<br/>final-project/backups/<br/>users_db_*.db<br/>(double-encrypted:<br/>Fernet + SSE-AES256)"]
    end

    P1 --> Fernet
    P2 --> Fernet
    P3 --> Fernet
    T --> DB
    T --> JSON
    DB -->|"every 15h"| S3
```

## Layered architecture view

```mermaid
flowchart TB
    subgraph L1["Presentation Layer"]
        T1["base.html / Bootstrap 5"]
        T2["main_login.html"]
        T3["sender_dashboard.html"]
        T4["receiver_dashboard.html"]
        T5["admin_dashboard.html"]
        T6["register.html"]
    end

    subgraph L2["Application Layer (Flask)"]
        A1["Auth<br/>scrypt hashing<br/>session cookies"]
        A2["Business Logic<br/>log classification<br/>user management"]
        A3["Email Alerts<br/>flask-mail"]
    end

    subgraph L3["Security Layer"]
        S1["crypto_utils<br/>Fernet"]
        S2["Role-based access<br/>sender/receiver/admin"]
    end

    subgraph L4["ML Layer"]
        ML1["Regex patterns<br/>15+ attack types"]
        ML2["Gradient Boosting<br/>.pkl model"]
    end

    subgraph L5["Data Layer"]
        D1["SQLite<br/>users.db"]
        D2["Filesystem<br/>prediction_results/"]
    end

    subgraph L6["Cloud Layer"]
        CL1["AWS S3<br/>backup scheduler<br/>boto3"]
        CL2["Gmail SMTP"]
    end

    L1 --> L2
    L2 --> L3
    L2 --> L4
    L3 --> L5
    L4 --> L5
    L5 --> L6
```

## Component file map

| File | Layer | Purpose |
|---|---|---|
| `app.py` | Application | Flask routes, session, business logic (1100+ lines) |
| `crypto_utils.py` | Security | Fernet encrypt/decrypt helpers |
| `s3_backup.py` | Cloud | boto3 scheduler, upload/list/download |
| `Main.py` | ML | Model training script (separate from Flask) |
| `fast_gradient_boosting_model.pkl` | ML | Trained classifier |
| `log_dataset_Attackes_detection.csv` | ML | Training dataset |
| `users.db` | Data | SQLite — users, files, logs (encrypted cols) |
| `prediction_results/*.json` | Data | Encrypted JSON analysis reports |
| `encryption.key` | Security | Fernet key (local, gitignored) |
| `.env` | Security | AWS credentials, SMTP creds (gitignored) |
| `templates/*.html` | Presentation | Jinja2 + Bootstrap 5 views |
