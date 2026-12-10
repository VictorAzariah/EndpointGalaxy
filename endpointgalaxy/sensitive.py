"""Context-aware sensitive URL analysis, scoring, and false-positive reduction."""

from __future__ import annotations

import posixpath
import re
from typing import Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import parse_qs, urlparse

from .models import SensitiveFinding
from .validation import normalize_url

# Pure UI/media/static extensions that are normally non-sensitive unless path is anomalous
_STATIC_ASSET_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp", ".tiff", ".tif",
    ".avif", ".css", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".jfif",
    ".mp4", ".mov", ".avi", ".mkv", ".webm", ".flv", ".wmv", ".mp3", ".wav", ".ogg",
    ".map",
}

_STATIC_DIR_HINTS = {"static", "assets", "images", "img", "media", "fonts", "css", "icons", "blog", "news", "articles"}
_UI_BENIGN_WORDS = {"dashboard", "carousel", "compass", "happiness", "about", "contact", "faq", "pricing", "theme", "template"}

# Exact dotfile / high-signal filenames
_HIGH_RISK_FILENAMES: Dict[str, Tuple[str, int, str]] = {
    ".env": ("configuration_and_environment", 85, "dotenv environment file"),
    ".env.local": ("configuration_and_environment", 85, "local dotenv environment file"),
    ".env.prod": ("configuration_and_environment", 88, "production dotenv environment file"),
    ".env.production": ("configuration_and_environment", 90, "production dotenv environment file"),
    ".env.staging": ("configuration_and_environment", 85, "staging dotenv environment file"),
    ".env.dev": ("configuration_and_environment", 82, "development dotenv environment file"),
    ".env.backup": ("configuration_and_environment", 90, "backup dotenv file"),
    ".htpasswd": ("authentication_and_account", 88, "Apache password file"),
    ".htaccess": ("configuration_and_environment", 55, "Apache access configuration"),
    ".npmrc": ("configuration_and_environment", 80, "npm configuration file"),
    ".pypirc": ("configuration_and_environment", 85, "PyPI credentials configuration"),
    ".netrc": ("authentication_and_account", 88, "netrc credentials file"),
    "id_rsa": ("authentication_and_account", 92, "SSH private key filename"),
    "id_ed25519": ("authentication_and_account", 92, "SSH private key filename"),
    "wp-config.php": ("configuration_and_environment", 85, "WordPress configuration file"),
    "wp-config.php.bak": ("configuration_and_environment", 92, "WordPress config backup"),
    "wp-config.php.old": ("configuration_and_environment", 90, "WordPress config backup"),
    "web.config": ("configuration_and_environment", 78, "IIS configuration file"),
    "docker-compose.yml": ("cloud_and_infrastructure", 75, "Docker Compose manifest"),
    "docker-compose.yaml": ("cloud_and_infrastructure", 75, "Docker Compose manifest"),
    "kubeconfig": ("cloud_and_infrastructure", 90, "Kubernetes cluster config"),
    "terraform.tfstate": ("cloud_and_infrastructure", 92, "Terraform state file"),
    "terraform.tfstate.backup": ("cloud_and_infrastructure", 92, "Terraform backup state file"),
    "shadow": ("authentication_and_account", 80, "shadow password filename"),
    "passwd": ("authentication_and_account", 75, "passwd filename"),
    "phpinfo.php": ("configuration_and_environment", 70, "PHP diagnostic exposure"),
    "secrets.yml": ("configuration_and_environment", 85, "secrets YAML file"),
    "secrets.yaml": ("configuration_and_environment", 85, "secrets YAML file"),
    "secrets.json": ("configuration_and_environment", 85, "secrets JSON file"),
    "credentials.json": ("authentication_and_account", 88, "credentials JSON file"),
    "service-account.json": ("cloud_and_infrastructure", 88, "cloud service account JSON"),
}

# Exact path segment rules: token -> (category, score, label)
_SEGMENT_SIGNALS: Dict[str, Tuple[str, int, str]] = {
    # Administrative interfaces
    "admin": ("administrative_interfaces", 22, "admin path segment"),
    "administrator": ("administrative_interfaces", 25, "administrator path segment"),
    "wp-admin": ("administrative_interfaces", 28, "WordPress admin path"),
    "cpanel": ("administrative_interfaces", 28, "control panel path"),
    "phpmyadmin": ("administrative_interfaces", 45, "phpMyAdmin interface"),
    "adminer": ("administrative_interfaces", 45, "Adminer DB console"),
    "console": ("administrative_interfaces", 18, "management console segment"),
    "manage": ("administrative_interfaces", 16, "management segment"),
    "management": ("administrative_interfaces", 18, "management segment"),
    "internal": ("administrative_interfaces", 24, "internal segment"),
    "intranet": ("administrative_interfaces", 26, "intranet segment"),
    "superuser": ("administrative_interfaces", 25, "superuser segment"),
    # Configuration & environment
    ".git": ("configuration_and_environment", 85, "exposed .git directory"),
    ".svn": ("configuration_and_environment", 82, "exposed .svn directory"),
    ".hg": ("configuration_and_environment", 80, "exposed .hg directory"),
    ".env": ("configuration_and_environment", 85, "dotenv segment"),
    ".well-known": ("configuration_and_environment", 8, "well-known metadata"),
    "config": ("configuration_and_environment", 26, "config segment"),
    "configuration": ("configuration_and_environment", 26, "configuration segment"),
    "settings": ("configuration_and_environment", 16, "settings segment"),
    "env": ("configuration_and_environment", 24, "environment segment"),
    "actuator": ("configuration_and_environment", 45, "Spring Boot actuator"),
    "swagger": ("configuration_and_environment", 20, "API spec endpoint"),
    "openapi": ("configuration_and_environment", 18, "OpenAPI spec endpoint"),
    "debug": ("configuration_and_environment", 28, "debug segment"),
    "trace": ("configuration_and_environment", 22, "trace segment"),
    # Backups & database
    "backup": ("backups_and_database", 32, "backup segment"),
    "backups": ("backups_and_database", 32, "backups segment"),
    "bak": ("backups_and_database", 24, "bak segment"),
    "dump": ("backups_and_database", 38, "dump segment"),
    "dumps": ("backups_and_database", 38, "dumps segment"),
    "database": ("backups_and_database", 34, "database segment"),
    "db": ("backups_and_database", 22, "exact 'db' segment"),
    "sql": ("backups_and_database", 28, "exact 'sql' segment"),
    "sqlite": ("backups_and_database", 34, "sqlite segment"),
    "mysql": ("backups_and_database", 30, "mysql segment"),
    "postgres": ("backups_and_database", 30, "postgres segment"),
    "restore": ("backups_and_database", 22, "restore segment"),
    # Sensitive documents & logs
    "private": ("sensitive_documents_and_logs", 24, "private segment"),
    "confidential": ("sensitive_documents_and_logs", 34, "confidential segment"),
    "export": ("sensitive_documents_and_logs", 20, "export segment"),
    "exports": ("sensitive_documents_and_logs", 22, "exports segment"),
    "log": ("sensitive_documents_and_logs", 18, "log segment"),
    "logs": ("sensitive_documents_and_logs", 22, "logs segment"),
    "audit": ("sensitive_documents_and_logs", 16, "audit segment"),
    "invoice": ("sensitive_documents_and_logs", 16, "invoice segment"),
    "invoices": ("sensitive_documents_and_logs", 18, "invoices segment"),
    "report": ("sensitive_documents_and_logs", 10, "report segment"),
    # Authentication & account management
    "login": ("authentication_and_account", 16, "login endpoint"),
    "signin": ("authentication_and_account", 16, "sign-in endpoint"),
    "auth": ("authentication_and_account", 18, "authentication segment"),
    "oauth": ("authentication_and_account", 20, "OAuth endpoint"),
    "sso": ("authentication_and_account", 20, "SSO endpoint"),
    "saml": ("authentication_and_account", 22, "SAML endpoint"),
    "token": ("authentication_and_account", 24, "token endpoint"),
    "password": ("authentication_and_account", 26, "password management segment"),
    "reset": ("authentication_and_account", 12, "reset segment"),
    "forgot": ("authentication_and_account", 12, "forgot segment"),
    "session": ("authentication_and_account", 18, "session segment"),
    "credentials": ("authentication_and_account", 38, "credentials segment"),
    "secret": ("authentication_and_account", 32, "secret segment"),
    "secrets": ("authentication_and_account", 36, "secrets segment"),
    "apikey": ("authentication_and_account", 34, "api key segment"),
    # Cloud & infrastructure
    "kubernetes": ("cloud_and_infrastructure", 28, "Kubernetes segment"),
    "k8s": ("cloud_and_infrastructure", 28, "k8s segment"),
    "docker": ("cloud_and_infrastructure", 22, "Docker segment"),
    "terraform": ("cloud_and_infrastructure", 32, "Terraform segment"),
    "metadata": ("cloud_and_infrastructure", 24, "metadata segment"),
    "s3": ("cloud_and_infrastructure", 18, "S3 storage segment"),
    "jenkins": ("cloud_and_infrastructure", 35, "Jenkins CI segment"),
    "gitlab": ("cloud_and_infrastructure", 20, "GitLab segment"),
    "grafana": ("cloud_and_infrastructure", 25, "Grafana segment"),
    "kibana": ("cloud_and_infrastructure", 28, "Kibana segment"),
}

_SENSITIVE_EXTENSIONS: Dict[str, Tuple[str, int, str]] = {
    ".sql": ("backups_and_database", 42, "SQL dump/script extension"),
    ".sqlite": ("backups_and_database", 50, "SQLite database extension"),
    ".sqlite3": ("backups_and_database", 50, "SQLite3 database extension"),
    ".db": ("backups_and_database", 42, "database file extension"),
    ".dump": ("backups_and_database", 48, "dump file extension"),
    ".bak": ("backups_and_database", 36, "backup file extension"),
    ".old": ("backups_and_database", 24, "old backup extension"),
    ".orig": ("backups_and_database", 24, "original file extension"),
    ".swp": ("configuration_and_environment", 34, "editor swap file"),
    ".env": ("configuration_and_environment", 65, "environment file extension"),
    ".pem": ("authentication_and_account", 55, "PEM certificate/key extension"),
    ".key": ("authentication_and_account", 55, "private key extension"),
    ".p12": ("authentication_and_account", 58, "PKCS12 archive extension"),
    ".pfx": ("authentication_and_account", 58, "PFX archive extension"),
    ".kdbx": ("authentication_and_account", 65, "KeePass database extension"),
    ".tfstate": ("cloud_and_infrastructure", 65, "Terraform state extension"),
    ".kubeconfig": ("cloud_and_infrastructure", 65, "kubeconfig extension"),
    ".log": ("sensitive_documents_and_logs", 30, "log file extension"),
    ".yml": ("configuration_and_environment", 20, "YAML config extension"),
    ".yaml": ("configuration_and_environment", 20, "YAML config extension"),
    ".conf": ("configuration_and_environment", 28, "configuration extension"),
    ".ini": ("configuration_and_environment", 26, "INI config extension"),
    ".properties": ("configuration_and_environment", 26, "properties config extension"),
    ".zip": ("backups_and_database", 20, "archive extension"),
    ".tar": ("backups_and_database", 22, "tar archive extension"),
    ".gz": ("backups_and_database", 18, "gzip archive extension"),
    ".tgz": ("backups_and_database", 24, "compressed tarball extension"),
    ".rar": ("backups_and_database", 22, "RAR archive extension"),
    ".7z": ("backups_and_database", 22, "7z archive extension"),
    ".csv": ("sensitive_documents_and_logs", 14, "CSV export extension"),
    ".xlsx": ("sensitive_documents_and_logs", 16, "Excel file extension"),
    ".pdf": ("sensitive_documents_and_logs", 8, "PDF document extension"),
}

_SENSITIVE_QUERY_PARAMS: Dict[str, Tuple[str, int, str]] = {
    "token": ("authentication_and_account", 20, "token query parameter"),
    "access_token": ("authentication_and_account", 28, "access_token query parameter"),
    "api_key": ("authentication_and_account", 28, "api_key query parameter"),
    "apikey": ("authentication_and_account", 28, "apikey query parameter"),
    "secret": ("authentication_and_account", 26, "secret query parameter"),
    "password": ("authentication_and_account", 28, "password query parameter"),
    "passwd": ("authentication_and_account", 28, "passwd query parameter"),
    "redirect": ("authentication_and_account", 14, "redirect query parameter"),
    "redirect_uri": ("authentication_and_account", 18, "redirect_uri query parameter"),
    "next": ("authentication_and_account", 12, "next query parameter"),
    "file": ("sensitive_documents_and_logs", 20, "file query parameter"),
    "filename": ("sensitive_documents_and_logs", 20, "filename query parameter"),
    "path": ("sensitive_documents_and_logs", 18, "path query parameter"),
    "download": ("sensitive_documents_and_logs", 18, "download query parameter"),
    "export": ("sensitive_documents_and_logs", 18, "export query parameter"),
    "debug": ("configuration_and_environment", 22, "debug query parameter"),
    "admin": ("administrative_interfaces", 22, "admin query parameter"),
    "cmd": ("configuration_and_environment", 26, "cmd query parameter"),
    "url": ("cloud_and_infrastructure", 14, "url query parameter"),
}


def _tokenize_word_boundaries(segment: str) -> List[str]:
    """Split a path segment into whole tokens on delimiters (no arbitrary substring matching)."""
    seg = (segment or "").strip().lower()
    if not seg:
        return []
    tokens: List[str] = [seg]
    for tok in re.split(r"[^a-z0-9.]+", seg):
        if tok and tok not in tokens:
            tokens.append(tok)
    for tok in re.split(r"[^a-z0-9]+", seg):
        if tok and tok not in tokens:
            tokens.append(tok)
    return tokens


def _extract_compound_extensions(filename: str) -> List[str]:
    """Extract primary and chained extensions (e.g. 'backup.sql.gz' -> ['.gz', '.sql'])."""
    if not filename or "." not in filename:
        return []
    parts = filename.lower().split(".")
    if len(parts) <= 1:
        return []
    exts: List[str] = []
    # Skip leading dot of dotfiles like '.env' (handled as filename)
    start = 2 if filename.startswith(".") else 1
    for p in parts[start:]:
        if p and len(p) <= 12:
            exts.append("." + p)
    return exts


def _confidence_from_score(score: int) -> str:
    if score >= 75:
        return "high"
    if score >= 45:
        return "medium"
    if score >= 25:
        return "low"
    return "informational"


def analyze_sensitive_url(
    url: str,
    *,
    sources: Iterable[str] = (),
    http_status: Optional[int] = None,
    min_score: int = 16,
) -> Optional[SensitiveFinding]:
    """
    Perform structural, context-aware classification on a normalized URL.
    Returns SensitiveFinding if meaningful contextual signals meet `min_score`, else None.
    """
    norm = normalize_url(url)
    if not norm:
        return None
    parsed = urlparse(norm)
    path = parsed.path or "/"
    raw_segments = [s for s in path.split("/") if s]
    filename = posixpath.basename(path.rstrip("/")).lower() if raw_segments else ""
    exts = _extract_compound_extensions(filename)
    query_params = [k.lower() for k in parse_qs(parsed.query or "", keep_blank_values=True).keys()]

    # Ignore routine static assets unless it's an explicit high-risk config/backup file
    if any(ext in _STATIC_ASSET_EXTS for ext in exts) and filename not in _HIGH_RISK_FILENAMES:
        return None

    cat_scores: Dict[str, int] = {}
    matched_indicators: List[str] = []
    reasons: List[str] = []

    def _add_signal(cat: str, pts: int, indicator: str, reason: str) -> None:
        cat_scores[cat] = cat_scores.get(cat, 0) + pts
        if indicator not in matched_indicators:
            matched_indicators.append(indicator)
        if reason not in reasons:
            reasons.append(reason)

    # 1. Exact high-risk filename checks (e.g. .env, wp-config.php, kubeconfig)
    if filename in _HIGH_RISK_FILENAMES:
        cat, pts, desc = _HIGH_RISK_FILENAMES[filename]
        _add_signal(cat, pts, f"filename:{filename}", desc)

    # 2. Path segment token-boundary analysis (never matches substrings like 'abcdbxyz')
    has_static_dir = False
    has_ui_benign = False
    seen_segment_tokens: Set[str] = set()

    for idx, seg in enumerate(raw_segments):
        seg_low = seg.lower()
        if seg_low in _STATIC_DIR_HINTS:
            has_static_dir = True
        tokens = _tokenize_word_boundaries(seg_low)
        for tok in tokens:
            if tok in _UI_BENIGN_WORDS:
                has_ui_benign = True
            if tok in seen_segment_tokens:
                continue
            if tok in _SEGMENT_SIGNALS:
                seen_segment_tokens.add(tok)
                cat, pts, desc = _SEGMENT_SIGNALS[tok]
                # Slightly higher weight when token appears directly as an exact path segment
                bonus = 4 if tok == seg_low else 0
                _add_signal(cat, pts + bonus, f"segment:{tok}", desc)

    # 3. File extensions (including chained backup extensions like .sql.gz or .php.bak)
    for ext in exts:
        if ext in _SENSITIVE_EXTENSIONS:
            cat, pts, desc = _SENSITIVE_EXTENSIONS[ext]
            _add_signal(cat, pts, f"ext:{ext}", desc)

    # 4. Query parameter names (and structural extensions inside file-locator params only; never log raw values)
    parsed_qs = parse_qs(parsed.query or "", keep_blank_values=True)
    _file_locator_params = {"file", "filename", "path", "document", "download", "export", "attachment"}
    for qp, qvals in parsed_qs.items():
        qp_low = qp.lower()
        if qp_low in _SENSITIVE_QUERY_PARAMS:
            cat, pts, desc = _SENSITIVE_QUERY_PARAMS[qp_low]
            _add_signal(cat, pts, f"param:{qp_low}", desc)
        if qp_low in _file_locator_params:
            for val in qvals:
                bname = posixpath.basename(str(val).strip().rstrip("/")).lower()
                if not bname:
                    continue
                if bname in _HIGH_RISK_FILENAMES:
                    cat, pts, desc = _HIGH_RISK_FILENAMES[bname]
                    _add_signal(cat, pts, f"param_file:{bname}", f"{desc} in query parameter")
                for vext in _extract_compound_extensions(bname):
                    if vext in _SENSITIVE_EXTENSIONS:
                        cat, pts, desc = _SENSITIVE_EXTENSIONS[vext]
                        # Weight high-signal database/config extensions strongly over generic export/file params
                        boost = 28 if cat in ("backups_and_database", "configuration_and_environment") else 10
                        _add_signal(cat, pts + boost, f"param_ext:{vext}", f"{desc} referenced via '{qp_low}'")

    if not cat_scores:
        return None

    # 5. Combination bonuses & static/UI noise suppression
    total_score = sum(cat_scores.values())
    if len(matched_indicators) >= 2:
        total_score += min(20, (len(matched_indicators) - 1) * 8)

    # Strong context boost: e.g. config + (.yml/.ini/.conf), backup + (.sql/.zip/.bak), admin + login
    if any(i.startswith("ext:") for i in matched_indicators) and any(i.startswith("segment:") for i in matched_indicators):
        total_score += 12

    # Suppress ordinary static/UI paths such as /static/user-dashboard or /blog/config-guide
    if has_static_dir and filename not in _HIGH_RISK_FILENAMES and not any(
        i.startswith("ext:") and i[4:] in {".sql", ".sqlite", ".db", ".bak", ".env", ".pem", ".key", ".tfstate"}
        for i in matched_indicators
    ):
        total_score = max(0, total_score - 30)

    if has_ui_benign and filename not in _HIGH_RISK_FILENAMES and len(matched_indicators) <= 1:
        total_score = max(0, total_score - 20)

    # HTTP status adjustment (when known)
    if http_status == 200 and total_score >= min_score:
        total_score += 8
    elif http_status in (401, 403) and total_score >= min_score:
        total_score += 4

    total_score = min(100, total_score)
    if total_score < min_score:
        return None

    primary_category = max(cat_scores.items(), key=lambda item: item[1])[0]
    confidence = _confidence_from_score(total_score)

    note = "Contextual indicator for review; not automatic confirmation of a vulnerability."
    if primary_category in ("administrative_interfaces", "authentication_and_account"):
        note = "Potentially interesting administrative/authentication endpoint; requires authorized manual review."

    return SensitiveFinding(
        url=norm,
        category=primary_category,
        score=total_score,
        confidence=confidence,
        reason="; ".join(reasons[:4]),
        matched_indicators=matched_indicators,
        sources=sorted({str(s) for s in sources if s}),
        http_status=http_status,
        note=note,
    )


def looks_sensitive(url: str) -> Tuple[bool, str]:
    """Backward-compatible helper delegating to context-aware URL classification."""
    finding = analyze_sensitive_url(url)
    if finding is None:
        return False, ""
    indicators = ", ".join(finding.matched_indicators[:3])
    return True, f"{finding.category}:{finding.confidence}:{finding.score} ({indicators})"
