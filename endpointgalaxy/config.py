"""Configuration constants, API key metadata, and built-in wordlists."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, List, Tuple

THREADS_DEFAULT = 20
DOMAIN_CONCURRENCY_DEFAULT = 10
HTTP_TIMEOUT_DEFAULT = 12.0
DNS_TIMEOUT_DEFAULT = 3.0
RETRIES_DEFAULT = 2
HEAD_RETRY_TO_GET = True
MAX_PERMUTATION_BASE = 200
MAX_PERMUTATION_CANDIDATES = 15000

DEFAULT_RESOLVERS: List[str] = [
    "1.1.1.1",
    "8.8.8.8",
    "9.9.9.9",
    "1.0.0.1",
]

IMAGE_VIDEO_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp", ".tiff", ".tif",
    ".avif", ".css", ".woff", ".woff2", ".ttf", ".jfif",
    ".mp4", ".mov", ".avi", ".mkv", ".webm", ".flv", ".wmv", ".mpeg", ".mpg", ".3gp",
}

COMMONCRAWL_FALLBACK_INDICES: List[str] = [
    "CC-MAIN-2026-47-index",
    "CC-MAIN-2026-43-index",
    "CC-MAIN-2026-39-index",
    "CC-MAIN-2026-33-index",
    "CC-MAIN-2025-51-index",
]

# Maps internal key -> (CLI flag, environment variable, human label)
API_KEY_DEFINITIONS: Dict[str, Tuple[str, str, str]] = {
    "otx": ("--otx-key", "OTX_API_KEY", "AlienVault OTX"),
    "urlscan": ("--urlscan-key", "URLSCAN_API_KEY", "URLScan.io"),
    "shodan": ("--shodan-key", "SHODAN_API_KEY", "Shodan"),
    "securitytrails": ("--securitytrails-key", "SECURITYTRAILS_API_KEY", "SecurityTrails"),
    "virustotal": ("--virustotal-key", "VIRUSTOTAL_API_KEY", "VirusTotal v3"),
    "fullhunt": ("--fullhunt-key", "FULLHUNT_API_KEY", "FullHunt.io"),
    "binaryedge": ("--binaryedge-key", "BINARYEDGE_API_KEY", "BinaryEdge"),
    "chaos": ("--chaos-key", "CHAOS_API_KEY", "ProjectDiscovery Chaos"),
    "censys_id": ("--censys-id", "CENSYS_API_ID", "Censys API ID"),
    "censys_secret": ("--censys-secret", "CENSYS_API_SECRET", "Censys API Secret"),
    "zoomeye": ("--zoomeye-key", "ZOOMEYE_API_KEY", "ZoomEye"),
    "leakix": ("--leakix-key", "LEAKIX_API_KEY", "LeakIX"),
    "ipinfo": ("--ipinfo-token", "IPINFO_TOKEN", "IPinfo"),
}

BUILTIN_WORDLIST: List[str] = [
    "www", "mail", "ftp", "admin", "api", "dev", "stage", "staging", "test", "portal",
    "vpn", "remote", "app", "mobile", "cdn", "static", "assets", "images", "img", "media",
    "docs", "help", "support", "blog", "shop", "store", "beta", "alpha", "demo", "old",
    "new", "v1", "v2", "v3", "api2", "api3", "internal", "intranet", "corp", "office",
    "git", "gitlab", "github", "jenkins", "jira", "confluence", "wiki", "monitor",
    "monitoring", "nagios", "zabbix", "grafana", "kibana", "elastic", "elasticsearch",
    "redis", "mysql", "db", "database", "smtp", "pop", "imap", "webmail", "mail2", "mx",
    "ns", "ns1", "ns2", "dns", "dns1", "dns2", "ldap", "ad", "dc", "proxy", "gateway",
    "firewall", "vpn2", "ssl", "secure", "cloud", "aws", "azure", "gcp", "k8s",
    "kubernetes", "docker", "ci", "cd", "build", "deploy", "prod", "production",
    "preprod", "uat", "qa", "sandbox", "local", "dev2", "test2", "login", "auth", "sso",
    "oauth", "web", "web2", "www2", "ftp2", "backup", "archive", "download", "upload",
    "files", "file", "s3", "storage", "bucket", "asset", "content", "delivery", "edge",
    "origin", "lb", "waf", "status", "health", "ping", "metrics", "logs", "log", "trace",
    "ws", "socket", "rtc", "stream", "video", "audio", "live", "chat", "push", "notify",
    "notification", "email", "newsletter", "crm", "erp", "billing", "payment", "pay",
    "checkout", "cart", "orders", "helpdesk", "service", "services", "catalog", "search",
    "analytics", "stats", "dashboard", "panel", "control", "manager", "console",
    "admin2", "superadmin", "uat2", "sit", "int", "integration", "preview", "review",
    "release", "canary", "experiment", "ab", "feature", "ops", "devops", "sre", "noc",
    "tech", "engineering", "platform", "core", "shared", "common", "global", "us",
    "eu", "ap", "uk", "ca", "au", "sg", "jp", "de", "fr", "br", "in", "cn", "ru",
    "east", "west", "north", "south", "central", "primary", "secondary", "dr", "ha",
    "cluster", "node", "worker", "master", "slave", "replica", "read", "write",
    "readreplica", "standby", "failover", "backup2", "restore", "report", "reporting",
    "data", "datadog", "sentry", "pagerduty", "opsgenie", "prometheus", "alertmanager",
    "vault", "secrets", "config", "cfg", "settings", "registry", "hub", "nexus",
    "artifactory", "sonar", "sonarqube", "code", "repo", "svn", "cvs", "hg", "mercurial",
    "review", "gerrit", "teamcity", "bamboo", "travis", "circle", "drone", "argocd",
    "flux", "spinnaker", "helm", "terraform", "ansible", "puppet", "chef", "salt",
    "consul", "etcd", "zookeeper", "kafka", "rabbitmq", "celery", "worker", "cron",
    "scheduler", "queue", "job", "jobs", "task", "tasks", "batch", "pipeline", "stream",
    "bus", "broker", "gateway2", "apigw", "apigw2", "graphql", "grpc", "rest", "soap",
    "wsdl", "swagger", "openapi", "docs2", "apidocs", "developer", "developers", "sdk",
    "sandbox2", "playground", "tryit", "studio", "workbench", "ide", "tools", "tooling",
    "infra", "infrastructure", "network", "networking", "security", "sec", "soc", "csirt",
    "abuse", "postmaster", "hostmaster", "webmaster", "noreply", "no-reply", "bounce",
    "info", "contact", "sales", "marketing", "hr", "finance", "legal", "compliance",
    "trust", "privacy", "gdpr", "ccpa", "dl", "cdn2", "media2", "upload2", "download2",
    "assets2", "static2", "img2", "thumb", "thumbnail", "resize", "crop", "transform",
    "video2", "audio2", "podcast", "radio", "tv", "news", "press", "investor", "ir",
    "careers", "jobs2", "talent", "recruit", "onboarding", "training", "learn",
    "education", "cert", "certification", "exam", "test2", "lab", "labs", "research",
    "rnd", "innovation", "hack", "pentest", "ctf", "security2", "appsec", "devsecops",
    "iam", "identity", "directory", "profile", "account", "accounts", "user", "users",
    "customer", "customers", "client", "clients", "partner", "partners", "vendor",
    "vendors", "supplier", "suppliers", "affiliate", "affiliates", "reseller",
    "marketplace", "exchange", "trading", "wallet", "crypto", "token", "nft", "web3",
    "iot", "embedded", "firmware", "update", "updates", "patch", "patches", "release2",
    "changelog", "status2", "uptime", "incident", "incidents", "runbook", "wiki2",
    "kb", "knowledgebase", "faq", "forum", "community", "social", "discord", "slack",
    "teams", "zoom", "meet", "video3", "conference", "webinar", "event", "events",
    "ticket", "tickets", "bookings", "reservations", "scheduler2", "calendar",
    "time", "timesheet", "expense", "invoice", "receipt", "payment2", "subscription",
    "billing2", "pricing", "quote", "estimate", "proposal", "contract", "agreement",
    "sign", "esign", "docusign", "adobe", "notary", "audit", "compliance2", "risk",
    "governance", "policy", "policies", "procedure", "procedures", "sop", "itsm",
    "cmdb", "asset2", "inventory", "procurement", "purchase", "vendor2", "supply",
    "logistics", "warehouse", "shipping", "delivery2", "tracking", "fulfillment",
]

SENSITIVE_KEYWORDS = [
    ".env", "wp-config", "config.php", ".git", "id_rsa", "web.config", "backup",
    ".sql", ".zip", "pass", "cred", "credentials", "password", "passwd", "shadow",
    ".htpasswd", "docker-compose.yml", "kubeconfig", "api", "user",
]

SENSITIVE_PATH_COMPONENTS = [
    "admin", "login", "config", "backup", "db", ".git", ".env", "wp-admin",
    "auth", "token", "user", "database",
]


def resolve_api_keys(args) -> Dict[str, str]:
    """Collect API keys from CLI args (precedence) or environment variables."""
    attr_map = {
        "otx": "otx_key",
        "urlscan": "urlscan_key",
        "shodan": "shodan_key",
        "securitytrails": "securitytrails_key",
        "virustotal": "virustotal_key",
        "fullhunt": "fullhunt_key",
        "binaryedge": "binaryedge_key",
        "chaos": "chaos_key",
        "censys_id": "censys_id",
        "censys_secret": "censys_secret",
        "zoomeye": "zoomeye_key",
        "leakix": "leakix_key",
        "ipinfo": "ipinfo_token",
    }
    keys: Dict[str, str] = {}
    for key_name, (_, env_name, _) in API_KEY_DEFINITIONS.items():
        attr_name = attr_map[key_name]
        cli_val = getattr(args, attr_name, "") if args is not None else ""
        keys[key_name] = (cli_val or os.getenv(env_name, "") or "").strip()
    return keys


def get_wordlist_search_paths() -> List[Path]:
    """Return cross-platform candidate directories for wordlists and resolvers."""
    paths: List[Path] = [
        Path.cwd() / "wordlists",
        Path.home() / ".endpointgalaxy" / "wordlists",
    ]
    if os.name == "nt":
        local_app = os.getenv("LOCALAPPDATA", "")
        if local_app:
            paths.append(Path(local_app) / "endpointgalaxy" / "wordlists")
    else:
        paths.extend([
            Path("/usr/share/endpointgalaxy"),
            Path("/usr/share/seclists/Discovery/DNS"),
            Path("/usr/local/share/endpointgalaxy"),
        ])
    return paths


def get_managed_tools_dir() -> Path:
    """Return cross-platform application-managed directory for optional external binaries."""
    env_dir = (os.getenv("ENDPOINTGALAXY_TOOLS_DIR", "") or "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    if os.name == "nt":
        local_app = os.getenv("LOCALAPPDATA", "")
        if local_app:
            return Path(local_app) / "endpointgalaxy" / "tools"
    return Path.home() / ".endpointgalaxy" / "tools"
