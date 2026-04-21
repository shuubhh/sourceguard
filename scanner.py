"""
PromptGuard - Repo Scanner
Stage 1: Scans a git repository and produces a fingerprint.json
that the browser extension uses for DLP detection.
"""

import os
import re
import json
import math
import hashlib
import argparse
import tempfile
import subprocess
import shutil
from pathlib import Path
from collections import Counter
from datetime import datetime
from urllib.parse import urlparse

# ─────────────────────────────────────────────
# 1. SECRET PATTERNS
# Based on truffleHog / gitleaks patterns
# ─────────────────────────────────────────────
SECRET_PATTERNS = {
    "aws_access_key": {
        "pattern": r"\bAKIA[0-9A-Z]{16}\b",
        "severity": "critical"
    },
    "aws_secret_key": {
        "pattern": r"(?i)aws.{0,20}secret.{0,20}['\"][0-9a-zA-Z/+]{40}['\"]",
        "severity": "critical"
    },
    "github_token": {
        "pattern": r"\bghp_[a-zA-Z0-9]{36}\b",
        "severity": "critical"
    },
    "github_oauth": {
        "pattern": r"\bgho_[a-zA-Z0-9]{36}\b",
        "severity": "critical"
    },
    "gitlab_token": {
        "pattern": r"\bglpat-[a-zA-Z0-9\-]{20}\b",
        "severity": "critical"
    },
    "stripe_secret": {
        "pattern": r"\bsk_live_[a-zA-Z0-9]{24,}\b",
        "severity": "critical"
    },
    "stripe_publishable": {
        "pattern": r"\bpk_live_[a-zA-Z0-9]{24,}\b",
        "severity": "high"
    },
    "twilio_sid": {
        "pattern": r"\bAC[a-f0-9]{32}\b",
        "severity": "high"
    },
    "sendgrid_key": {
        "pattern": r"\bSG\.[a-zA-Z0-9\-_]{22}\.[a-zA-Z0-9\-_]{43}\b",
        "severity": "critical"
    },
    "brevo_smtp_key": {
        "pattern": r"\bxsmtpsib-[a-f0-9]{64}-[a-zA-Z0-9]{16}\b",
        "severity": "critical"
    },
    "private_key_block": {
        "pattern": r"-----BEGIN (RSA |EC |PGP |OPENSSH )?PRIVATE KEY( BLOCK)?-----",
        "severity": "critical"
    },
    "jwt_token": {
        "pattern": r"\beyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]{10,}\b",
        "severity": "high"
    },
    "db_connection_string": {
        "pattern": r"(?i)(mongodb|postgresql|postgres|mysql|redis|mssql|sqlserver):\/\/[^\s'\"]{10,}",
        "severity": "critical"
    },
    "generic_password_assignment": {
        "pattern": r"(?i)(?:password|passwd|pwd|secret|api_key|apikey|auth_token)\s*[=:]\s*['\"][^'\"]{8,}['\"]",
        "severity": "high"
    },
    "internal_ip": {
        "pattern": r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2[0-9]|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b",
        "severity": "medium"
    },
    "internal_url": {
        "pattern": r"https?:\/\/[a-zA-Z0-9\-\.]+\.(internal|corp|local|intranet|lan)\b",
        "severity": "medium"
    },
    "aadhaar_number": {
        "pattern": r"\b[2-9]{1}[0-9]{3}\s?[0-9]{4}\s?[0-9]{4}\b",
        "severity": "critical"
    },
    "pan_number": {
        "pattern": r"\b[A-Z]{5}[0-9]{4}[A-Z]{1}\b",
        "severity": "high"
    },
    "indian_phone": {
        "pattern": r"(?<!\d)(?:\+91|0)?[6-9]\d{9}(?!\d)",
        "severity": "medium"
    },
}

# ─────────────────────────────────────────────
# 2. PUBLIC LIBRARY WHITELIST
# Packages starting with these are NOT proprietary
# ─────────────────────────────────────────────
PUBLIC_PACKAGE_PREFIXES = {
    # Java
    "com.google", "com.android", "com.fasterxml", "com.amazonaws",
    "com.microsoft", "com.azure", "com.sun", "com.oracle",
    "com.squareup", "com.github", "com.cloudflare",
    "org.springframework", "org.apache", "org.hibernate",
    "org.junit", "org.mockito", "org.slf4j", "org.bouncycastle",
    "org.postgresql", "org.mongodb", "org.elasticsearch",
    "io.netty", "io.grpc", "io.micrometer", "io.swagger",
    "io.jsonwebtoken", "io.lettuce",
    "javax.", "jakarta.",
    # Python
    "django", "flask", "fastapi", "sqlalchemy", "celery",
    "requests", "boto3", "pytest", "numpy", "pandas",
    "pydantic", "uvicorn", "gunicorn",
    # JS/Node
    "react", "vue", "angular", "express", "lodash",
    "axios", "webpack", "babel", "eslint", "jest",
}

# Generic class/function names — not worth flagging
GENERIC_NAMES = {
    "utils", "util", "helper", "helpers", "base", "abstract",
    "manager", "service", "controller", "handler", "factory",
    "builder", "config", "configuration", "constants", "constant",
    "exception", "error", "response", "request", "model",
    "entity", "dto", "dao", "repository", "interface",
    "test", "tests", "spec", "mock", "stub", "main",
    "application", "app", "index", "init", "setup",
    "common", "shared", "generic", "default", "base",
}

# Business domain terms that suggest sensitive/proprietary content
BUSINESS_DOMAIN_TERMS = {
    # Finance / Banking
    "ledger", "nostro", "vostro", "remittance", "swift",
    "iban", "clearing", "settlement", "reconciliation",
    "portfolio", "wealth", "premium", "tier", "yield",
    "collateral", "mortgage", "underwriting", "actuarial",
    # Healthcare
    "hl7", "dicom", "icd10", "npi", "formulary", "ehr",
    "emr", "hipaa", "patient", "diagnosis", "prescription",
    "clinical", "pharmacy", "insurance", "claim",
    # Logistics
    "awb", "consignee", "shipper", "incoterm", "waybill",
    "manifest", "customs", "tariff", "freight",
    # General enterprise
    "proprietary", "confidential", "internal", "restricted",
    "clientdata", "clientcode", "clientname",
}

# File extensions to scan
CODE_EXTENSIONS = {
    ".java", ".py", ".js", ".ts", ".jsx", ".tsx",
    ".cs", ".go", ".rb", ".php", ".kt", ".scala",
    ".properties", ".yml", ".yaml", ".xml", ".env",
    ".config", ".ini", ".conf", ".json",
}

# Files/dirs to always skip
SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".gradle",
    "build", "dist", "target", "out", ".idea", ".vscode",
    "vendor", "venv", ".env", "coverage", ".nyc_output",
}

SKIP_FILES = {
    "package-lock.json", "yarn.lock", "poetry.lock",
    "Pipfile.lock", "composer.lock", "Gemfile.lock",
}


# ─────────────────────────────────────────────
# 3. EXTRACTION FUNCTIONS
# ─────────────────────────────────────────────

def is_public_package(package_name: str) -> bool:
    """Check if a package belongs to a known public library."""
    package_lower = package_name.lower()
    for prefix in PUBLIC_PACKAGE_PREFIXES:
        if package_lower.startswith(prefix.lower()):
            return True
    return False


def calculate_entropy(text: str) -> float:
    """
    Shannon entropy — high entropy strings are likely secrets.
    A random API key has entropy > 4.0
    A normal word has entropy < 3.0
    """
    if not text:
        return 0
    counter = Counter(text)
    length = len(text)
    entropy = -sum(
        (count / length) * math.log2(count / length)
        for count in counter.values()
    )
    return entropy


def extract_java_packages(content: str) -> list[str]:
    """Extract Java/Kotlin package declarations."""
    packages = []
    # package com.example.something
    pattern = r'^package\s+([\w\.]+)\s*;?'
    for match in re.finditer(pattern, content, re.MULTILINE):
        pkg = match.group(1).strip()
        if not is_public_package(pkg) and len(pkg.split('.')) >= 3:
            packages.append(pkg)
    return packages


def extract_java_imports(content: str) -> list[str]:
    """Extract non-public Java imports — suggests what APIs are being used."""
    imports = []
    pattern = r'^import\s+([\w\.]+)\s*;'
    for match in re.finditer(pattern, content, re.MULTILINE):
        imp = match.group(1).strip()
        if not is_public_package(imp) and len(imp.split('.')) >= 3:
            imports.append(imp)
    return imports


def extract_java_class_names(content: str) -> list[str]:
    """Extract class and interface names from Java/Kotlin."""
    names = []
    pattern = r'(?:public|private|protected)?\s*(?:class|interface|enum|record)\s+([A-Z][a-zA-Z0-9]+)'
    for match in re.finditer(pattern, content):
        name = match.group(1)
        # Skip generic names and short names
        if (name.lower() not in GENERIC_NAMES and
                len(name) > 8 and
                any(term in name.lower() for term in BUSINESS_DOMAIN_TERMS)):
            names.append(name)
    return names


def extract_python_packages(content: str, filepath: str) -> list[str]:
    """Extract Python package info from setup.py, pyproject.toml, or __init__.py."""
    packages = []
    # From setup.py: name="clientname-module"
    pattern = r'name\s*=\s*["\']([a-zA-Z0-9\-_\.]+)["\']'
    for match in re.finditer(pattern, content):
        pkg = match.group(1)
        if not is_public_package(pkg) and len(pkg) > 4:
            packages.append(pkg)
    return packages


def extract_python_class_names(content: str) -> list[str]:
    """Extract Python class names."""
    names = []
    pattern = r'^class\s+([A-Z][a-zA-Z0-9]+)'
    for match in re.finditer(pattern, content, re.MULTILINE):
        name = match.group(1)
        if (name.lower() not in GENERIC_NAMES and
                len(name) > 8 and
                any(term in name.lower() for term in BUSINESS_DOMAIN_TERMS)):
            names.append(name)
    return names


def extract_js_patterns(content: str) -> list[str]:
    """Extract module names and class names from JS/TS."""
    patterns = []
    # Class names
    class_pattern = r'(?:class|interface)\s+([A-Z][a-zA-Z0-9]+)'
    for match in re.finditer(class_pattern, content):
        name = match.group(1)
        if (name.lower() not in GENERIC_NAMES and
                len(name) > 8 and
                any(term in name.lower() for term in BUSINESS_DOMAIN_TERMS)):
            patterns.append(name)
    return patterns


def extract_domain_vocabulary(content: str) -> list[str]:
    """
    Extract business domain terms from comments and string literals.
    These help detect contextual leaks even without exact matches.
    """
    found_terms = []
    content_lower = content.lower()
    for term in BUSINESS_DOMAIN_TERMS:
        if term in content_lower:
            found_terms.append(term)
    return found_terms


def scan_for_secrets(content: str, filepath: str) -> list[dict]:
    """Scan file content for secrets using all defined patterns."""
    findings = []
    for secret_type, config in SECRET_PATTERNS.items():
        for match in re.finditer(config["pattern"], content):
            matched_value = match.group(0)
            # For generic password assignments, check entropy of the value
            if secret_type == "generic_password_assignment":
                # Extract just the value part after = or :
                value_match = re.search(r'[=:]\s*[\'"]([^\'"]+)[\'"]', matched_value)
                if value_match:
                    value = value_match.group(1)
                    if calculate_entropy(value) < 3.5:
                        continue  # Low entropy = probably not a real secret
            findings.append({
                "type": secret_type,
                "severity": config["severity"],
                "file": filepath,
                "line": content[:match.start()].count('\n') + 1,
                # Store a hash of the value, never the actual secret
                "value_hash": hashlib.sha256(matched_value.encode()).hexdigest()[:16],
                # Store first 6 chars for context (e.g. "AKIA..") 
                "preview": matched_value[:6] + "..." if len(matched_value) > 6 else matched_value,
            })
    return findings


# ─────────────────────────────────────────────
# 4. MAIN SCANNER
# ─────────────────────────────────────────────

def scan_repository(repo_path: str, project_name: str) -> dict:
    """
    Main scanner function.
    Walks the entire repository and builds a fingerprint.
    """
    repo_path = Path(repo_path)

    fingerprint = {
        "version": "1.0",
        "project": project_name,
        "scanned_at": datetime.utcnow().isoformat(),
        "scanner_version": "0.1.0",

        # What to match in the browser extension
        "packages": [],          # Exact package/namespace strings
        "class_names": [],       # Business-specific class names
        "domain_vocabulary": [], # Domain terms for context scoring
        "internal_urls": [],     # Internal hostnames and endpoints
        "internal_ips": [],      # Internal IP addresses

        # Secrets found - for immediate developer notification
        # We do NOT store actual secret values, only metadata
        "secrets_found": [],

        # Stats for dashboard display
        "stats": {
            "files_scanned": 0,
            "files_skipped": 0,
            "total_patterns": 0,
            "languages_detected": [],
        }
    }

    packages_set = set()
    class_names_set = set()
    domain_terms_set = set()
    internal_urls_set = set()
    internal_ips_set = set()
    languages_detected = set()

    for root, dirs, files in os.walk(repo_path):
        # Skip unwanted directories in-place
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]

        for filename in files:
            if filename in SKIP_FILES:
                fingerprint["stats"]["files_skipped"] += 1
                continue

            filepath = Path(root) / filename
            ext = filepath.suffix.lower()

            if ext not in CODE_EXTENSIONS:
                fingerprint["stats"]["files_skipped"] += 1
                continue

            # Read file content
            try:
                content = filepath.read_text(encoding='utf-8', errors='ignore')
            except Exception:
                fingerprint["stats"]["files_skipped"] += 1
                continue

            fingerprint["stats"]["files_scanned"] += 1
            relative_path = str(filepath.relative_to(repo_path))

            # Detect language
            lang_map = {
                ".java": "java", ".kt": "kotlin", ".scala": "scala",
                ".py": "python", ".js": "javascript", ".ts": "typescript",
                ".jsx": "javascript", ".tsx": "typescript",
                ".cs": "csharp", ".go": "go",
            }
            if ext in lang_map:
                languages_detected.add(lang_map[ext])

            # ── Extract packages ──
            if ext in {".java", ".kt", ".scala"}:
                for pkg in extract_java_packages(content):
                    packages_set.add(pkg)
                for imp in extract_java_imports(content):
                    # Only keep the top 3 levels e.g. com.clientname.module
                    parts = imp.split('.')
                    if len(parts) >= 3:
                        packages_set.add('.'.join(parts[:3]))
                for name in extract_java_class_names(content):
                    class_names_set.add(name)

            elif ext == ".py":
                for pkg in extract_python_packages(content, relative_path):
                    packages_set.add(pkg)
                for name in extract_python_class_names(content):
                    class_names_set.add(name)

            elif ext in {".js", ".ts", ".jsx", ".tsx"}:
                for name in extract_js_patterns(content):
                    class_names_set.add(name)

            # ── Extract domain vocabulary ──
            for term in extract_domain_vocabulary(content):
                domain_terms_set.add(term)

            # ── Extract internal URLs ──
            url_pattern = r"https?:\/\/[a-zA-Z0-9\-\.]+\.(internal|corp|local|intranet|lan)[\/\w\-\.]*"
            for match in re.finditer(url_pattern, content):
                internal_urls_set.add(match.group(0))

            # ── Extract internal IPs ──
            ip_pattern = r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2[0-9]|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b"
            for match in re.finditer(ip_pattern, content):
                internal_ips_set.add(match.group(0))

            # ── Scan for secrets ──
            secrets = scan_for_secrets(content, relative_path)
            fingerprint["secrets_found"].extend(secrets)

    # Deduplicate and sort everything
    fingerprint["packages"] = sorted(list(packages_set))
    fingerprint["class_names"] = sorted(list(class_names_set))
    fingerprint["domain_vocabulary"] = sorted(list(domain_terms_set))
    fingerprint["internal_urls"] = sorted(list(internal_urls_set))
    fingerprint["internal_ips"] = sorted(list(internal_ips_set))
    fingerprint["stats"]["languages_detected"] = sorted(list(languages_detected))
    fingerprint["stats"]["total_patterns"] = (
        len(fingerprint["packages"]) +
        len(fingerprint["class_names"]) +
        len(fingerprint["internal_urls"]) +
        len(fingerprint["internal_ips"])
    )

    return fingerprint


def print_summary(fingerprint: dict):
    """Print a human-readable summary of what was found."""
    print("\n" + "="*60)
    print(f"  PromptGuard Scanner — Results")
    print("="*60)
    print(f"  Project:        {fingerprint['project']}")
    print(f"  Scanned at:     {fingerprint['scanned_at']}")
    print(f"  Files scanned:  {fingerprint['stats']['files_scanned']}")
    print(f"  Files skipped:  {fingerprint['stats']['files_skipped']}")
    print(f"  Languages:      {', '.join(fingerprint['stats']['languages_detected']) or 'none detected'}")
    print()
    print(f"  Patterns extracted:")
    print(f"    Packages/namespaces:  {len(fingerprint['packages'])}")
    print(f"    Business class names: {len(fingerprint['class_names'])}")
    print(f"    Domain vocabulary:    {len(fingerprint['domain_vocabulary'])}")
    print(f"    Internal URLs:        {len(fingerprint['internal_urls'])}")
    print(f"    Internal IPs:         {len(fingerprint['internal_ips'])}")
    print()

    # Secrets summary — grouped by severity
    if fingerprint["secrets_found"]:
        by_severity = {}
        for s in fingerprint["secrets_found"]:
            sev = s["severity"]
            by_severity[sev] = by_severity.get(sev, 0) + 1

        print(f"  ⚠️  SECRETS FOUND: {len(fingerprint['secrets_found'])}")
        for sev in ["critical", "high", "medium", "low"]:
            if sev in by_severity:
                print(f"    {sev.upper()}: {by_severity[sev]}")
        print()
        print("  Secret details:")
        for secret in fingerprint["secrets_found"][:10]:  # Show first 10
            print(f"    [{secret['severity'].upper()}] {secret['type']}")
            print(f"      File: {secret['file']} (line {secret['line']})")
            print(f"      Preview: {secret['preview']}")
        if len(fingerprint["secrets_found"]) > 10:
            print(f"    ... and {len(fingerprint['secrets_found']) - 10} more")
    else:
        print("  ✅ No secrets detected")

    print()
    if fingerprint["packages"]:
        print("  Sample packages detected:")
        for pkg in fingerprint["packages"][:5]:
            print(f"    - {pkg}")
        if len(fingerprint["packages"]) > 5:
            print(f"    ... and {len(fingerprint['packages']) - 5} more")

    print()
    print(f"  Total fingerprint patterns: {fingerprint['stats']['total_patterns']}")
    print("="*60 + "\n")


# ─────────────────────────────────────────────
# 5. CLI ENTRY POINT
# ─────────────────────────────────────────────

def get_clone_url(repo_url: str, token: str) -> str:
    if not token:
        return repo_url
    
    parsed = urlparse(repo_url)
    domain = parsed.hostname.lower() if parsed.hostname else ""
    
    auth_prefix = token
    if "gitlab" in domain:
        auth_prefix = f"oauth2:{token}"
    elif "bitbucket" in domain:
        auth_prefix = f"x-token-auth:{token}"
        
    netloc = f"{auth_prefix}@{parsed.netloc}"
    new_url = parsed._replace(netloc=netloc).geturl()
    
    if not new_url.endswith('.git'):
        new_url += ".git"
    return new_url

def main():
    parser = argparse.ArgumentParser(
        description="PromptGuard Scanner — Extract fingerprints from a codebase"
    )
    parser.add_argument(
        "--repo",
        required=True,
        help="Git URL or local path to the repository to scan"
    )
    parser.add_argument(
        "--token",
        help="Token for cloning private Git repositories"
    )
    parser.add_argument(
        "--project",
        default="unnamed-project",
        help="Project name (used in fingerprint metadata)"
    )
    parser.add_argument(
        "--output",
        default="fingerprint.json",
        help="Output file path (default: fingerprint.json)"
    )
    parser.add_argument(
        "--pretty",
        action="store_true",
        help="Pretty-print the JSON output"
    )

    args = parser.parse_args()

    is_url = args.repo.startswith("http://") or args.repo.startswith("https://") or args.repo.startswith("git@")

    if is_url:
        clone_url = get_clone_url(args.repo, args.token)
        print(f"Cloning {args.repo} ...")
        temp_dir = tempfile.mkdtemp()
        try:
            result = subprocess.run(
                ["git", "clone", "--depth", "1", clone_url, temp_dir],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True
            )
            if result.returncode != 0:
                print(f"Error cloning repository: {result.stderr}")
                return
            
            print(f"Scanning: {args.repo}")
            print(f"Project:  {args.project}")
            print("Please wait...")
            
            fingerprint = scan_repository(temp_dir, args.project)
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)
    else:
        if not os.path.exists(args.repo):
            print(f"Error: Path '{args.repo}' does not exist.")
            return

        print(f"Scanning: {args.repo}")
        print(f"Project:  {args.project}")
        print("Please wait...")

        fingerprint = scan_repository(args.repo, args.project)

    # Write output
    indent = 2 if args.pretty else None
    output_path = args.output
    with open(output_path, 'w') as f:
        json.dump(fingerprint, f, indent=indent)

    print_summary(fingerprint)
    print(f"Fingerprint saved to: {output_path}")


if __name__ == "__main__":
    main()
