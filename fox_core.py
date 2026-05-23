# -*- coding: utf-8 -*-
"""Ядро CMDFox: консоль, пути, данные, зависимости."""
import configparser
import json
import os
import sys

APP_NAME = "CMFox"
APP_VERSION = "4.1"
APP_TAG = f"{APP_NAME} V{APP_VERSION}"

ENV_TEMPLATE = """VIRUSTOTAL_API_KEY=впишитие сюда
GIGACHAT_CREDENTIALS_B64=впишите сюда
MAX_FILE_SIZE_MB=25
SCAN_TIMEOUT=45
ENABLE_AI_ANALYSIS=true
ENABLE_YARA_SCAN=true
ENABLE_HEURISTICS=true
LOG_LEVEL=INFO
"""


def app_root():
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


APP_ROOT = app_root()
SCRIPT_DIR = APP_ROOT
ENV_PATH = os.path.join(APP_ROOT, ".env")
DIRTY_DIR = os.path.join(APP_ROOT, "DIRTY")
HISTORY_DIR = os.path.join(APP_ROOT, "history")
QUARANTINE_DIR = os.path.join(APP_ROOT, "quarantine")
SCANHTML_DIR = os.path.join(APP_ROOT, "scanHTML")

for _d in (DIRTY_DIR, HISTORY_DIR, QUARANTINE_DIR, SCANHTML_DIR):
    os.makedirs(_d, exist_ok=True)

config = {}
VIRUSTOTAL_API_KEY = ""
DEFAULT_VIRUSTOTAL_API_KEY = ""
magic = yara = ssdeep = tlsh = lief = None
db_manager = ai_manager = virustotal_scanner = None
file_analyzer = url_analyzer = None

SAFE_DOMAINS = set()
HIGH_RISK_EXTENSIONS = set()
OBFUSCATION_PATTERNS = []
MITRE_TACTICS = {}
AI_SERVICES = {}
MAX_FILE_SIZE_BYTES = 25 * 1024 * 1024
MAX_ARCHIVE_FILES = 20
MAX_ARCHIVE_DEPTH = 3
REQUEST_TIMEOUT = 45
SCAN_WAIT_SECONDS = 30
VIRUSTOTAL_SCAN_DELAY = 25


def _read_json(name):
    p = os.path.join(APP_ROOT, name)
    return json.loads(open(p, encoding="utf-8").read()) if os.path.isfile(p) else {}


def load_static_data():
    global SAFE_DOMAINS, HIGH_RISK_EXTENSIONS, OBFUSCATION_PATTERNS, MITRE_TACTICS, AI_SERVICES
    global MAX_FILE_SIZE_BYTES, MAX_ARCHIVE_FILES, MAX_ARCHIVE_DEPTH
    global REQUEST_TIMEOUT, SCAN_WAIT_SECONDS, VIRUSTOTAL_SCAN_DELAY
    d1, d2, d3, d4, d5 = _read_json("Data_1"), _read_json("Data_2"), _read_json("Data_3"), _read_json("Data_4"), _read_json("Data_5")
    SAFE_DOMAINS = set(d1.get("safe_domains", []))
    HIGH_RISK_EXTENSIONS = set(d1.get("high_risk_extensions", []))
    OBFUSCATION_PATTERNS = [(a, b) for a, b in d2.get("obfuscation_patterns", [])]
    MITRE_TACTICS = d3.get("mitre_tactics", {})
    g = d4.get("gigachat", {})
    o = d4.get("openai", {})
    AI_SERVICES = {
        "gigachat": {"credentials_b64": "", "auth_url": g.get("auth_url", ""), "model_url": g.get("model_url", ""), "model": g.get("model", "GigaChat-Pro"), "cache": {"token": None, "expires_at": 0}},
        "openai": {"api_key": "", "model": o.get("model", "gpt-4"), "url": o.get("url", "")},
    }
    lim = d5.get("limits", {})
    cp = configparser.ConfigParser()
    ini = os.path.join(APP_ROOT, "fox_app.ini")
    if os.path.isfile(ini):
        cp.read(ini, encoding="utf-8")
        if cp.has_section("limits"):
            lim = {**lim, **dict(cp["limits"])}
    mb = int(float(lim.get("max_file_size_mb", 25)))
    MAX_FILE_SIZE_BYTES = mb * 1024 * 1024
    MAX_ARCHIVE_FILES = int(lim.get("max_archive_files", 20))
    MAX_ARCHIVE_DEPTH = int(lim.get("max_archive_depth", 3))
    REQUEST_TIMEOUT = int(lim.get("request_timeout", 45))
    SCAN_WAIT_SECONDS = int(lim.get("scan_wait_seconds", 30))
    VIRUSTOTAL_SCAN_DELAY = int(lim.get("virustotal_scan_delay", 25))


class Colors:
    ORANGE = '\033[38;5;208m'
    RED = '\033[38;5;196m'
    GREEN = '\033[38;5;46m'
    YELLOW = '\033[38;5;226m'
    BLUE = '\033[38;5;39m'
    LIGHT_BLUE = '\033[38;5;111m'
    DARK_BLUE = '\033[38;5;27m'
    PURPLE = '\033[38;5;129m'
    CYAN = '\033[38;5;51m'
    WHITE = '\033[38;5;255m'
    GRAY = '\033[38;5;245m'
    BOLD = '\033[1m'
    RESET = '\033[0m'


def orange_print(text):
    print(f"{Colors.ORANGE}{text}{Colors.RESET}")


def blue_print(text):
    print(f"{Colors.BLUE}{text}{Colors.RESET}")


def print_logo():
    print("\033[38;5;39m")
    print(r"""
          /▓▓▓▓▓▓▓▓▓▓\          /▓▓▓▓▓▓▓▓▓▓\         \▓▓\      /▓▓/
         /▓▓/        \\        /▓▓/      \▓▓\         \▓▓\    /▓▓/
        /▓▓/______    \\      /▓▓/        \▓▓\         \▓▓\  /▓▓/
       /▓▓/      /     \\    /▓▓/          \▓▓\         \▓▓\/▓▓/
      /▓▓▓▓▓▓▓▓▓/       \\  |▓▓|            |▓▓|         >▓▓▓▓<
     /▓▓/                \\ |▓▓|            |▓▓|        /▓▓/\▓▓\
    /▓▓/                  \\ \▓▓\          /▓▓/        /▓▓/  \▓▓\
   /▓▓/                    \\ \▓▓\________/▓▓/        /▓▓/    \▓▓\
  /▓▓/                      \\ \▓▓▓▓▓▓▓▓▓▓/        /▓▓/      \▓▓\
  \__/                       \____________/        \__/        \__/
                                 [ 4.1 ]
""")
    print("\033[0m")


def _bootstrap_console():
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")
    os.environ.setdefault("PYTHONUTF8", "1")
    for sn in ("stdout", "stderr", "stdin"):
        st = getattr(sys, sn, None)
        if st and hasattr(st, "reconfigure"):
            try:
                st.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    if os.name == "nt":
        try:
            import ctypes
            k = ctypes.windll.kernel32
            ev = 0x0004
            for hid in (-11, -12):
                h = k.GetStdHandle(hid)
                m = ctypes.c_uint32()
                if k.GetConsoleMode(h, ctypes.byref(m)):
                    k.SetConsoleMode(h, m.value | ev)
        except Exception:
            pass


def _print_pip_install_help(missing=None):
    orange_print("python -m pip install --upgrade pip setuptools wheel")
    if os.name == "nt":
        orange_print("python -m pip install requests python-magic-bin pillow beautifulsoup4 openpyxl pdfplumber python-docx python-whois dnspython py7zr rarfile pyelftools olefile pefile tlsh lief")
    if missing:
        orange_print(f"Не хватает: {', '.join(missing)}")


def load_dependencies():
    global magic, yara, ssdeep, tlsh, lief
    missing = []
    for mod, pip in [
        ("requests", "requests"), ("py7zr", "py7zr"), ("rarfile", "rarfile"),
        ("pefile", "pefile"), ("olefile", "olefile"), ("PIL", "pillow"),
        ("pdfplumber", "pdfplumber"), ("docx", "python-docx"), ("openpyxl", "openpyxl"),
        ("bs4", "beautifulsoup4"), ("whois", "python-whois"), ("dns", "dnspython"),
    ]:
        try:
            __import__(mod if mod != "dns" else "dns.resolver")
        except ImportError:
            missing.append(pip)
    if missing:
        orange_print("Ошибка: не установлены обязательные пакеты.")
        _print_pip_install_help(missing)
        sys.exit(1)
    import requests, py7zr, rarfile, pefile, olefile
    from PIL import Image
    import pdfplumber
    from docx import Document
    import openpyxl
    from bs4 import BeautifulSoup
    import whois
    import dns.resolver, dns.reversename, dns.exception
    globals()["requests"] = requests
    globals()["py7zr"] = py7zr
    globals()["rarfile"] = rarfile
    globals()["pefile"] = pefile
    globals()["olefile"] = olefile
    globals()["Image"] = Image
    globals()["pdfplumber"] = pdfplumber
    globals()["Document"] = Document
    globals()["openpyxl"] = openpyxl
    globals()["BeautifulSoup"] = BeautifulSoup
    globals()["whois"] = whois
    globals()["dns"] = dns
    for name, mod in [("magic", "magic"), ("yara", "yara"), ("ssdeep", "ssdeep"), ("tlsh", "tlsh"), ("lief", "lief")]:
        try:
            globals()[name] = __import__(mod)
        except ImportError:
            globals()[name] = None


import sqlite3, hashlib, base64, json, time, re, zipfile, tarfile, socket, logging
import asyncio, mimetypes, pickle, tempfile, subprocess, threading, math
from io import BytesIO
from pathlib import Path
from urllib.parse import urlparse, quote, unquote
from datetime import datetime, timedelta
from dataclasses import dataclass
from typing import Dict, List, Tuple, Optional, Any, BinaryIO
from collections import defaultdict

@dataclass
class FileAnalysisResult:
    file_hash: str
    file_name: str
    file_size: int
    file_type: str
    mime_type: str
    risk_score: float
    risk_level: str
    is_malicious: bool
    verdict: str
    threats_detected: List[str]
    indicators: List[str]
    signatures: List[str]
    contacted_domains: List[str]
    contacted_ips: List[str]
    yara_matches: List[str]
    metadata: Dict[str, Any]
    ai_analysis: Optional[str] = None
    mitre_tactics: List[str] = None
    recommendations: List[str] = None
    def __post_init__(self):
        if self.mitre_tactics is None:
            self.mitre_tactics = []
        if self.recommendations is None:
            self.recommendations = []

@dataclass
class URLAnalysisResult:
    url: str
    domain: str
    ip_address: str
    country: str
    asn: str
    risk_score: float
    risk_level: str
    is_malicious: bool
    categories: List[str]
    threats_detected: List[str]
    redirect_chain: List[str]
    certificates: List[Dict]
    whois_info: Dict[str, Any]
    dns_records: Dict[str, List]
    ai_analysis: Optional[str] = None

def normalize_user_path(raw: str) -> str:
    if not raw:
        return ""
    path = raw.strip()
    if (path.startswith('"') and path.endswith('"')) or (path.startswith("'") and path.endswith("'")):
        path = path[1:-1]
    path = os.path.expanduser(os.path.expandvars(path))
    return os.path.normpath(path)

_bootstrap_console()
load_static_data()
load_dependencies()
