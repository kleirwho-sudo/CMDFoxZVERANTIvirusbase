# -*- coding: utf-8 -*-
# ==================== ДАТАКЛАССЫ ====================
@dataclass
class FileAnalysisResult:
    """Результат анализа файла"""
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
    """Результат анализа URL"""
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

# ==================== УТИЛИТЫ ====================

def normalize_user_path(raw: str) -> str:
    """Нормализация пути из аргумента терминала: кавычки, ~, %VAR%."""
    if not raw:
        return ""
    path = raw.strip()
    if (path.startswith('"') and path.endswith('"')) or (path.startswith("'") and path.endswith("'")):
        path = path[1:-1]
    path = os.path.expanduser(os.path.expandvars(path))
    return os.path.normpath(path)


def _split_cli_tail(argv_tail: List[str]) -> Tuple[str, str]:
    """Разбор хвоста argv: команда и аргумент (путь/URL)."""
    if not argv_tail:
        return "", ""
    first = argv_tail[0].strip()
    if not first:
        return "", ""
    lower = first.lower()
    path_commands = {"/files", "/file", "/scansf", "/scan-ip"}
    if lower in path_commands and len(argv_tail) > 1:
        return first, " ".join(argv_tail[1:]).strip()
    if " " in first:
        cmd, _, arg = first.partition(" ")
        return cmd.strip(), arg.strip()
    return first, ""


def initialize_runtime() -> bool:
    """Инициализация .env, VT и глобального config. False — остановка."""
    global config
    if not os.path.exists(ENV_PATH):
        orange_print("❌ ОШИБКА: Файл .env не найден!")
        orange_print("📁 Создайте файл .env в директории бота и заполните его:")
        orange_print(f"   Путь: {ENV_PATH}")
        orange_print("\n📝 Пример содержимого .env:")
        for _ln in ENV_TEMPLATE.strip().splitlines():
            orange_print(_ln)
        orange_print("ENABLE_AI_ANALYSIS=true")
        orange_print("ENABLE_YARA_SCAN=true")
        orange_print("ENABLE_HEURISTICS=true")
        orange_print("LOG_LEVEL=INFO")
        orange_print("\n⚠️ После создания .env перезапустите бота!")
        return False
    config = load_dotenv()
    init_virustotal_scanner()
    return True


def dispatch_command(command: str) -> bool:
    """
    Выполнение одной команды. Возвращает False для выхода из приложения.
    """
    if not command:
        return True
    lower = command.lower()
    if lower in ["/help", "help"]:
        show_help()
    elif lower in ["/foxlanguagerus", "/foxlanguageen"]:
        if lower == "/foxlanguagerus":
            orange_print("🇷🇺 Русский язык установлен")
        else:
            orange_print("🇬🇧 English language set")
    elif lower in ["/history", "history"]:
        show_history()
    elif lower.startswith("/scan-ip"):
        parts = command.split(maxsplit=1)
        if len(parts) > 1:
            scan_url_command(parts[1].strip())
        else:
            orange_print("❌ Укажите URL для анализа")
            orange_print("Пример: /scan-ip google.com")
    elif lower.startswith("/scansf"):
        parts = command.split(maxsplit=1)
        if len(parts) > 1:
            scan_file_command(parts[1].strip())
        else:
            orange_print("❌ Укажите URL файла для анализа")
            orange_print("Пример: /scansf http://example.com/file.exe")
    elif lower.startswith("/files") or lower.startswith("/file"):
        parts = command.split(maxsplit=1)
        if len(parts) > 1:
            scan_local_file_command(normalize_user_path(parts[1]))
        else:
            orange_print("❌ Укажите путь к файлу для сканирования")
            orange_print('Пример: /files "C:\\Users\\User\\Downloads\\file.exe"')
            orange_print("Пример: /files ./document.pdf")
    elif lower in ["/exit", "exit", "quit", "/quit"]:
        orange_print(f"🦊 {APP_TAG} завершает работу. До встречи!")
        return False
    else:
        orange_print(f"❌ Неизвестная команда: {command}")
        orange_print("Введите /help для получения справки")
    return True


def run_startup_from_argv(argv: Optional[List[str]] = None) -> int:
    """Одноразовый запуск команды из argv терминала."""
    args = list(argv if argv is not None else sys.argv[1:])
    if not args:
        return -1
    cmd, arg = _split_cli_tail(args)
    if not cmd:
        return -1
    lower = cmd.lower()
    if lower in ("/help", "help", "-h", "--help"):
        show_help()
        return 0
    if not initialize_runtime():
        return 1
    print_logo()
    if lower in ("/exit", "exit", "quit"):
        return 0
    full = f"{cmd} {arg}".strip() if arg else cmd
    if not dispatch_command(full):
        return 0
    return 0



def ensure_env_file():
    """Создание .env файла если не существует"""
    if not os.path.exists(ENV_PATH):
        env_template = ENV_TEMPLATE
        with open(ENV_PATH, "w", encoding="utf-8") as f:
            f.write(env_template)
        orange_print(f"✅ .env создан: {ENV_PATH}")
        orange_print("⚠️ Заполните .env (токены/ключи) и перезапустите бота")
        return False
    return True

def load_dotenv():
    """Загрузка конфигурации из .env"""
    config = {
        "VIRUSTOTAL_API_KEY": "",
        "GIGACHAT_CREDENTIALS_B64": "",
        "MAX_FILE_SIZE_MB": 25,
        "SCAN_TIMEOUT": 45,
        "ENABLE_AI_ANALYSIS": True,
        "ENABLE_YARA_SCAN": True,
        "ENABLE_HEURISTICS": True,
        "LOG_LEVEL": "INFO"
    }
    
    if os.path.exists(ENV_PATH):
        with open(ENV_PATH, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, value = line.split("=", 1)
                    key = key.strip()
                    value = value.strip()
                    
                    if key in config:
                        if key.endswith("_TIMEOUT") or key.endswith("_SIZE_MB"):
                            try:
                                config[key] = int(value)
                            except ValueError:
                                pass
                        elif key in ["ENABLE_AI_ANALYSIS", "ENABLE_YARA_SCAN", "ENABLE_HEURISTICS"]:
                            config[key] = value.lower() in ["true", "1", "yes", "y"]
                        else:
                            config[key] = value
    
    global VIRUSTOTAL_API_KEY
    VIRUSTOTAL_API_KEY = config.get("VIRUSTOTAL_API_KEY", "").strip()
    
    return config

# ==================== БАЗА ДАННЫХ ====================
class DatabaseManager:
    """Менеджер базы данных для хранения сканирований и статистики"""
    
    def __init__(self, db_path: str):
        self.db_path = db_path
        self.init_db()
    
    def init_db(self):
        """Инициализация базы данных"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Таблица истории сканирований
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_type TEXT NOT NULL,
                target TEXT NOT NULL,
                file_hash TEXT,
                file_name TEXT,
                file_size INTEGER,
                risk_score REAL,
                risk_level TEXT,
                is_malicious INTEGER,
                verdict TEXT,
                threats TEXT,
                indicators TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                processing_time REAL,
                ai_used INTEGER DEFAULT 0
            )
        """)
        
        conn.commit()
        conn.close()
    
    def save_scan(self, scan_data: dict):
        """Сохранение сканирования в базу"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            cursor.execute("""
                INSERT INTO scan_history 
                (scan_type, target, file_hash, file_name, 
                 file_size, risk_score, risk_level, is_malicious, verdict, threats, 
                 indicators, processing_time, ai_used)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                scan_data.get('scan_type'),
                scan_data.get('target'),
                scan_data.get('file_hash'),
                scan_data.get('file_name'),
                scan_data.get('file_size'),
                scan_data.get('risk_score'),
                scan_data.get('risk_level'),
                scan_data.get('is_malicious'),
                scan_data.get('verdict'),
                json.dumps(scan_data.get('threats', [])),
                json.dumps(scan_data.get('indicators', [])),
                scan_data.get('processing_time'),
                scan_data.get('ai_used', 0)
            ))
            
            conn.commit()
            
        except Exception as e:
            orange_print(f"Ошибка сохранения сканирования: {e}")
            conn.rollback()
        finally:
            conn.close()
    
    def get_history(self, limit: int = 10):
        """Получение истории сканирований"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT target, file_name, risk_level, verdict, timestamp, processing_time
            FROM scan_history 
            ORDER BY timestamp DESC 
            LIMIT ?
        """, (limit,))
        
        rows = cursor.fetchall()
        conn.close()
        return rows

# Инициализация менеджера БД
DB_PATH = os.path.join(APP_ROOT, "zfox_console.db")
db_manager = DatabaseManager(DB_PATH)

