# -*- coding: utf-8 -*-
# ==================== АНАЛИЗАТОР ФАЙЛОВ ====================
class FileAnalyzer:
    """Анализатор файлов"""
    
    def __init__(self):
        try:
            self.magic = magic.Magic(mime=True)
        except:
            self.magic = None
        self.yara_rules = self.load_yara_rules()
    
    def load_yara_rules(self):
        """Загрузка YARA правил"""
        rules = []
        if not yara:
            return rules
        for rules_root in (DIRTY_DIR, QUARANTINE_DIR):
            if not os.path.isdir(rules_root):
                continue
            for file in os.listdir(rules_root):
                if file.endswith('.yar') or file.endswith('.yara'):
                    try:
                        rule_path = os.path.join(rules_root, file)
                        rules.append(yara.compile(filepath=rule_path))
                    except Exception as e:
                        orange_print(f"Ошибка загрузки YARA правила {file}: {e}")
        return rules
    
    def detect_file_type_detailed(self, data: bytes, file_name: str = "") -> Tuple[str, str, Dict]:
        """Детектирование типа файла"""
        if self.magic:
            mime_type = self.magic.from_buffer(data[:4096])
        else:
            mime_type = "application/octet-stream"
        
        file_extension = os.path.splitext(file_name)[1].lower() if file_name else ""
        
        # Детальный анализ по сигнатурам
        signatures = {
            b"MZ": ("PE executable", "application/x-dosexec"),
            b"\x7fELF": ("ELF executable", "application/x-executable"),
            b"\xca\xfe\xba\xbe": ("Java class", "application/java"),
            b"PK\x03\x04": ("ZIP archive", "application/zip"),
            b"PK\x05\x06": ("ZIP archive", "application/zip"),
            b"PK\x07\x08": ("ZIP archive", "application/zip"),
            b"Rar!\x1a\x07\x00": ("RAR archive", "application/x-rar"),
            b"Rar!\x1a\x07\x01\x00": ("RAR5 archive", "application/x-rar"),
            b"7z\xbc\xaf\x27\x1c": ("7-Zip archive", "application/x-7z-compressed"),
            b"\x1f\x8b\x08": ("GZIP archive", "application/gzip"),
            b"BZh": ("BZIP2 archive", "application/x-bzip2"),
            b"%PDF": ("PDF document", "application/pdf"),
            b"\x89PNG": ("PNG image", "image/png"),
            b"\xff\xd8\xff": ("JPEG image", "image/jpeg"),
            b"GIF87a": ("GIF image", "image/gif"),
            b"GIF89a": ("GIF image", "image/gif"),
            b"RIFF": ("AVI/WAV/WebP", "video/x-msvideo"),
            b"\x00\x00\x00\x18ftyp": ("MP4 video", "video/mp4"),
            b"ID3": ("MP3 audio", "audio/mpeg"),
            b"OggS": ("OGG audio", "audio/ogg"),
            b"<?xml": ("XML document", "application/xml"),
            b"<!DOCTYPE html": ("HTML document", "text/html"),
            b"\xef\xbb\xbf": ("UTF-8 BOM", "text/plain"),
            b"\xff\xfe": ("UTF-16 LE", "text/plain"),
            b"\xfe\xff": ("UTF-16 BE", "text/plain"),
        }
        
        file_type = "Unknown"
        for sig, (type_desc, mime) in signatures.items():
            if data.startswith(sig):
                file_type = type_desc
                mime_type = mime
                break
        
        extension_info = self.get_extension_info(file_extension)
        
        return file_type, mime_type, extension_info
    
    def get_extension_info(self, extension: str) -> Dict:
        """Получение информации об расширении файла"""
        risk_extensions = {
            '.exe': {'risk': 'high', 'type': 'executable', 'platform': 'windows'},
            '.dll': {'risk': 'high', 'type': 'library', 'platform': 'windows'},
            '.scr': {'risk': 'high', 'type': 'screensaver', 'platform': 'windows'},
            '.bat': {'risk': 'medium', 'type': 'batch', 'platform': 'windows'},
            '.cmd': {'risk': 'medium', 'type': 'command', 'platform': 'windows'},
            '.ps1': {'risk': 'high', 'type': 'powershell', 'platform': 'windows'},
            '.vbs': {'risk': 'high', 'type': 'script', 'platform': 'windows'},
            '.js': {'risk': 'medium', 'type': 'javascript', 'platform': 'cross'},
            '.jar': {'risk': 'high', 'type': 'java', 'platform': 'cross'},
            '.apk': {'risk': 'high', 'type': 'android', 'platform': 'android'},
            '.deb': {'risk': 'medium', 'type': 'debian', 'platform': 'linux'},
            '.rpm': {'risk': 'medium', 'type': 'redhat', 'platform': 'linux'},
            '.py': {'risk': 'low', 'type': 'python', 'platform': 'cross'},
            '.sh': {'risk': 'medium', 'type': 'shell', 'platform': 'linux'},
            '.pdf': {'risk': 'medium', 'type': 'document', 'platform': 'cross'},
            '.doc': {'risk': 'medium', 'type': 'document', 'platform': 'cross'},
            '.docx': {'risk': 'medium', 'type': 'document', 'platform': 'cross'},
            '.xls': {'risk': 'medium', 'type': 'spreadsheet', 'platform': 'cross'},
            '.xlsx': {'risk': 'medium', 'type': 'spreadsheet', 'platform': 'cross'},
            '.ppt': {'risk': 'medium', 'type': 'presentation', 'platform': 'cross'},
            '.pptx': {'risk': 'medium', 'type': 'presentation', 'platform': 'cross'},
        }
        
        return risk_extensions.get(extension, {'risk': 'unknown', 'type': 'unknown', 'platform': 'unknown'})

    def analyze_file_comprehensive(self, file_data: bytes, file_name: str) -> FileAnalysisResult:
        """Комплексный анализ файла"""
        start_time = time.time()
        
        # Базовая информация
        file_hash = hashlib.sha256(file_data).hexdigest()
        file_size = len(file_data)
        file_type, mime_type, extension_info = self.detect_file_type_detailed(file_data, file_name)
        
        # Вычисление SSDeep
        try:
            ssdeep_hash = ssdeep.hash(file_data) if ssdeep else "Не вычислен"
        except Exception:
            ssdeep_hash = "Не вычислен"
        
        # Инициализация результатов
        threats_detected = []
        indicators = []
        signatures = []
        contacted_domains = []
        contacted_ips = []
        yara_matches = []
        metadata = {'ssdeep': ssdeep_hash}
        recommendations = []
        mitre_tactics = []
        
        risk_score = 0.0
        
        # Проверка расширения
        if extension_info['risk'] == 'high':
            risk_score += 2.0
            threats_detected.append(f"Высокорисковое расширение: {os.path.splitext(file_name)[1]}")
        
        # Проверка размера файла
        if file_size > 10 * 1024 * 1024:  # > 10MB
            risk_score += 1.0
            indicators.append("Большой размер файла")
        
        # YARA сканирование
        if yara and self.yara_rules and config.get("ENABLE_YARA_SCAN", True):
            for rules in self.yara_rules:
                try:
                    matches = rules.match(data=file_data)
                    for match in matches:
                        yara_matches.append(match.rule)
                        risk_score += 1.5
                        threats_detected.append(f"YARA правило: {match.rule}")
                except Exception as e:
                    orange_print(f"YARA scan error: {e}")
        
        # Проверка обфускации
        try:
            file_text = file_data[:8192].decode('utf-8', errors='ignore')
            for pattern, description in OBFUSCATION_PATTERNS:
                if re.search(pattern, file_text, re.IGNORECASE):
                    risk_score += 0.5
                    indicators.append(f"Обфускация: {description}")
        except:
            pass
        
        # Поиск сетевых индикаторов
        try:
            file_text = file_data.decode('utf-8', errors='ignore')
            # Поиск доменов
            domain_pattern = r'\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b'
            domains = re.findall(domain_pattern, file_text)
            for domain in set(domains):
                if domain not in SAFE_DOMAINS and len(domain) > 3:
                    contacted_domains.append(domain)
                    risk_score += 0.3
            
            # Поиск IP адресов
            ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
            ips = re.findall(ip_pattern, file_text)
            for ip in set(ips):
                if not ip.startswith('127.') and not ip.startswith('192.168.'):
                    contacted_ips.append(ip)
                    risk_score += 0.2
        except:
            pass
        
        # Проверка на подписи (упрощенная)
        if file_data.startswith(b"MZ"):
            try:
                pe = pefile.PE(data=file_data)
                metadata['pe_info'] = {
                    'entry_point': hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
                    'image_base': hex(pe.OPTIONAL_HEADER.ImageBase),
                    'sections': len(pe.sections)
                }
                
                # Проверка секций
                suspicious_sections = ['.upx', '.packed', '.themida', '.enigma']
                for section in pe.sections:
                    section_name = section.Name.decode().strip('\x00').lower()
                    if any(susp in section_name for susp in suspicious_sections):
                        risk_score += 2.0
                        threats_detected.append(f"Подозрительная секция: {section_name}")
                
            except Exception as e:
                orange_print(f"PE analysis error: {e}")
        
        # Определение уровня риска
        if risk_score >= 8.0:
            risk_level = "КРИТИЧЕСКИЙ"
            is_malicious = True
            verdict = "ВРЕДОНОСНЫЙ"
        elif risk_score >= 6.0:
            risk_level = "ВЫСОКИЙ"
            is_malicious = False
            verdict = "ПОДОЗРИТЕЛЬНЫЙ"
        elif risk_score >= 4.0:
            risk_level = "СРЕДНИЙ"
            is_malicious = False
            verdict = "ТРЕБУЕТ ПРОВЕРКИ"
        elif risk_score >= 2.0:
            risk_level = "НИЗКИЙ"
            is_malicious = False
            verdict = "УСЛОВНО БЕЗОПАСНЫЙ"
        else:
            risk_level = "МИНИМАЛЬНЫЙ"
            is_malicious = False
            verdict = "БЕЗОПАСНЫЙ"
        
        # Рекомендации
        if is_malicious:
            recommendations.extend([
                "НЕ ЗАПУСКАТЬ файл",
                "Удалить файл немедленно",
                "Проверить систему антивирусом",
                "Изменить все пароли"
            ])
        elif risk_score >= 4.0:
            recommendations.extend([
                "Запускать файл в изолированной среде",
                "Проверить цифровую подпись (если есть)",
                "Просканировать дополнительными антивирусами",
                "Мониторить сетевую активность при запуске"
            ])
        else:
            recommendations.extend([
                "Файл выглядит безопасным",
                "Можно использовать с осторожностью"
            ])
        
        self.save_to_dirty(file_data, file_name, file_hash, risk_score)
        if is_malicious or risk_score >= 6.0:
            self.save_to_quarantine(file_data, file_name, file_hash)
        
        processing_time = time.time() - start_time
        
        return FileAnalysisResult(
            file_hash=file_hash,
            file_name=file_name,
            file_size=file_size,
            file_type=file_type,
            mime_type=mime_type,
            risk_score=min(risk_score, 10.0),
            risk_level=risk_level,
            is_malicious=is_malicious,
            verdict=verdict,
            threats_detected=threats_detected,
            indicators=indicators,
            signatures=signatures,
            contacted_domains=contacted_domains,
            contacted_ips=contacted_ips,
            yara_matches=yara_matches,
            metadata=metadata,
            recommendations=recommendations,
            mitre_tactics=mitre_tactics
        )
    
    def save_to_dirty(self, file_data: bytes, file_name: str, file_hash: str, risk_score: float):
        """Сохранение файла в папку DIRTY"""
        try:
            # Создаем подпапку на основе хэша
            subdir = os.path.join(DIRTY_DIR, file_hash[:8])
            os.makedirs(subdir, exist_ok=True)
            
            # Сохраняем файл
            file_path = os.path.join(subdir, file_name)
            with open(file_path, 'wb') as f:
                f.write(file_data)
            
            # Создаем HTML отчет
            html_path = os.path.join(subdir, f"{file_hash[:8]}.html")
            
            html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>CMFox V4.1 - Анализ файла</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background: #1a1a1a; color: #ff8c00; }}
        .header {{ background: #333; padding: 20px; border-radius: 10px; text-align: center; }}
        .risk-high {{ color: #ff4444; }}
        .risk-medium {{ color: #ffaa00; }}
        .risk-low {{ color: #44ff44; }}
        table {{ width: 100%; border-collapse: collapse; }}
        th, td {{ padding: 10px; text-align: left; border-bottom: 1px solid #444; }}
        th {{ background: #333; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🦊 CMFox V4.1 Professional Antivirus</h1>
        <h2>Отчет анализа файла</h2>
    </div>
    
    <div class="section">
        <h3>Основная информация</h3>
        <table>
            <tr><th>Имя файла:</th><td>{file_name}</td></tr>
            <tr><th>Размер:</th><td>{len(file_data):,} байт</td></tr>
            <tr><th>SHA-256:</th><td>{file_hash}</td></tr>
            <tr><th>Уровень риска:</th><td class="risk-{'high' if risk_score >= 6 else 'medium' if risk_score >= 4 else 'low'}">{risk_score:.1f}/10</td></tr>
        </table>
    </div>
    
    <div class="section">
        <h3>Дата анализа</h3>
        <p>{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
    </div>
    
    <div class="section">
        <h3>Статус файла</h3>
        <p>Файл сохранен в карантинной папке DIRTY для дальнейшего анализа</p>
    </div>
</body>
</html>
            """
            
            with open(html_path, 'w', encoding='utf-8') as f:
                f.write(html_content)
                
        except Exception as e:
            orange_print(f"Ошибка сохранения в DIRTY: {e}")

    def save_to_quarantine(self, file_data: bytes, file_name: str, file_hash: str):
        try:
            safe_name = re.sub(r'[<>:"/\\|?*]', '_', file_name) or "object.bin"
            target = os.path.join(QUARANTINE_DIR, f"{file_hash[:12]}_{safe_name}")
            if not os.path.exists(target):
                with open(target, 'wb') as f:
                    f.write(file_data)
        except Exception:
            pass

# Инициализация анализатора файлов
file_analyzer = FileAnalyzer()

# ============================================================================
# АНАЛИЗАТОР URL
# ============================================================================
class URLAnalyzer:
    def resolve_domain(self, domain: str) -> str:
        try: return socket.gethostbyname(domain)
        except: return "Не разрешен"
    
    def get_geo_info(self, ip: str) -> Tuple[str, str]:
        try:
            response = requests.get(f"http://ip-api.com/json/{ip}", timeout=10)
            if response.status_code == 200:
                data = response.json()
                return data.get('country', 'Unknown'), data.get('as', 'Unknown')
        except: pass
        return "Unknown", "Unknown"
    
    def analyze_url_comprehensive(self, url: str) -> URLAnalysisResult:
        start_time = time.time()
        parsed = urlparse(url)
        domain = parsed.netloc or parsed.path
        if ":" in domain: domain = domain.split(":")[0]
        ip_address = self.resolve_domain(domain)
        country, asn = self.get_geo_info(ip_address) if ip_address != "Не разрешен" else ("Unknown", "Unknown")
        threats_detected, categories, redirect_chain, certificates, whois_info, dns_records, risk_score = [], [], [], [], {}, {}, 0.0
        if domain in SAFE_DOMAINS: risk_score -= 1.0; categories.append("Безопасный домен")
        for pattern in [r'bit\.ly', r'tinyurl\.com', r'shorturl\.at', r'goo\.gl', r't\.me', r'discord\.gg', r'paypal\.com.*login', r'google\.com.*login', r'microsoft\.com.*login']:
            if re.search(pattern, url, re.IGNORECASE): risk_score += 1.5; threats_detected.append(f"Подозрительный паттерн: {pattern}")
        if len(url) > 200: risk_score += 0.5; threats_detected.append("Слишком длинный URL")
        if re.match(r'^\d+\.\d+\.\d+\.\d+', domain): risk_score += 2.0; threats_detected.append("Использование IP вместо домена")
        if risk_score >= 6.0: risk_level, is_malicious = "КРИТИЧЕСКИЙ", True
        elif risk_score >= 4.0: risk_level, is_malicious = "ВЫСОКИЙ", False
        elif risk_score >= 2.0: risk_level, is_malicious = "СРЕДНИЙ", False
        else: risk_level, is_malicious = "НИЗКИЙ", False
        return URLAnalysisResult(url=url, domain=domain, ip_address=ip_address, country=country, asn=asn,
            risk_score=min(risk_score, 10.0), risk_level=risk_level, is_malicious=is_malicious,
            categories=categories, threats_detected=threats_detected, redirect_chain=redirect_chain,
            certificates=certificates, whois_info=whois_info, dns_records=dns_records)

url_analyzer = URLAnalyzer()

# ============================================================================
# МОДУЛЬ СКАНИРОВАНИЯ URL 
# ============================================================================
