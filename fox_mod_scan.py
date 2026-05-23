# -*- coding: utf-8 -*-
# ==================== AI СЕРВИСЫ ====================
class AIServiceManager:
    """Менеджер AI сервисов для анализа угроз"""
    
    def __init__(self):
        self.services = AI_SERVICES
        self.active_service = "gigachat"
    
    def get_token(self, service_name: str = "gigachat", force_refresh: bool = False) -> Optional[str]:
        """Получение токена для AI сервиса"""
        if service_name not in self.services:
            return None
        
        service = self.services[service_name]
        
        if service_name == "gigachat":
            now = time.time()
            if not force_refresh and service["cache"]["token"] and service["cache"]["expires_at"] > now + 60:
                return service["cache"]["token"]
            
            try:
                response = requests.post(
                    service["auth_url"],
                    headers={
                        "Authorization": f"Basic {service['credentials_b64']}",
                        "RqUID": hashlib.sha256(os.urandom(16)).hexdigest(),
                        "Content-Type": "application/x-www-form-urlencoded"
                    },
                    data="scope=GIGACHAT_API_PERS",
                    verify=False,
                    timeout=10
                )
                
                if response.status_code == 200:
                    data = response.json()
                    token = data.get("access_token")
                    expires_in = data.get("expires_in", 600)
                    
                    service["cache"]["token"] = token
                    service["cache"]["expires_at"] = now + expires_in
                    return token
            except Exception as e:
                orange_print(f"GigaChat auth error: {e}")
        
        elif service_name == "openai" and service["api_key"]:
            return service["api_key"]
        
        return None
    
    def analyze_with_ai(self, context: str, analysis_type: str = "threat") -> Optional[str]:
        """Анализ с использованием AI"""
        prompts = {
            "threat": """
                Проанализируй предоставленные данные об объекте (файл, URL, архив) и предоставь детальный отчёт.
                
                Структура отчёта:
                1. Классификация угрозы (тип вредоноса, семейство)
                2. Поведенческий анализ (что делает, как работает)
                3. MITRE ATT&CK тактики и техники
                4. Уровень риска (1-10) с обоснованием
                5. Индикаторы компрометации (IOC)
                6. Рекомендации по нейтрализации
                
                Данные для анализа: {context}
                
                Ответ должен быть на русском языке, структурированный, профессиональный.
            """,
            "file": """
                Проанализируй файл на основе предоставленных данных:
                {context}
                
                Определи:
                1. Тип файла и его назначение
                2. Потенциальные уязвимости и риски
                3. Признаки обфускации или скрытого кода
                4. Сетевую активность (если есть)
                5. Рекомендации по обработке файла
            """,
            "url": """
                Проанализируй веб-сайт на основе предоставленных данных:
                {context}
                
                Определи:
                1. Тип сайта и его легитимность
                2. Потенциальные угрозы (фишинг, мошенничество и т.д.)
                3. Репутацию домена
                4. Рекомендации по взаимодействию с сайтом
            """
        }
        
        prompt_template = prompts.get(analysis_type, prompts["threat"])
        prompt = prompt_template.format(context=context)
        
        # Попытка использовать GigaChat
        token = self.get_token("gigachat")
        if token:
            try:
                response = requests.post(
                    self.services["gigachat"]["model_url"],
                    headers={
                        "Authorization": f"Bearer {token}",
                        "Content-Type": "application/json"
                    },
                    json={
                        "model": self.services["gigachat"]["model"],
                        "messages": [{"role": "user", "content": prompt}],
                        "temperature": 0.1,
                        "max_tokens": 2000
                    },
                    timeout=30,
                    verify=False
                )
                
                if response.status_code == 200:
                    result = response.json()["choices"][0]["message"]["content"]
                    return result
            except Exception as e:
                orange_print(f"GigaChat analysis error: {e}")
        
        return None

# Инициализация AI менеджера
ai_manager = AIServiceManager()

# ==================== VIRUSTOTAL SCANNER ====================
class VirusTotalScanner:
    """Сканер VirusTotal"""
    
    def __init__(self, api_key: str):
        self.api_key = api_key
        self.base_url = "https://www.virustotal.com/api/v3"
        self.headers = {"x-apikey": api_key}
    
    def scan_file(self, file_data: bytes, file_name: str) -> Dict:
        """Сканирование файла"""
        if not self.api_key:
            return {"error": "VirusTotal API ключ не указан"}
        
        try:
            # Загрузка файла
            files = {"file": (file_name, file_data)}
            upload_response = requests.post(
                f"{self.base_url}/files",
                files=files,
                headers=self.headers,
                timeout=REQUEST_TIMEOUT
            )
            
            if upload_response.status_code != 200:
                return {"error": f"Upload failed: {upload_response.status_code}"}
            
            scan_data = upload_response.json()
            scan_id = scan_data.get("data", {}).get("id")
            
            if not scan_id:
                return {"error": "No scan ID received"}
            
            # Ожидание анализа
            orange_print(f"⏳ Ожидаю {VIRUSTOTAL_SCAN_DELAY} секунд для анализа...")
            time.sleep(VIRUSTOTAL_SCAN_DELAY)
            
            # Получение отчета
            report_response = requests.get(
                f"{self.base_url}/analyses/{scan_id}",
                headers=self.headers,
                timeout=REQUEST_TIMEOUT
            )
            
            if report_response.status_code != 200:
                return {"error": f"Report failed: {report_response.status_code}"}
            
            analysis_data = report_response.json()
            
            # Дополнительная информация о файле
            file_hash = hashlib.sha256(file_data).hexdigest()
            file_info_response = requests.get(
                f"{self.base_url}/files/{file_hash}",
                headers=self.headers,
                timeout=REQUEST_TIMEOUT
            )
            
            file_info = {}
            if file_info_response.status_code == 200:
                file_info = file_info_response.json().get("data", {}).get("attributes", {})
            
            # Формирование отчета
            result = self.format_report(analysis_data, file_info, file_name, file_hash)
            return result
            
        except Exception as e:
            orange_print(f"VirusTotal scan error: {e}")
            return {"error": str(e)}
    
    def scan_url(self, url: str) -> Dict:
        """Сканирование URL"""
        if not self.api_key:
            return {"error": "VirusTotal API ключ не указан"}
        
        try:
            # Отправка URL на сканирование
            url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
            scan_data = {"url": url}
            
            scan_response = requests.post(
                f"{self.base_url}/urls",
                data=scan_data,
                headers=self.headers,
                timeout=REQUEST_TIMEOUT
            )
            
            if scan_response.status_code != 200:
                # Пробуем получить существующий отчет
                report_response = requests.get(
                    f"{self.base_url}/urls/{url_id}",
                    headers=self.headers,
                    timeout=REQUEST_TIMEOUT
                )
                
                if report_response.status_code == 200:
                    report_data = report_response.json()
                    result = self.format_url_report(report_data, url)
                    return result
                else:
                    return {"error": f"URL scan failed: {scan_response.status_code}"}
            
            scan_result = scan_response.json()
            analysis_id = scan_result.get("data", {}).get("id")
            
            # Ожидание анализа
            orange_print(f"⏳ Ожидаю {VIRUSTOTAL_SCAN_DELAY} секунд...")
            time.sleep(VIRUSTOTAL_SCAN_DELAY)
            
            # Получение отчета
            report_response = requests.get(
                f"{self.base_url}/urls/{url_id}",
                headers=self.headers,
                timeout=REQUEST_TIMEOUT
            )
            
            if report_response.status_code != 200:
                return {"error": f"URL report failed: {report_response.status_code}"}
            
            report_data = report_response.json()
            result = self.format_url_report(report_data, url)
            return result
            
        except Exception as e:
            orange_print(f"VirusTotal URL scan error: {e}")
            return {"error": str(e)}
    
    def format_report(self, analysis_data: Dict, file_info: Dict, file_name: str, file_hash: str) -> Dict:
        """Форматирование отчета VirusTotal"""
        attributes = analysis_data.get("data", {}).get("attributes", {})
        stats = attributes.get("stats", {})
        results = attributes.get("results", {})
        
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        undetected = stats.get("undetected", 0)
        harmless = stats.get("harmless", 0)
        
        total_engines = sum(stats.values())
        detection_ratio = f"{malicious}/{total_engines}"
        
        # Определение уровня риска
        if malicious == 0:
            risk_level = "БЕЗОПАСНЫЙ"
            risk_score = 0
        elif malicious <= 2:
            risk_level = "НИЗКИЙ"
            risk_score = 3
        elif malicious <= 5:
            risk_level = "СРЕДНИЙ"
            risk_score = 5
        elif malicious <= 10:
            risk_level = "ВЫСОКИЙ"
            risk_score = 7
        else:
            risk_level = "КРИТИЧЕСКИЙ"
            risk_score = 10
        
        # Сбор детекций
        detections = []
        for engine, result in results.items():
            if result.get("category") in ["malicious", "suspicious"]:
                engine_name = result.get("engine_name", engine)
                result_text = result.get("result", "Detected")
                detections.append(f"• {engine_name}: {result_text}")
        
        return {
            "malicious": malicious,
            "suspicious": suspicious,
            "total_engines": total_engines,
            "detection_ratio": detection_ratio,
            "risk_level": risk_level,
            "risk_score": risk_score,
            "detections": detections,
            "file_name": file_name,
            "file_hash": file_hash,
            "file_size": file_info.get("size", 0),
            "file_type": file_info.get("type_description", "Unknown"),
            "permalink": f"https://www.virustotal.com/gui/file/{file_hash}",
            "scan_date": datetime.fromtimestamp(attributes.get('date', time.time())).isoformat()
        }
    
    def format_url_report(self, report_data: Dict, url: str) -> Dict:
        """Форматирование отчета для URL"""
        attributes = report_data.get("data", {}).get("attributes", {})
        stats = attributes.get("stats", {})
        results = attributes.get("results", {})
        
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        undetected = stats.get("undetected", 0)
        harmless = stats.get("harmless", 0)
        
        total_engines = sum(stats.values())
        detection_ratio = f"{malicious}/{total_engines}"
        
        # Определение уровня риска
        if malicious == 0:
            risk_level = "БЕЗОПАСНЫЙ"
            risk_score = 0
        elif malicious <= 2:
            risk_level = "НИЗКИЙ"
            risk_score = 3
        elif malicious <= 5:
            risk_level = "СРЕДНИЙ"
            risk_score = 5
        elif malicious <= 10:
            risk_level = "ВЫСОКИЙ"
            risk_score = 7
        else:
            risk_level = "КРИТИЧЕСКИЙ"
            risk_score = 10
        
        # Сбор детекций
        detections = []
        for engine, result in results.items():
            if result.get("category") in ["malicious", "suspicious"]:
                engine_name = result.get("engine_name", engine)
                result_text = result.get("result", "Detected")
                detections.append(f"• {engine_name}: {result_text}")
        
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        
        return {
            "malicious": malicious,
            "suspicious": suspicious,
            "total_engines": total_engines,
            "detection_ratio": detection_ratio,
            "risk_level": risk_level,
            "risk_score": risk_score,
            "detections": detections,
            "url": url,
            "permalink": f"https://www.virustotal.com/gui/url/{url_id}",
            "scan_date": datetime.now().isoformat()
        }

# Инициализация VirusTotal сканера
virustotal_scanner = None

def init_virustotal_scanner():
    """Инициализация сканера VirusTotal"""
    global virustotal_scanner
    if VIRUSTOTAL_API_KEY:
        virustotal_scanner = VirusTotalScanner(VIRUSTOTAL_API_KEY)

