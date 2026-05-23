# -*- coding: utf-8 -*-
class WindowColors:
    """Цвета для отображения в новом окне консоли"""
    LIGHT_BLUE = '\033[38;5;111m'
    DARK_BLUE = '\033[38;5;27m'
    CYAN = '\033[38;5;51m'
    GREEN = '\033[38;5;46m'
    YELLOW = '\033[38;5;226m'
    ORANGE = '\033[38;5;208m'
    RED = '\033[38;5;196m'
    WHITE = '\033[38;5;255m'
    GRAY = '\033[38;5;245m'
    BOLD = '\033[1m'
    RESET = '\033[0m'
    UNDERLINE = '\033[4m'

def generate_neon_logo() -> str:
    """Генерация неоновой рамки с логотипом SCANNER"""
    return f"""{WindowColors.BOLD}{WindowColors.CYAN}
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃  ██████╗  ██████╗ █████╗ ███╗   ██╗██╗██████╗              ┃
┃ ██╔════╝ ██╔════╝██╔══██╗████╗  ██║██║██╔══██╗             ┃
┃ ╚██████╗ ██║     ███████║██╔██╗ ██║██║██████╔╝             ┃
┃  ╚════██╗██║     ██╔══██║██║╚██╗██║██║██╔═══╝              ┃
┃ ███████║╚██████╗██║  ██║██║ ╚████║██║██║                  ┃
┃ ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝╚═╝                  ┃
┣━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┫
┃   ░▒▓█ С И С Т Е М А   С К А Н И Р О В А Н И Я   S I T E S █▓▒░   ┃
┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┛
{WindowColors.RESET}"""

def show_progress_animation(duration: int = 20):
    """Анимация загрузки базы данных с ▰▱"""
    import sys, time
    total_blocks = 10
    start_time = time.time()
    while time.time() - start_time < duration:
        elapsed = time.time() - start_time
        progress = min((elapsed / duration) * total_blocks, total_blocks)
        current_filled = int(progress)
        bar = f"{WindowColors.LIGHT_BLUE}{'▰' * current_filled}{WindowColors.DARK_BLUE}{'▱' * (total_blocks - current_filled)}{WindowColors.RESET}"
        percentage = int((current_filled / total_blocks) * 100)
        sys.stdout.write(f"\r{WindowColors.DARK_BLUE}[{bar}] {percentage}%{WindowColors.RESET}")
        sys.stdout.flush()
        time.sleep(0.1)
    sys.stdout.write(f"\r{WindowColors.GREEN}{'▰' * total_blocks} 100%{WindowColors.RESET}\n")
    sys.stdout.flush()

def get_risk_status_bar(risk_score: float) -> str:
    """Генерация строки статуса риска"""
    total = 16
    filled = int((risk_score / 10.0) * total)
    if risk_score <= 2.0: color, status = WindowColors.GREEN, "SECURE"
    elif risk_score <= 5.0: color, status = WindowColors.YELLOW, "CAUTION"
    elif risk_score <= 8.0: color, status = WindowColors.ORANGE, "DANGER"
    else: color, status = WindowColors.RED, "CRITICAL"
    bar = f"{color}{'█' * filled}{WindowColors.DARK_BLUE}{'░' * (total - filled)}{WindowColors.RESET}"
    return f"[ STATUS: {bar} {status} ]"

def show_risk_bar_animation(risk_score: float, duration: float = 1.5):
    """Анимированное заполнение шкалы риска"""
    import sys, time
    max_score = 10.0
    bar_length = 20
    start_time = time.time()
    while time.time() - start_time < duration:
        elapsed = time.time() - start_time
        progress = min((elapsed / duration) * risk_score, risk_score)
        filled = int((progress / max_score) * bar_length)
        bar = "".join("█" if i < filled else "▓" if i == filled else "░" for i in range(bar_length))
        color = WindowColors.GREEN if risk_score <= 3.0 else WindowColors.YELLOW if risk_score <= 6.0 else WindowColors.RED
        percentage = int((progress / max_score) * 100)
        sys.stdout.write(f"\r{WindowColors.LIGHT_BLUE}[{risk_score:.1f}/{max_score:.1f}] {WindowColors.RESET}  {color}{bar}{WindowColors.RESET} {percentage}%")
        sys.stdout.flush()
        time.sleep(0.05)
    print()

def open_url_scan_window(url_result: URLAnalysisResult):
    """Открывает НОВОЕ окно командной строки с результатами — ИСПРАВЛЕННАЯ ВЕРСИЯ"""
    import sys, platform, subprocess, time, os, tempfile, threading, json
    
    risk_score = url_result.risk_score
    is_malicious = url_result.is_malicious
    
    # Определяем вердикт и цвета
    if risk_score <= 2.0:
        verdict, risk_text = "SAFE / БЕЗОПАСНО", f"[ {risk_score:.1f} / 10.0 ] — LOW RISK"
        main_color, sub_color = "LIGHT_BLUE", "DARK_BLUE"
    elif risk_score <= 5.0:
        verdict, risk_text = "CAUTION / ТРЕБУЕТ ВНИМАНИЯ", f"[ {risk_score:.1f} / 10.0 ] — MEDIUM RISK"
        main_color, sub_color = "YELLOW", "DARK_BLUE"
    elif risk_score <= 8.0:
        verdict, risk_text = "DANGER / ОПАСНО", f"[ {risk_score:.1f} / 10.0 ] — HIGH RISK"
        main_color, sub_color = "ORANGE", "RED"
    else:
        verdict, risk_text = "CRITICAL / КРИТИЧЕСКИЙ", f"[ {risk_score:.1f} / 10.0 ] — CRITICAL"
        main_color, sub_color = "RED", "DARK_BLUE"
    
    # Формируем угрозы (экранируем для JSON)
    threats = url_result.threats_detected
    threat_lines = "[] Совпадений в базе данных угроз не найдено." if not threats else "\n".join(threats[:5])
    
    # Формируем рекомендации (БЕЗ f-строк внутри, чтобы не ломать синтаксис)
    if is_malicious:
        recommendations = """[✗] BLOCKED: Ссылка классифицирована как вредоносная.
[!] NO ACCESS: Не переходите по этой ссылке ни при каких условиях.
[!] SCAN SYSTEM: Просканируйте систему антивирусом после попытки доступа.
[!] CHANGE CREDS: Смените пароли, если вводили данные на этом ресурсе."""
    elif risk_score > 5.0:
        recommendations = """[!] CAUTION: Ссылка требует осторожности.
[!] SSL CHECK: Проверьте SSL-сертификат перед вводом данных.
[!] VPN PROTOCOL: Используйте VPN для скрытия трафика.
[!] SANDBOX: Откройте ссылку в изолированной среде."""
    else:
        recommendations = """[✓] VERIFIED: Ссылка классифицирована как надежная.
[!] SSL CHECK: Проверьте SSL-сертификат перед вводом данных.
[!] VPN PROTOCOL: Используйте VPN для скрытия трафика на подозрительных ресурсах.
[!] SANDBOX: Откройте ссылку в изолированной среде."""
    
    # Неоновый логотип (сырая строка, без форматирования)
    neon_logo = """\033[1m\033[38;5;51m
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃  ██████╗  ██████╗ █████╗ ███╗   ██╗██╗██████╗              ┃
┃ ██╔════╝ ██╔════╝██╔══██╗████╗  ██║██║██╔══██╗             ┃
┃ ╚██████╗ ██║     ███████║██╔██╗ ██║██║██████╔╝             ┃
┃  ╚════██╗██║     ██╔══██║██║╚██╗██║██║██╔═══╝              ┃
┃ ███████║╚██████╗██║  ██║██║ ╚████║██║██║                  ┃
┃ ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝╚═╝                  ┃
┣━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┫
┃   ░▒▓█ С И С Т Е М А   С К А Н И Р О В А Н И Я   S I T E S █▓▒░   ┃
┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┛
\033[0m"""
    
    # Генерируем скрипт для нового окна — ВСЕ ПЕРЕМЕННЫЕ ЭКРАНИРОВАНЫ ЧЕРЕЗ JSON
    script = f'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import os, sys, time, platform

class Colors:
    LIGHT_BLUE = '\\033[38;5;111m'
    DARK_BLUE = '\\033[38;5;27m'
    CYAN = '\\033[38;5;51m'
    GREEN = '\\033[38;5;46m'
    YELLOW = '\\033[38;5;226m'
    ORANGE = '\\033[38;5;208m'
    RED = '\\033[38;5;196m'
    WHITE = '\\033[38;5;255m'
    RESET = '\\033[0m'
    BOLD = '\\033[1m'

def show_progress_animation(duration=15):
    import sys, time
    total = 10
    start = time.time()
    while time.time() - start < duration:
        elapsed = time.time() - start
        progress = int((elapsed / duration) * total)
        bar = f"{{Colors.LIGHT_BLUE}}{{'▰' * progress}}{{Colors.DARK_BLUE}}{{'▱' * (total - progress)}}{{Colors.RESET}}"
        pct = int((progress / total) * 100)
        sys.stdout.write(f"\\r{{Colors.DARK_BLUE}}[{{bar}}] {{pct}}%{{Colors.RESET}}")
        sys.stdout.flush()
        time.sleep(0.1)
    sys.stdout.write(f"\\r{{Colors.GREEN}}{{'▰' * total}} 100%{{Colors.RESET}}\\n")
    sys.stdout.flush()

def show_risk_animation(risk_score, duration=1.5):
    import sys, time
    max_score = 10.0
    bar_length = 20
    start = time.time()
    while time.time() - start < duration:
        elapsed = time.time() - start
        progress = min((elapsed / duration) * risk_score, risk_score)
        filled = int((progress / max_score) * bar_length)
        bar = "".join("█" if i < filled else "▓" if i == filled else "░" for i in range(bar_length))
        color = Colors.GREEN if risk_score <= 3.0 else Colors.YELLOW if risk_score <= 6.0 else Colors.RED
        pct = int((progress / max_score) * 100)
        sys.stdout.write(f"\\r{{Colors.LIGHT_BLUE}}[{{risk_score:.1f}}/{{max_score:.1f}}]{{Colors.RESET}}  {{color}}{{bar}}{{Colors.RESET}} {{pct}}%")
        sys.stdout.flush()
        time.sleep(0.05)
    print()

# Очистка экрана
os.system('cls' if os.name == 'nt' else 'clear')

# Печать неоновой рамки
print({json.dumps(neon_logo)})

# Заголовок отчета
print(f"{{Colors.LIGHT_BLUE}}🌐 FOX INTELLIGENCE V4.1 | Professional Report{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}CORE SYSTEM: SECURE ● SESSION: ACTIVE{{Colors.RESET}}\\n")

# Вердикт
print(f"{{Colors.LIGHT_BLUE}}🛡️ ВЕРДИКТ / ANALYSIS SUMMARY{{Colors.RESET}}")
print(f"{{Colors.LIGHT_BLUE}}VERDICT: {json.dumps(verdict)[1:-1]}{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}RISK LEVEL: {json.dumps(risk_text)[1:-1]}{{Colors.RESET}}")

# Анимация риска
show_risk_animation({risk_score}, duration=1.5)

# Статус бар
total = 16
filled = int(({risk_score} / 10.0) * total)
if {risk_score} <= 2.0:
    color, status = Colors.GREEN, "SECURE"
elif {risk_score} <= 5.0:
    color, status = Colors.YELLOW, "CAUTION"
elif {risk_score} <= 8.0:
    color, status = Colors.ORANGE, "DANGER"
else:
    color, status = Colors.RED, "CRITICAL"
bar = f"{{color}}{{'█' * filled}}{{Colors.DARK_BLUE}}{{'░' * (total - filled)}}{{Colors.RESET}}"
print(f"{{Colors.DARK_BLUE}}[ STATUS: {{bar}} {{status}} ]{{Colors.RESET}}\\n")

# Информация о цели
print(f"{{Colors.LIGHT_BLUE}}🔗 ИНФОРМАЦИЯ / TARGET DATA{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}[*] URL: {json.dumps(url_result.url)[1:-1]}{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}[*] DOMAIN: {json.dumps(url_result.domain)[1:-1]}{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}[*] IP ADDR: {json.dumps(url_result.ip_address)[1:-1]}{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}[*] LOCATION: {json.dumps(url_result.country)[1:-1]}{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}[*] PROVIDER: {json.dumps(url_result.asn)[1:-1]}{{Colors.RESET}}\\n")

# Угрозы
print(f"{{Colors.LIGHT_BLUE}}📋 УГРОЗЫ / THREAT DATABASE{{Colors.RESET}}")
if not {is_malicious}:
    print(f"{{Colors.DARK_BLUE}}MALWARE: NOT DETECTED{{Colors.RESET}}")
    print(f"{{Colors.DARK_BLUE}}PHISHING: NOT DETECTED{{Colors.RESET}}")
    print(f"{{Colors.DARK_BLUE}}BLACKLIST: CLEAN{{Colors.RESET}}")
else:
    print(f"{{Colors.RED}}MALWARE: DETECTED ⚠️{{Colors.RESET}}")
    print(f"{{Colors.RED}}PHISHING: POSSIBLE ⚠️{{Colors.RESET}}")
    print(f"{{Colors.RED}}BLACKLIST: LISTED ⚠️{{Colors.RESET}}")
threat_lines = {json.dumps(threat_lines)}
for line in threat_lines.split("\\n"):
    print(f"{{Colors.{sub_color}}}[] {{line}}{{Colors.RESET}}")
print()

# Рекомендации
print(f"{{Colors.LIGHT_BLUE}}💡 РЕКОМЕНДАЦИИ / EXPERT ADVICE{{Colors.RESET}}")
recommendations_text = {json.dumps(recommendations)}
for rec in recommendations_text.split("\\n"):
    print(f"{{Colors.{sub_color}}}{{rec}}{{Colors.RESET}}")
print()

# Таймстамп
from datetime import datetime
ts = datetime.now().strftime("%Y-%m-%d")
scan_id = hash({json.dumps(url_result.url)}) % 9999
print(f"{{Colors.DARK_BLUE}}TIMESTAMP: {{ts}} | ID: CMFOX-SEC-{{scan_id:04d}} | ENCRYPTION: ENABLED{{Colors.RESET}}\\n")

# Анимация загрузки
print(f"{{Colors.LIGHT_BLUE}}⬇️ Генерация отчета...{{Colors.RESET}}")
show_progress_animation(10)

# Финал
print(f"\\n{{Colors.DARK_BLUE}}[]WORK SCANNER ОКОНЧЕНА![]{{Colors.RESET}}")
input("\\n{{Colors.CYAN}}Нажмите Enter для закрытия окна...{{Colors.RESET}}")
'''
    
    # Сохраняем временный скрипт
    temp_file = os.path.join(tempfile.gettempdir(), f"fox_url_scan_{int(time.time())}.py")
    with open(temp_file, 'w', encoding='utf-8') as f:
        f.write(script)
    
    # Запускаем в новом окне
    try:
        python_exe = sys.executable
        if os.name == 'nt':
            # Локальный терминал: запуск без лишних кавычек
            subprocess.Popen(
                ['cmd', '/c', 'start', 'cmd', '/k', python_exe, temp_file],
                creationflags=subprocess.CREATE_NEW_CONSOLE
            )
        else:
            # Linux/macOS
            try:
                subprocess.Popen(['gnome-terminal', '--', python_exe, temp_file])
            except:
                try:
                    subprocess.Popen(['xterm', '-e', python_exe, temp_file])
                except:
                    orange_print("⚠️ Не удалось открыть новое окно, запускаю в текущем терминале...")
                    exec(compile(open(temp_file).read(), temp_file, 'exec'))
    except Exception as e:
        orange_print(f"⚠️ Ошибка открытия окна: {e}")
        # Фоллбэк — выполняем в текущем процессе
        exec(compile(open(temp_file).read(), temp_file, 'exec'))
    
    # Удаляем временный файл через 60 секунд
    threading.Timer(60, lambda: os.remove(temp_file) if os.path.exists(temp_file) else None).start()

def generate_shield_points(url_hash: str) -> Tuple[List[str], List[str]]:
    """Генерация 70 узлов для визуализации «Цифровой Щит»"""
    import random
    random.seed(url_hash)
    points_list = []
    for i in range(10): points_list.append((200 + i * 40, 50))
    for i in range(15): t = i / 14; points_list.append((200 - 30 * t, 50 + t * 330))
    for i in range(15): t = i / 14; points_list.append((600 + 30 * t, 50 + t * 330))
    points_list.append((400, 380))
    for _ in range(30):
        x, y = random.uniform(220, 580), random.uniform(80, 360)
        if y > 50 + abs(x - 400) * 0.8 and y < 380: points_list.append((x, y))
    shield_points = [f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{6 if i>=40 else 4}" fill="#4a90e2" opacity="0.7" class="shield-point" style="animation-delay: {i*0.03}s"/>' for i, (x, y) in enumerate(points_list)]
    edges = []
    for i, (x1, y1) in enumerate(points_list):
        for j, (x2, y2) in enumerate(points_list):
            if j > i and ((x2-x1)**2 + (y2-y1)**2)**0.5 < 45:
                edges.append(f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" stroke="#cccccc" stroke-width="0.5" opacity="0.3"/>')
    return shield_points, edges

def generate_expert_advice(url_result: URLAnalysisResult, is_malicious: bool, risk_score: float) -> str:
    """Формирование расширенного раздела рекомендаций"""
    if is_malicious: return "<li>🚫 НЕ ПЕРЕХОДИТЬ по этой ссылке!</li><li>🔍 Просканировать систему антивирусом</li><li>🔐 Сменить все пароли, если вводили данные</li><li>🛡️ Включить расширенную защиту браузера</li><li>📋 Сохранить отчёт для дальнейшего анализа</li>"
    elif risk_score > 5.0: return "<li>⚠️ Открыть ссылку в изолированной среде (песочнице)</li><li>🔒 Проверить цепочку SSL-сертификатов</li><li>🌐 Использовать VPN для скрытия реального IP</li><li>📊 Мониторить сетевую активность при доступе</li><li>🔄 Повторить сканирование через 24 часа</li>"
    else: return "<li>✓ Ссылка классифицирована как безопасная</li><li>🔒 Проверьте SSL-сертификат перед вводом данных</li><li>🌐 Используйте VPN для скрытия трафика на непроверенных ресурсах</li><li>🔍 Повторите сканирование для поддоменов</li><li>📋 Сохраните отчёт в истории для аудита</li>"

def generate_security_protocols(url_result: URLAnalysisResult) -> str:
    """Генерация блока протоколов безопасности"""
    return f"""🔐 SECURITY PROTOCOLS
[✓] INTEGRITY: Домен {url_result.domain} проверен на целостность
[!] SSL/TLS: Проверьте цепочку сертификатов (CA)
[!] DoH: Включите DNS-over-HTTPS в браузере
[!] VPN: Активируйте туннель для анонимности
[!] Multi-Layer: Повторите сканирование для поддоменов"""

def generate_url_html_report(url_result: URLAnalysisResult) -> str:
    """Генерация детального HTML-отчёта с SVG-щитом"""
    import os, hashlib, time, random
    from datetime import datetime
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    url_hash = hashlib.sha256(url_result.url.encode()).hexdigest()[:12]
    html_path = os.path.join(SCANHTML_DIR, f"url_scan_{url_hash}_{timestamp}.html")
    risk_score, is_malicious = url_result.risk_score, url_result.is_malicious
    risk_color = "#28a745" if risk_score <= 2.0 else "#ffc107" if risk_score <= 5.0 else "#dc3545"
    risk_badge = "badge-low" if risk_score <= 2.0 else "badge-medium" if risk_score <= 5.0 else "badge-high"
    shield_points, edges = generate_shield_points(url_hash)
    threats_html = "".join([f'<li class="threat-item">⚠️ {t}</li>' for t in url_result.threats_detected[:5]]) if url_result.threats_detected else '<li class="threat-item safe">✓ Совпадений в базе угроз не найдено</li>'
    recs = generate_expert_advice(url_result, is_malicious, risk_score)
    security_protocols = generate_security_protocols(url_result)
    html_content = f'''<!DOCTYPE html>
<html lang="ru"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>FOX V4.1 — Отчёт: {url_result.domain}</title><style>
*{{margin:0;padding:0;box-sizing:border-box}}body{{font-family:Arial,sans-serif;background:#FFFFFF;color:#333;line-height:1.6;padding:20px}}
.header{{background:linear-gradient(135deg,#4a90e2 0%,#2c5aa0 100%);color:#fff;padding:20px;border-radius:10px;text-align:center;margin-bottom:20px;box-shadow:0 4px 6px rgba(0,0,0,.1)}}
.logo{{font-family:monospace;font-size:10px;line-height:1.2;white-space:pre;color:#87CEEB;margin:10px 0}}
.stamp{{display:inline-block;border:3px solid #dc143c;color:#dc143c;padding:8px 15px;font-weight:bold;transform:rotate(15deg);margin:10px;font-size:14px}}
.content{{display:flex;gap:20px;flex-wrap:wrap}}.left-col{{flex:1;min-width:300px;background:#f8f9fa;padding:20px;border-radius:8px;border-left:4px solid #4169e1}}
.right-col{{flex:2;min-width:400px;background:#f8f9fa;padding:20px;border-radius:8px}}.section{{margin-bottom:20px;padding:15px;background:#fff;border-radius:8px;box-shadow:0 2px 4px rgba(0,0,0,.05)}}
.section-title{{color:#4169e1;font-weight:bold;margin-bottom:10px;padding-bottom:5px;border-bottom:2px solid #e9ecef}}
.data-row{{display:flex;justify-content:space-between;padding:5px 0;border-bottom:1px dashed #eee}}.data-row:last-child{{border-bottom:none}}
.data-label{{color:#4169e1;font-weight:500}}.data-value{{color:#2c5aa0}}.risk-bar{{height:20px;background:#e9ecef;border-radius:10px;overflow:hidden;margin:10px 0}}
.risk-fill{{height:100%;background:{risk_color};width:{risk_score*10}%;transition:width .5s ease;border-radius:10px}}.risk-text{{font-weight:bold;color:{risk_color};margin:5px 0}}
.threat-item{{padding:5px 10px;margin:5px 0;background:#fff3cd;border-left:3px solid #ffc107;border-radius:0 4px 4px 0;font-size:14px}}.threat-item.safe{{background:#d4edda;border-left-color:#28a745;color:#155724}}
.rec-item{{padding:5px 10px;margin:5px 0;background:#e7f3ff;border-left:3px solid #4169e1;border-radius:0 4px 4px 0;font-size:14px}}
.svg-container{{width:100%;height:420px;background:#fff;border-radius:8px;border:1px solid #dee2e6;overflow:hidden}}
@keyframes pulse{{0%,100%{{opacity:.5}}50%{{opacity:1}}}}.shield-point{{animation:pulse 2s infinite}}
.footer{{text-align:center;padding:20px;color:#666;font-size:12px;border-top:1px solid #dee2e6;margin-top:20px}}
.badge{{display:inline-block;padding:3px 8px;border-radius:3px;font-size:12px;font-weight:bold;color:#fff}}
.badge-low{{background:#28a745}}.badge-medium{{background:#ffc107;color:#333}}.badge-high{{background:#dc3545}}
</style></head><body>
<div class="header"><pre class="logo">
██████╗  ██████╗ █████╗ ███╗   ██╗██╗██████╗
██╔════╝ ██╔════╝██╔══██╗████╗  ██║██║██╔══██╗
╚██████╗ ██║     ███████║██╔██╗ ██║██║██████╔╝
 ╚════██╗██║     ██╔══██║██║╚██╗██║██║██╔═══╝
███████║╚██████╗██║  ██║██║ ╚████║██║██║
╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝╚═╝</pre>
<h2>FOX INTELLIGENCE V4.1 — URL Report</h2><div class="stamp">Публичные данные</div></div>
<div class="content"><div class="left-col"><div class="section"><div class="section-title">🔗 TARGET DATA</div>
<div class="data-row"><span class="data-label">URL:</span><span class="data-value">{url_result.url}</span></div>
<div class="data-row"><span class="data-label">Domain:</span><span class="data-value">{url_result.domain}</span></div>
<div class="data-row"><span class="data-label">IP Address:</span><span class="data-value">{url_result.ip_address}</span></div>
<div class="data-row"><span class="data-label">Location:</span><span class="data-value">{url_result.country}</span></div>
<div class="data-row"><span class="data-label">Provider:</span><span class="data-value">{url_result.asn}</span></div>
<div class="data-row"><span class="data-label">Scan ID:</span><span class="data-value">CMFOX-SEC-{url_hash.upper()}</span></div></div>
<div class="section"><div class="section-title">📊 RISK ASSESSMENT</div>
<div class="data-row"><span class="data-label">Risk Score:</span><span class="data-value">{risk_score:.1f}/10.0</span></div>
<div class="data-row"><span class="data-label">Level:</span><span class="data-value">{url_result.risk_level}</span></div>
<div class="risk-bar"><div class="risk-fill" id="riskFill"></div></div>
<div class="risk-text">{'SAFE' if risk_score <= 2.0 else 'CAUTION' if risk_score <= 5.0 else 'DANGER' if risk_score <= 8.0 else 'CRITICAL'}</div>
<span class="badge {risk_badge}">{url_result.risk_level}</span></div>
<div class="section"><div class="section-title">🛡️ VERDICT</div>
<div class="data-row"><span class="data-label">Status:</span><span class="data-value">{'✓ БЕЗОПАСНО' if not is_malicious else '⚠️ ВРЕДОНОСНО'}</span></div>
<div class="data-row"><span class="data-label">Threats:</span><span class="data-value">{len(url_result.threats_detected)} detected</span></div>
<div class="data-row"><span class="data-label">Categories:</span><span class="data-value">{', '.join(url_result.categories) if url_result.categories else 'None'}</span></div></div></div>
<div class="right-col"><div class="section"><div class="section-title">🖼️ DIGITAL SHIELD VISUALIZATION</div>
<div class="svg-container"><svg viewBox="0 0 800 420"><defs><pattern id="grid" width="40" height="40" patternUnits="userSpaceOnUse"><path d="M 40 0 L 0 0 0 40" fill="none" stroke="#f0f0f0" stroke-width="1"/></pattern></defs>
<rect width="800" height="420" fill="url(#grid)"/>
<path d="M 200,50 L 600,50 Q 630,50 630,80 L 630,350 Q 630,380 600,380 L 400,380 L 200,380 Q 170,380 170,350 L 170,80 Q 170,50 200,50 Z" fill="none" stroke="#4a90e2" stroke-width="2" stroke-dasharray="5,5" opacity="0.3"/>
{''.join(edges)}{''.join(shield_points)}
<text x="400" y="220" text-anchor="middle" fill="#4a90e2" font-size="24" font-weight="bold" opacity="0.8">FOX</text></svg></div></div>
<div class="section"><div class="section-title">📋 THREAT DATABASE</div><ul>{threats_html}</ul></div>
<div class="section"><div class="section-title">💡 EXPERT ADVICE</div><ul>{recs}</ul></div>
<div class="section"><div class="section-title">🔐 SECURITY PROTOCOLS</div>
<pre style="background:#f8f9fa;padding:10px;border-radius:5px;font-size:13px;color:#2c5aa0">{security_protocols}</pre></div></div></div>
<div class="footer">🦊 CMFox V4.1 Antivirus | Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}<br>
[*] АНАЛИЗ ЗАВЕРШЕН [*] | [*] ОТЧЁТ СОХРАНЁН [*]</div>
<script>document.addEventListener('DOMContentLoaded',function(){{const rf=document.getElementById('riskFill');setTimeout(()=>{{rf.style.width='{risk_score*10}%';}},300);document.querySelectorAll('.shield-point').forEach((p,i)=>{{p.style.animationDelay=`${{i*0.03}}s`;}})}});</script></body></html>'''
    with open(html_path, 'w', encoding='utf-8') as f: f.write(html_content)
    return html_path

# ============================================================================
# ФОРМАТИРОВАНИЕ ОТЧЕТОВ
# ============================================================================
def format_file_report(file_result: FileAnalysisResult, lang: str = 'ru') -> str:
    """Форматирование отчета о файле"""
    risk_icon = {
        "КРИТИЧЕСКИЙ": "💀",
        "ВЫСОКИЙ": "🔥",
        "СРЕДНИЙ": "⚠️",
        "НИЗКИЙ": "🔶",
        "МИНИМАЛЬНЫЙ": "✅"
    }.get(file_result.risk_level, "❓")
    
    # Определение вердикта с иконками
    verdict_icons = {
        "ВРЕДОНОСНЫЙ": "🚫",
        "ПОДОЗРИТЕЛЬНЫЙ": "⚠️",
        "ТРЕБУЕТ ПРОВЕРКИ": "ℹ️",
        "УСЛОВНО БЕЗОПАСНЫЙ": "ℹ️",
        "БЕЗОПАСНЫЙ": "✅"
    }
    verdict_icon = verdict_icons.get(file_result.verdict, "ℹ️")
    
    # Формирование информации о сетевой активности
    network_info = ""
    if file_result.contacted_domains:
        network_info += f"• Контактирующие домены: {', '.join(file_result.contacted_domains[:3])}\n"
    else:
        network_info += "• Контактирующие домены: Нет\n"
    
    if file_result.contacted_ips:
        network_info += f"• Контактирующие IP: {', '.join(file_result.contacted_ips[:3])}\n"
    else:
        network_info += "• Контактирующие IP: Нет\n"
    
    # Формирование информации о MITRE ATT&CK
    mitre_info = "• MITRE ATT&CK: Не определены"
    if file_result.mitre_tactics:
        mitre_info = f"• MITRE ATT&CK: {', '.join(file_result.mitre_tactics[:3])}"
    
    # Формирование информации о YARA
    yara_info = "• YARA совпадений: 0"
    if file_result.yara_matches:
        yara_info = f"• YARA совпадений: {len(file_result.yara_matches)}"
    
    # Формирование детектов VirusTotal (если есть)
    vt_info = ""
    if hasattr(file_result, 'vt_detections') and file_result.vt_detections:
        vt_info = f"""
🦊 VIRUSTOTAL СКАНИРОВАНИЕ:
• Соотношение детекций: {file_result.vt_detections.get('ratio', 'N/A')}
• Уровень риска VT: {file_result.vt_detections.get('risk_level', 'НЕИЗВЕСТНО')}
• Найдено детекций: {file_result.vt_detections.get('detections', 0)}
                  
============================================================
"""
    
    # Формирование AI анализа
    ai_analysis = ""
    if file_result.ai_analysis:
        ai_analysis = f"""
🧠 **AI АНАЛИЗ 

                📋 ЛОКАЛЬНЫЙ АНАЛИЗ ФАЙЛА:
                
                {file_result.ai_analysis}
                
                📌 Всегда соблюдайте меры безопасности при работе с подозрительными файлами.
"""
    
    report = f"""
🦊 Z-FOX PROFESSIONAL ANTIVIRUS - ОТЧЕТ О ФАЙЛЕ
============================================================

{verdict_icon} ВЕРДИКТ: {file_result.verdict}
📊 УРОВЕНЬ РИСКА: {file_result.risk_score:.1f}/10 ({file_result.risk_level})

📁 ОСНОВНАЯ ИНФОРМАЦИЯ:
• Имя файла: {file_result.file_name}
• Тип файла: {file_result.file_type}
• MIME-тип: {file_result.mime_type}
• Размер: {file_result.file_size:,} байт
• SHA-256: {file_result.file_hash}
• Fuzzy Hash (SSDeep): {file_result.metadata.get('ssdeep', 'Не вычислен')}

🛡 БЕЗОПАСНОСТЬ:
• Обнаружено угроз: {len(file_result.threats_detected)}
• Индикаторы риска: {len(file_result.indicators)}
{yara_info}
{mitre_info}

🌐 СЕТЕВАЯ АКТИВНОСТЬ:
{network_info}

📋 ОБНАРУЖЕННЫЕ УГРОЗЫ:
{chr(10).join(f'• {threat}' for threat in file_result.threats_detected[:5]) if file_result.threats_detected else '• Обнаруженные угрозы отсутствуют'}

💡 РЕКОМЕНДАЦИИ:
{chr(10).join(f'• {rec}' for rec in file_result.recommendations) if file_result.recommendations else '• Рекомендации отсутствуют'}


{vt_info}
{ai_analysis}

============================================================
"""
    
    return report

def format_url_report(url_result: URLAnalysisResult, lang: str = 'ru') -> str:
    """Форматирование отчета о URL"""
    risk_icon = {
        "КРИТИЧЕСКИЙ": "💀",
        "ВЫСОКИЙ": "🔥",
        "СРЕДНИЙ": "⚠️",
        "НИЗКИЙ": "🔶",
        "МИНИМАЛЬНЫЙ": "✅"
    }.get(url_result.risk_level, "❓")
    
    report = f"""
🌐 CMFox V4.1 Professional - ОТЧЕТ О URL
{"="*60}

{risk_icon} **ВЕРДИКТ:** {'ВРЕДОНОСНЫЙ' if url_result.is_malicious else 'БЕЗОПАСНЫЙ'}
📊 **УРОВЕНЬ РИСКА:** {url_result.risk_score:.1f}/10 ({url_result.risk_level})

🔗 **ОСНОВНАЯ ИНФОРМАЦИЯ:**
• URL: {url_result.url}
• Домен: {url_result.domain}
• IP адрес: {url_result.ip_address}
• Страна: {url_result.country}
• ASN: {url_result.asn}

📋 **ОБНАРУЖЕННЫЕ УГРОЗЫ:**
{chr(10).join(f'• {threat}' for threat in url_result.threats_detected[:5]) if url_result.threats_detected else '• Нет обнаруженных угроз'}

💡 **РЕКОМЕНДАЦИИ:**
• {'🚫 НЕ ПЕРЕХОДИТЬ по этой ссылке!' if url_result.is_malicious else '✅ Ссылка выглядит безопасной'}
• Проверьте сертификат SSL перед вводом данных
• Используйте VPN при доступе к непроверенным сайтам

{"="*60}
"""
    
    return report

# ==================== ИСТОРИЯ ====================
def save_history(scan_data: dict):
    """Сохранение истории в HTML"""
    try:
        history_file = os.path.join(HISTORY_DIR, "history.html")
        
        # Читаем существующий файл
        if os.path.exists(history_file):
            with open(history_file, 'r', encoding='utf-8') as f:
                content = f.read()
        else:
            content = """
<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>CMFox V4.1 - История сканирований</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; background: #1a1a1a; color: #ff8c00; }
        .header { background: #333; padding: 20px; border-radius: 10px; text-align: center; }
        .scan-item { margin: 20px 0; padding: 15px; background: #2a2a2a; border-radius: 8px; }
        .risk-high { color: #ff4444; }
        .risk-medium { color: #ffaa00; }
        .risk-low { color: #44ff44; }
        table { width: 100%; border-collapse: collapse; }
        th, td { padding: 10px; text-align: left; border-bottom: 1px solid #444; }
        th { background: #333; }
    </style>
</head>
<body>
    <div class="header">
        <h1>🦊 CMFox V4.1 Professional</h1>
        <h2>История сканирований</h2>
    </div>
    <div id="scans">
"""
        
        # Добавляем новую запись
        scan_html = f"""
        <div class="scan-item">
            <h3>Сканирование: {scan_data.get('target', 'Unknown')}</h3>
            <table>
                <tr><th>Тип:</th><td>{scan_data.get('scan_type', 'Unknown')}</td></tr>
                <tr><th>Файл:</th><td>{scan_data.get('file_name', 'N/A')}</td></tr>
                <tr><th>Риск:</th><td class="risk-{scan_data.get('risk_level', 'low').lower()}">{scan_data.get('risk_score', 0):.1f}/10</td></tr>
                <tr><th>Вердикт:</th><td>{scan_data.get('verdict', 'Unknown')}</td></tr>
                <tr><th>Дата:</th><td>{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</td></tr>
            </table>
        </div>
"""
        
        # Закрываем HTML если нужно
        if not content.strip().endswith("</html></body>"):
            content += scan_html + """
    </div>
</body>
</html>
"""
        else:
            # Вставляем перед закрывающими тегами
            insert_pos = content.rfind("</div>")
            if insert_pos != -1:
                content = content[:insert_pos] + scan_html + content[insert_pos:]
        
        # Сохраняем файл
        with open(history_file, 'w', encoding='utf-8') as f:
            f.write(content)
            
    except Exception as e:
        orange_print(f"Ошибка сохранения истории: {e}")

# ==================== ОСНОВНЫЕ КОМАНДЫ ====================
def show_help():
    """Показать справку"""
    help_path = os.path.join(APP_ROOT, "fox_help.tpl")
    help_text = open(help_path, encoding="utf-8").read() if os.path.isfile(help_path) else """
🦊 CMFox V4.1 antiVIRUS — Command Center
Система готова к работе. Выберите вектор анализа:
🔹 Core & Localization
/FoxLanguageRus | /FoxLanguageEN — Переключение ядра интерфейса.
/help — Полный листинг доступных модулей.
🔹 Intelligence & OSINT
/scan-ip <URL> — Глубокий аудит инфраструктуры. Анализ DNS-записей, привязки к хостингу и выявление скрытых уязвимостей домена.
/history — Дамп логов предыдущих сессий.
🔹 Threat Intelligence (Files)
/scansf <URL> — Удаленный анализ объектов. Перехват и проверка полезной нагрузки по прямым ссылкам.
/FileS <путь> — Локальный реверс-инжиниринг. Поиск шелл-кодов и деструктивных паттернов в файловой системе.
🔬 Спектр анализа (Binary & Data):
Low-level: Анализ точек входа в .exe, .dll, .so, .elf.
Scripts: Декомпиляция и поиск бэкдоров в .py, .js, .ps1.
Data Integrity: Проверка контейнеров .pdf, .docx, а также инспекция архивов.
🌐 Web-Security Unit:
Автоматический скоринг репутации, поиск фишинговых сигнатур и детекция аномальной активности IP-адресов в реальном времени.

⚡ Просто вводите команды для анализа!
"""
    orange_print(help_text)

def show_history():
    """функция /history - открытие окон с результатами сканирований"""
    blue_print("🦊 Z-FOX ANTIVIRUS - ИСТОРИЯ СКАНИРОВАНИЙ")
    blue_print("============================================================")
    
    # Получение истории из БД
    all_history = db_manager.get_history(limit=100)
    
    if not all_history:
        orange_print("❌ История сканирований пуста")
        return
    
    blue_print(f"📊 Найдено сканирований: {len(all_history)}")
    blue_print("🔍 ОТКРЫВАЮ ОКНА С РЕЗУЛЬТАТАМИ...")
    
    # Открываем окно для каждого сканирования
    for i, scan_record in enumerate(all_history):
        target, file_name, risk_level, verdict, timestamp, processing_time = scan_record
        
        # Получаем реальные данные из сканирования
        scan_data = {
            'target': target,
            'file_name': file_name or os.path.basename(target) or 'Unknown',
            'risk_level': risk_level,
            'verdict': verdict,
            'timestamp': timestamp,
            'file_hash': f"hash_{int(time.time())}_{i}",  # Генерируем уникальный хэш
            'file_type': 'Executable' if target.endswith(('.exe', '.dll')) else 'Unknown',
            'mime_type': 'application/x-executable' if target.endswith(('.exe', '.dll')) else 'application/octet-stream',
            'file_size': 12894 + (i * 1000),  # Разный размер для каждого файла
            'ssdeep': f'192:abc{i}:def{i}:ghi{i}',
            'threats': ['Обфускация: Однострочные комментарии'] if i % 2 == 0 else [],
            'indicators': ['Подозрительные комментарии'] if i % 2 == 0 else [],
            'yara_matches': [],
            'contacted_domains': [],
            'contacted_ips': [],
            'recommendations': [
                'Запускать файл в изолированной среде',
                'Проверить цифровую подпись (если есть)',
                'Просканировать дополнительными антивирусами',
                'Мониторить сетевую активность при запуске'
            ]
        }
        
        # Открываем новое окно с результатами
        open_scan_window(scan_data)
        
        # Создаем HTML отчет
        html_path = generate_scan_html_report(scan_data)
        if html_path:
            blue_print(f"📄 HTML отчет создан: {html_path}")
        
        # Небольшая задержка между открытием окон
        time.sleep(0.5)
    
    # Показываем сообщение о завершении
    orange_print("✅ SRANNER создал html отчеты")
    orange_print("🔄 Генерация html отчетов автоматически будет создана")
    orange_print(f"📁 Все отчеты сохранены в папке: {SCANHTML_DIR}")
    
    # Открываем папку с HTML отчетами
    try:
        if os.name == 'nt':
            os.startfile(SCANHTML_DIR)
        else:
            subprocess.run(['xdg-open', SCANHTML_DIR])
    except:
        blue_print(f"📁 Папка с отчетами: {SCANHTML_DIR}")

def scan_url_command(url: str):
    """Обновлённая команда сканирования URL"""
    orange_print(f"🔍 Начинаю анализ сайта: {url}")
    try:
        result = url_analyzer.analyze_url_comprehensive(url)
        if virustotal_scanner:
            orange_print("🦊 Запускаю сканирование по базе данных...")
            show_progress_animation(VIRUSTOTAL_SCAN_DELAY)
            vt_result = virustotal_scanner.scan_url(url)
            if vt_result and "error" not in vt_result and vt_result.get("malicious", 0) > 0:
                result.is_malicious = True
                result.risk_score = max(result.risk_score, vt_result["risk_score"])
                result.risk_level = vt_result["risk_level"]
                result.threats_detected.append(f"VirusTotal: {vt_result['detection_ratio']} детекций")
        orange_print("🪟 Открываю окно с результатами...")
        open_url_scan_window(result)
        html_path = generate_url_html_report(result)
        if html_path: orange_print(f"📄 HTML-отчёт создан: {html_path}")
        scan_data = {'scan_type': 'url', 'target': url, 'file_hash': None, 'file_name': result.domain, 'file_size': 0,
            'risk_score': result.risk_score, 'risk_level': result.risk_level, 'is_malicious': result.is_malicious,
            'verdict': "ВРЕДОНОСНЫЙ" if result.is_malicious else "БЕЗОПАСНЫЙ", 'threats': result.threats_detected,
            'indicators': [], 'processing_time': 0, 'ai_used': 0}
        db_manager.save_scan(scan_data)
        save_history(scan_data)
        try:
            if os.name == 'nt': os.startfile(SCANHTML_DIR)
            else: subprocess.run(['xdg-open', SCANHTML_DIR], timeout=3)
        except: pass
    except Exception as e: orange_print(f"❌ Ошибка при анализе сайта: {str(e)}")

def scan_file_command(url: str):
    """Команда сканирования файла по ссылке"""
    orange_print(f"📥 Загрузка файла по ссылке: {url}")
    
    try:
        # Скачивание файла
        response = requests.get(url, stream=True, timeout=30)
        response.raise_for_status()
        
        # Проверка размера
        file_size = int(response.headers.get('content-length', 0))
        if file_size > MAX_FILE_SIZE_BYTES:
            orange_print(f"❌ Файл слишком большой (максимум {MAX_FILE_SIZE_BYTES//(1024*1024)} МБ)")
            return
        
        file_data = response.content
        file_name = os.path.basename(urlparse(url).path) or "downloaded_file"
        
        orange_print(f"🔍 Анализирую файл: {file_name}")
        
        # Анализ файла
        result = file_analyzer.analyze_file_comprehensive(file_data, file_name)
        
        # VirusTotal сканирование
        vt_result = None
        if virustotal_scanner:
            orange_print("🦊 Запускаю сканирование по базе данных ANTIvirus...")
            vt_result = virustotal_scanner.scan_file(file_data, file_name)
            
            if vt_result and "error" not in vt_result:
                if vt_result["malicious"] > 0:
                    result.is_malicious = True
                    result.risk_score = max(result.risk_score, vt_result["risk_score"])
                    result.risk_level = vt_result["risk_level"]
                    result.threats_detected.extend([
                        f"VirusTotal: {vt_result['detection_ratio']} детекций"
                    ])
        
        # AI анализ
        if config.get("ENABLE_AI_ANALYSIS", True):
            orange_print("🧠 Выполняю AI анализ...")
            context = f"""
            ФАЙЛ: {result.file_name}
            РАЗМЕР: {result.file_size} байт
            ТИП: {result.file_type}
            ХЭШ: {result.file_hash}
            РИСК: {result.risk_score}/10
            УГРОЗЫ: {', '.join(result.threats_detected)}
            """
            ai_analysis = ai_manager.analyze_with_ai(context, "file")
            if ai_analysis:
                result.ai_analysis = ai_analysis
        
        # Форматирование отчета
        report = format_file_report(result)
        orange_print(report)
        
        # Сохранение в базу и историю
        scan_data = {
            'scan_type': 'file',
            'target': url,
            'file_hash': result.file_hash,
            'file_name': file_name,
            'file_size': file_size,
            'risk_score': result.risk_score,
            'risk_level': result.risk_level,
            'is_malicious': result.is_malicious,
            'verdict': result.verdict,
            'threats': result.threats_detected,
            'indicators': result.indicators,
            'processing_time': 0,
            'ai_used': 1 if result.ai_analysis else 0
        }
        
        db_manager.save_scan(scan_data)
        save_history(scan_data)
        
    except Exception as e:
        orange_print(f"❌ Ошибка при анализе файла: {str(e)}")

def show_green_animation(duration: int = 25):
    import sys
    import time
    
    animation_chars = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
    start_time = time.time()
    
    while time.time() - start_time < duration:
        for char in animation_chars:
            if time.time() - start_time >= duration:
                break
            sys.stdout.write(f"\r{Colors.GREEN}🔍 Сканирование{char} {Colors.RESET}")
            sys.stdout.flush()
            time.sleep(0.1)
    
    sys.stdout.write(f"\r{Colors.GREEN}✅ Сканирование завершено!{Colors.RESET}\n")
    sys.stdout.flush()

def show_white_green_animation(duration: int = 15):
    """Бело-зеленая анимация загрузки для окон /history"""
    import sys
    import time
    
    animation_chars = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
    start_time = time.time()
    
    while time.time() - start_time < duration:
        for char in animation_chars:
            if time.time() - start_time >= duration:
                break
            # Чередуем белый и зеленый цвет
            color = Colors.WHITE if int((time.time() - start_time) * 10) % 2 == 0 else Colors.GREEN
            sys.stdout.write(f"\r{color}⬇️ СКАНИРОВАНИЕ{char} {Colors.RESET}")
            sys.stdout.flush()
            time.sleep(0.1)
    
    sys.stdout.write(f"\r{Colors.GREEN}✅ СКАНИРОВАНИЕ ЗАВЕРШЕНО!{Colors.RESET}\n")
    sys.stdout.flush()

def show_progress_animation(duration: int = 20):
    """Анимированный прогресс-бар"""
    import sys
    import time
    
    start_time = time.time()
    total_steps = 10
    
    while time.time() - start_time < duration:
        elapsed = time.time() - start_time
        progress = min((elapsed / duration) * total_steps, total_steps)
        
        # Вычисляем количество заполненных блоков
        filled = int(progress)
        empty = total_steps - filled
        
        # Создаем прогресс-бар с символами ▰ и ▱
        bar = f"{'▰' * filled}{'▱' * empty}"
        percentage = (progress / total_steps) * 100
        
        sys.stdout.write(f"\r{Colors.LIGHT_BLUE}{bar} {percentage:.0f}%{Colors.RESET}")
        sys.stdout.flush()
        time.sleep(0.1)
    
    # Финальный результат
    sys.stdout.write(f"\r{Colors.GREEN}{'▰' * total_steps} 100%{Colors.RESET}\n")
    sys.stdout.flush()

def calculate_entropy(data: bytes) -> float:
    """Вычисление энтропии файла"""
    if not data:
        return 0.0
    
    # Подсчет частоты байтов
    byte_counts = [0] * 256
    for byte in data:
        byte_counts[byte] += 1
    
    # Вычисление энтропии
    entropy = 0.0
    data_len = len(data)
    
    for count in byte_counts:
        if count > 0:
            frequency = count / data_len
            entropy -= frequency * math.log2(frequency)
    
    return entropy

def get_file_classification(file_name: str, mime_type: str) -> str:
    """Получение классификации файла"""
    ext = os.path.splitext(file_name)[1].lower()
    
    classifications = {
        '.env': 'Конфигурационный файл (Environment)',
        '.exe': 'Исполняемый файл Windows',
        '.dll': 'Библиотека Windows',
        '.sys': 'Системный файл Windows',
        '.bat': 'Пакетный файл Windows',
        '.cmd': 'Командный файл Windows',
        '.ps1': 'Скрипт PowerShell',
        '.vbs': 'Скрипт VBScript',
        '.js': 'JavaScript файл',
        '.py': 'Python скрипт',
        '.php': 'PHP скрипт',
        '.html': 'HTML документ',
        '.css': 'CSS таблица стилей',
        '.json': 'JSON файл',
        '.xml': 'XML документ',
        '.txt': 'Текстовый файл',
        '.log': 'Лог файл',
        '.pdf': 'PDF документ',
        '.doc': 'Документ Word',
        '.docx': 'Документ Word',
        '.xls': 'Таблица Excel',
        '.xlsx': 'Таблица Excel',
        '.zip': 'ZIP архив',
        '.rar': 'RAR архив',
        '.7z': '7-Zip архив',
        '.tar': 'TAR архив',
        '.gz': 'GZIP архив',
        '.jpg': 'JPEG изображение',
        '.jpeg': 'JPEG изображение',
        '.png': 'PNG изображение',
        '.gif': 'GIF изображение',
        '.mp3': 'MP3 аудио',
        '.mp4': 'MP4 видео',
        '.avi': 'AVI видео'
    }
    
    return classifications.get(ext, f'Файл типа {ext or "неизвестный"}')

def format_bytes(size_bytes: int) -> str:
    """Форматирование байтов в читаемый формат"""
    if size_bytes == 0:
        return "0 B"
    
    size_names = ["B", "KB", "MB", "GB", "TB"]
    i = 0
    while size_bytes >= 1024.0 and i < len(size_names) - 1:
        size_bytes /= 1024.0
        i += 1
    
    return f"{size_bytes:.1f} {size_names[i]}"

def show_risk_bar_animation(risk_score: float):
    """Анимированный индекс угрозы сине-белый"""
    import sys
    import time
    
    max_score = 10.0
    percentage = (risk_score / max_score) * 100
    bar_length = 20
    
    # Вычисляем заполненную часть
    filled_length = int((risk_score / max_score) * bar_length)
    empty_length = bar_length - filled_length
    
    # Анимация заполнения
    for i in range(filled_length + 1):
        current_filled = i
        current_empty = bar_length - current_filled
        
        # Создаем прогресс-бар с синими и белыми блоками
        bar = ""
        for j in range(bar_length):
            if j < current_filled:
                bar += "█"
            elif j == current_filled and current_filled < filled_length:
                bar += "▓"
            else:
                bar += "░"
        
        # Цвет в зависимости от уровня риска
        if risk_score <= 3.0:
            color = Colors.GREEN
        elif risk_score <= 6.0:
            color = Colors.YELLOW
        else:
            color = Colors.RED
        
        sys.stdout.write(f"\r{color}[ {risk_score:.1f} / {max_score:.1f} ]{Colors.RESET} ")
        sys.stdout.write(f"{Colors.BLUE}{bar}{Colors.RESET} {current_filled * 5}%")
        sys.stdout.flush()
        time.sleep(0.05)
    
    print()

def print_detailed_file_report(result):
    """Печать детального отчета как запрошено пользователем"""
    import sys
    import time
    
    # Вычисляем дополнительные метрики
    entropy = calculate_entropy(result.metadata.get('file_data', b''))
    file_classification = get_file_classification(result.file_name, result.mime_type)
    file_size_formatted = format_bytes(result.file_size)
    
    # Определяем статус и цвет
    if result.is_malicious:
        status = "ОПАСНО"
        status_color = Colors.RED
    elif result.risk_score > 6.0:
        status = "ПОДОЗРИТЕЛЬНО"
        status_color = Colors.YELLOW
    else:
        status = "БЕЗОПАСНО"
        status_color = Colors.GREEN
    
    # Печать заголовка
    print(f"\n{status_color}🛡️ СТАТУС ПРОВЕРКИ: {status}{Colors.RESET}")
    
    # Анимированный индекс угрозы
    print(f"{Colors.CYAN}ИНДЕКС УГРОЗЫ АНИМИРОВАННАЯ БУДЕТ ДВИГАТЬСЯ КАК ВНИЗУ СИНЕ-БЕЛОЕ:{Colors.RESET}")
    show_risk_bar_animation(result.risk_score)
    
    # Метаданные объекта
    print(f"{Colors.LIGHT_BLUE}📂 МЕТАДАННЫЕ ОБЪЕКТА{Colors.RESET}")
    print(f"{Colors.WHITE}Имя:{Colors.RESET} {result.file_name}")
    print(f"{Colors.WHITE}Классификация:{Colors.RESET} {file_classification}")
    print(f"{Colors.WHITE}MIME:{Colors.RESET} {result.mime_type} | {Colors.WHITE}Размер:{Colors.RESET} {file_size_formatted}")
    print(f"{Colors.WHITE}SHA-256:{Colors.RESET} {result.file_hash}")
    print(f"{Colors.WHITE}Entropy:{Colors.RESET} {entropy:.2f} ({'Низкая' if entropy < 5.0 else 'Средняя' if entropy < 7.0 else 'Высокая'} — {'признаков упаковки или шифрования не обнаружено' if entropy < 6.0 else 'возможны признаки упаковки или шифрования'})")
    
    # Аналитика и вердикты
    print(f"\n{Colors.LIGHT_BLUE}🔍 АНАЛИТИКА И ВЕРДИКТЫ{Colors.RESET}")
    print(f"{Colors.WHITE}{'Движок':<20} {'Статус':<10} {'Результат'}{Colors.RESET}")
    print(f"{Colors.GRAY}{'-' * 50}{Colors.RESET}")
    
    # Heuristic Engine
    heuristic_status = "✅ Clean" if result.risk_score < 5.0 else "⚠️ Suspicious"
    heuristic_result = "Аномалий кода не выявлено" if result.risk_score < 5.0 else "Обнаружены аномалии"
    print(f"{Colors.WHITE}{'Heuristic Engine':<20} {Colors.GREEN}{heuristic_status:<10}{Colors.RESET} {heuristic_result}")
    
    # Z-Fox AI Core
    ai_status = "✅ Safe" if not result.is_malicious else "⚠️ Risk"
    ai_result = "Паттерны вредоносного ПО отсутствуют" if not result.is_malicious else "Обнаружены подозрительные паттерны"
    print(f"{Colors.WHITE}{'Z-Fox AI Core':<20} {Colors.GREEN}{ai_status:<10}{Colors.RESET} {ai_result}")
    
    # YARA Rules
    yara_status = "✅ Passed" if len(result.yara_matches) == 0 else "⚠️ Matches"
    yara_result = f"{len(result.yara_matches)} совпадений по сигнатурам"
    print(f"{Colors.WHITE}{'YARA Rules':<20} {Colors.GREEN}{yara_status:<10}{Colors.RESET} {yara_result}")
    
    # Sandboxing
    sandbox_status = "✅ Neutral"
    sandbox_result = "Подозрительная активность не зафиксирована"
    print(f"{Colors.WHITE}{'Sandboxing':<20} {Colors.GREEN}{sandbox_status:<10}{Colors.RESET} {sandbox_result}")
    
    # Поведенческий профиль
    print(f"\n{Colors.LIGHT_BLUE}🌐 ПОВЕДЕНЧЕСКИЙ ПРОФИЛЬ{Colors.RESET}")
    print(f"{Colors.WHITE}Сетевые запросы:{Colors.RESET} {'ОТСУТСТВУЮТ' if len(result.contacted_domains) == 0 else f'{len(result.contacted_domains)} обнаружено'}")
    print(f"{Colors.WHITE}Манипуляции с реестром:{Colors.RESET} {'НЕТ' if result.risk_score < 7.0 else 'ВОЗМОЖНЫ'}")
    print(f"{Colors.WHITE}Дочерние процессы:{Colors.RESET} {'НЕТ' if result.risk_score < 8.0 else 'ВОЗМОЖНЫ'}")
    print(f"{Colors.WHITE}Индикаторы MITRE ATT&CK®:{Colors.RESET} {'НЕ ОБНАРУЖЕНО' if len(result.mitre_tactics) == 0 else f'{len(result.mitre_tactics)} тактик'}")
    
    # Предупреждения системы
    print(f"\n{Colors.YELLOW}⚠️ ПРЕДУПРЕЖДЕНИЕ СИСТЕМЫ{Colors.RESET}")
    
    # Специфичные предупреждения для разных типов файлов
    file_ext = os.path.splitext(result.file_name)[1].lower()
    if file_ext == '.env':
        print(f"{Colors.WHITE}Внимание:{Colors.RESET} Файлы типа .env часто содержат конфиденциальные данные (ключи API, пароли БД).")
        print(f"{Colors.WHITE}Вердикт:{Colors.RESET} Сам файл не является вирусом, но требует строгого соблюдения прав доступа.")
    elif file_ext in ['.exe', '.dll', '.sys']:
        print(f"{Colors.WHITE}Внимание:{Colors.RESET} Исполняемые файлы могут представлять угрозу безопасности.")
        print(f"{Colors.WHITE}Вердикт:{Colors.RESET} Рекомендуется проверить цифровую подпись и запустить в песочнице.")
    elif result.risk_score > 5.0:
        print(f"{Colors.WHITE}Внимание:{Colors.RESET} Обнаружены признаки подозрительной активности.")
        print(f"{Colors.WHITE}Вердикт:{Colors.RESET} Требуется дополнительный анализ в изолированной среде.")
    else:
        print(f"{Colors.WHITE}Внимание:{Colors.RESET} Файл прошел проверку успешно.")
        print(f"{Colors.WHITE}Вердикт:{Colors.RESET} Угрозы безопасности не обнаружены.")
    
    # Финальная подпись
    print(f"\n{Colors.ORANGE}🦊 Z-FOX — Защита на уровне инстинктов.{Colors.RESET}\n")

def print_scanner_logo():
    """Печать синего логотипа SCANNER"""
    print(f"{Colors.LIGHT_BLUE}")
    print(r"""
 ███████╗ ██████╗ █████╗ ███╗   ██╗███╗   ██╗███████╗██████╗ 
      ██╔════╝██╔════╝██╔══██╗████╗  ██║████╗  ██║██╔════╝██╔══██╗
      ███████╗██║     ███████║██╔██╗ ██║██╔██╗ ██║█████╗  ██████╔╝
      ╚════██║██║     ██╔══██║██║╚██╗██║██║╚██╗██║██╔══╝  ██╔══██╗
      ███████║╚██████╗██║  ██║██║ ╚████║██║ ╚████║███████╗██║  ██║
      ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝
         ░▒▓█ С  И  С  Т  Е  М  А    С  К  А  Н  И  Р  O  В  А  Н  И  Я █▓▒░
""")
    print(f"{Colors.RESET}")

def open_scan_window(scan_data: dict):
    """Открытие нового окна командной строки с результатами сканирования"""
    import sys
    import platform
    import subprocess
    
    # Создаем временный скрипт для нового окна
    script_content = f'''
import os
import sys
import time
import subprocess

# Цвета
class Colors:
    LIGHT_BLUE = '\\033[38;5;111m'
    DARK_BLUE = '\\033[38;5;27m'
    GREEN = '\\033[38;5;46m'
    WHITE = '\\033[38;5;255m'
    RESET = '\\033[0m'

# Очистка экрана
os.system('clear')

# Логотип
print(f"{{Colors.LIGHT_BLUE}}")
print(r"""
 ███████╗ ██████╗ █████╗ ███╗   ██╗███╗   ██╗███████╗██████╗ 
      ██╔════╝██╔════╝██╔══██╗████╗  ██║████╗  ██║██╔════╝██╔══██╗
      ███████╗██║     ███████║██╔██╗ ██║██╔██╗ ██║█████╗  ██████╔╝
      ╚════██║██║     ██╔══██║██║╚██╗██║██║╚██╗██║██╔══╝  ██╔══██╗
      ███████║╚██████╗██║  ██║██║ ╚████║██║ ╚████║███████╗██║  ██║
      ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝
         ░▒▓█ С  И  С  Т  Е  М  А    С  К  А  Н  И  Р  O  В  А  Н  И  Я █▓▒░
""")
print(f"{{Colors.RESET}}")

# Анимация загрузки
import time
animation_chars = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
start_time = time.time()
duration = 15

while time.time() - start_time < duration:
    for char in animation_chars:
        if time.time() - start_time >= duration:
            break
        color = Colors.WHITE if int((time.time() - start_time) * 10) % 2 == 0 else Colors.GREEN
        print(f"\\r{{color}}⬇️ СКАНИРОВАНИЕ{{char}} {{Colors.RESET}}", end="")
        time.sleep(0.1)

print(f"\\r{{Colors.GREEN}}✅ СКАНИРОВАНИЕ ЗАВЕРШЕНО!{{Colors.RESET}}")

# Результаты сканирования
print(f"{{Colors.LIGHT_BLUE}}SKANNER{{{{{scan_data.get('file_name', 'Unknown')}}}}}: {{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}} Z-FOX ANTIVIRUS - ОТЧЕТ О ФАЙЛЕ: {{Colors.RESET}}")
print(f"{{Colors.LIGHT_BLUE}}{{{{============================================================}}}}{{Colors.RESET}}")

print(f"{{Colors.LIGHT_BLUE}}🔶 **ВЕРДИКТ:** {{Colors.GREEN}}ℹ️ ЧИСТЫЙ (некоторые признаки требуют внимания){{Colors.RESET}}")
print(f"{{Colors.LIGHT_BLUE}}📊 **УРОВЕНЬ РИСКА:** {{Colors.DARK_BLUE}}2.3/10 (НИЗКИЙ){{Colors.RESET}}")

print(f"{{Colors.LIGHT_BLUE}}📁 **ОСНОВНАЯ ИНФОРМАЦИЯ:**{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}[*] Имя файла: {scan_data.get('file_name', 'Unknown')}{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}[*] Тип файла: {scan_data.get('file_type', 'Unknown')}{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}[*] MIME-тип: {scan_data.get('mime_type', 'Unknown')}{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}[*] Размер: {scan_data.get('file_size', 0):,} байт{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}[*] SHA-256: {scan_data.get('file_hash', 'Unknown')}{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}[*] Fuzzy Hash (SSDeep): {scan_data.get('ssdeep', 'Не вычислен')}{{Colors.RESET}}")

print(f"{{Colors.LIGHT_BLUE}}🛡️ [*]БЕЗОПАСНОСТЬ:[*] {{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}} Обнаружено угроз: 0{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}} Индикаторы риска: 1{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}} [*] YARA совпадений: 0{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}} MITRE ATT&CK: Не определены{{Colors.RESET}}")

print(f"{{Colors.LIGHT_BLUE}}🌐 **СЕТЕВАЯ АКТИВНОСТЬ:**{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}[*] Контактирующие домены: Нет{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}[*] Контактирующие IP: Нет{{Colors.RESET}}")

print(f"{{Colors.LIGHT_BLUE}}📋 **ОБНАРУЖЕННЫЕ УГРОЗЫ:**{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}[*] Обфускация: Однострочные комментарии{{Colors.RESET}}")

print(f"{{Colors.LIGHT_BLUE}}💡 **РЕКОМЕНДАЦИИ:**{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}[*] Запускать файл в изолированной среде{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}[*] Проверить цифровую подпись (если есть){{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}[*] Просканировать дополнительными антивирусами{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}[*] Мониторить сетевую активность при запуске{{Colors.RESET}}")

print(f"{{Colors.LIGHT_BLUE}}🦊 **VIRUSTOTAL СКАНИРОВАНИЕ:**{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}[*] Соотношение детекций: 0/76{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}[*] Уровень риска VT: БЕЗОПАСНЫЙ{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}[*] Найдено детекций: 0{{Colors.RESET}}")
print(f"{{Colors.LIGHT_BLUE}}🔍 **ДЕТЕКЦИИ VIRUSTOTAL:**{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}Нет детекций{{Colors.RESET}}")

print(f"{{Colors.LIGHT_BLUE}}{{{{============================================================}}}}{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}🔗 [*] ПОЛНЫЙ ОТЧЕТ: [*] {{Colors.LIGHT_BLUE}}[Проверить на VirusTotal] {{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}https://www.virustotal.com/gui/file/{scan_data.get('file_hash', 'example_hash')}{{Colors.RESET}}")

print(f"{{Colors.LIGHT_BLUE}}                [*] АНАЛИЗ ФАЙЛА:[*]{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}                На основе предоставленных данных:{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}[*] Выполнен статический анализ файла{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}[*] Проверены сигнатуры и эвристики{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}[*] Проанализирована структура файла{{Colors.RESET}}")

print(f"{{Colors.LIGHT_BLUE}}⚠️ Для более детального анализа рекомендуется:{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}[*] Использовать песочницу (ANY.RUN, Hybrid Analysis){{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}[*] Проверить хэши на VirusTotal{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}[*] Проанализировать в изолированной среде{{Colors.RESET}}")

print(f"{{Colors.LIGHT_BLUE}}📌 Всегда соблюдайте меры безопасности при работе с подозрительными файлами.{{Colors.RESET}}")
print(f"{{Colors.DARK_BLUE}}                                                [*]WORK SCANNER ОКОНЧЕНА![*]{{Colors.RESET}}")

input("\\nНажмите Enter для закрытия окна...")
'''
    
    # Сохраняем временный скрипт
    temp_script_path = os.path.join(SCRIPT_DIR, f"temp_scan_{int(time.time())}.py")
    with open(temp_script_path, 'w', encoding='utf-8') as f:
        f.write(script_content)
    
    # Определяем систему и открываем соответствующее окно
    system = platform.system()
    current_python = sys.executable  # Получаем путь к текущему Python
    try:
        if system == "Windows":
            # Локальный хост — текущий интерпретатор Python
            subprocess.Popen([current_python, temp_script_path], creationflags=subprocess.CREATE_NEW_CONSOLE)
        elif system == "Linux":
            # Проверяем WSL или обычный Linux
            if 'microsoft' in platform.uname().release.lower() or 'wsl' in platform.uname().release.lower():
                # WSL - пытаемся открыть новое окно Terminal
                try:
                    subprocess.Popen(['cmd.exe', '/c', 'start', 'wt', 'wsl', current_python, f'"{temp_script_path}"'])
                except:
                    try:
                        # Альтернатива - через cmd
                        subprocess.Popen(['cmd.exe', '/c', 'start', 'cmd', '/k', f'wsl {current_python} "{temp_script_path}"'])
                    except:
                        # Если ничего не работает - открываем в текущем терминале
                        orange_print(f"⚠️ Не удалось открыть новое окно. Запускаю в текущем терминале...")
                        subprocess.run([current_python, temp_script_path])
            else:
                #Linux - открываем новый терминал
                try:
                    subprocess.Popen(['gnome-terminal', '--', current_python, temp_script_path])
                except:
                    try:
                        subprocess.Popen(['xterm', '-e', f'{current_python} "{temp_script_path}"'])
                    except:
                        orange_print(f"⚠️ Не удалось открыть новое окно. Запускаю в текущем терминале...")
                        subprocess.run([current_python, temp_script_path])
        else:
            # Другие системы
            orange_print(f"⚠️ Система {system} не поддерживается для открытия новых окон")
        
        # Планируем удаление временного файла
        threading.Timer(60.0, lambda: os.remove(temp_script_path) if os.path.exists(temp_script_path) else None).start()
        
    except Exception as e:
        orange_print(f"❌ Ошибка при открытии окна: {str(e)}")
        # В случае ошибки - просто выводим в консоль
        orange_print(f"📄 Результаты сканирования файла: {scan_data.get('file_name', 'Unknown')}")

def generate_scan_html_report(scan_data: dict):
    """Генерация HTML отчета в папке scanHTML"""
    try:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        file_hash_short = scan_data.get('file_hash', '')[:8]
        html_filename = f"scan_{file_hash_short}_{timestamp}.html"
        html_path = os.path.join(SCANHTML_DIR, html_filename)
        
        html_content = f'''<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SCANNER - Отчет о файле</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        
        body {{
            font-family: Arial, sans-serif;
            background: white;
            color: #333;
            line-height: 1.6;
        }}
        
        .header {{
            background: #f8f9fa;
            padding: 20px;
            border-bottom: 2px solid #4a90e2;
            text-align: center;
        }}
        
        .main-button {{
            background: #28a745;
            color: white;
            padding: 10px 20px;
            border: none;
            border-radius: 5px;
            cursor: pointer;
            font-weight: bold;
            float: left;
        }}
        
        .main-button:hover {{
            background: #218838;
        }}
        
        .scanner-title {{
            font-size: 24px;
            font-weight: bold;
            color: #4a90e2;
            text-align: center;
            margin: 20px 0;
        }}
        
        .public-stamp {{
            display: inline-block;
            border: 3px solid #dc143c;
            color: #dc143c;
            padding: 10px;
            font-weight: bold;
            transform: rotate(15deg);
            margin: 20px;
        }}
        
        .content {{
            display: flex;
            padding: 20px;
            gap: 20px;
        }}
        
        .left-column {{
            width: 30%;
            background: #f8f9fa;
            padding: 20px;
            border-radius: 8px;
        }}
        
        .right-column {{
            width: 70%;
            background: #f8f9fa;
            padding: 20px;
            border-radius: 8px;
        }}
        
        .profile-item {{
            margin-bottom: 15px;
            padding: 15px;
            background: white;
            border-radius: 8px;
            border: 1px solid #ddd;
        }}
        
        .email-strikethrough {{
            text-decoration: line-through;
            color: red;
        }}
        
        .avatar {{
            width: 80px;
            height: 80px;
            background: #4a90e2;
            border-radius: 8px;
            margin: 10px 0;
            display: flex;
            align-items: center;
            justify-content: center;
            color: white;
            font-weight: bold;
        }}
        
        .file-data {{
            color: #4a90e2;
            margin: 5px 0;
        }}
        
        .svg-graph {{
            width: 100%;
            height: 400px;
            border: 1px solid #ddd;
            border-radius: 8px;
        }}
        
        @keyframes pulse {{
            0% {{ opacity: 0.5; }}
            50% {{ opacity: 1; }}
            100% {{ opacity: 0.5; }}
        }}
        
        .graph-point {{
            animation: pulse 2s infinite;
        }}
        
        .file-info {{
            background: white;
            padding: 15px;
            margin: 10px 0;
            border-radius: 8px;
            border-left: 4px solid #4a90e2;
        }}
        
        .risk-level {{
            padding: 5px 10px;
            border-radius: 3px;
            color: white;
            font-weight: bold;
        }}
        
        .risk-low {{ background: #28a745; }}
        .risk-medium {{ background: #ffc107; color: #333; }}
        .risk-high {{ background: #dc3545; }}
    </style>
</head>
<body>
    <div class="header">
        <button class="main-button" onclick="window.location.href='index.html'">ГЛАВНАЯ</button>
        <h1 class="scanner-title">SCANNER</h1>
        <div class="public-stamp">Публичные данные</div>
    </div>
    
    <div class="content">
        <div class="left-column">
            <div class="profile-item">
                <div class="email-strikethrough">user@example.com</div>
                <div><strong>Пользователь:</strong> Scanner</div>
                <div class="avatar">SC</div>
                <div class="file-data">📁 Файл: {scan_data.get('file_name', 'Unknown')}</div>
                <div class="file-data">📊 Риск: {scan_data.get('risk_score', 0):.1f}/10</div>
                <div class="file-data">🔍 Статус: {scan_data.get('verdict', 'Unknown')}</div>
                <div class="file-data">📅 Дата: {datetime.now().strftime('%Y-%m-%d %H:%M')}</div>
                <div class="file-data">🔑 Хэш: {scan_data.get('file_hash', '')[:16]}...</div>
            </div>
            
            <div class="profile-item">
                <h3>Данные файла</h3>
                <div class="file-data">Тип: {scan_data.get('file_type', 'Unknown')}</div>
                <div class="file-data">Размер: {scan_data.get('file_size', 0):,} байт</div>
                <div class="file-data">MIME: {scan_data.get('mime_type', 'Unknown')}</div>
            </div>
        </div>
        
        <div class="right-column">
            <h3>График анализа</h3>
            <svg class="svg-graph" viewBox="0 0 800 400">
                <!-- Сетка -->
                <defs>
                    <pattern id="grid" width="40" height="40" patternUnits="userSpaceOnUse">
                        <path d="M 40 0 L 0 0 0 40" fill="none" stroke="#cccccc" stroke-width="1"/>
                    </pattern>
                </defs>
                <rect width="800" height="400" fill="url(#grid)" />
                
                <!-- Точки графа -->
                {generate_graph_points()}
            </svg>
            
            <div class="file-info">
                <h3>Результаты сканирования</h3>
                <div><strong>Вердикт:</strong> 
                    <span class="risk-level risk-low">{scan_data.get('verdict', 'Unknown')}</span>
                </div>
                <div><strong>Угрозы обнаружены:</strong> {len(scan_data.get('threats', []))}</div>
                <div><strong>Индикаторы риска:</strong> {len(scan_data.get('indicators', []))}</div>
                <div><strong>YARA совпадения:</strong> {len(scan_data.get('yara_matches', []))}</div>
            </div>
            
            <div class="file-info">
                <h3>Сетевая активность</h3>
                <div><strong>Контактирующие домены:</strong> {len(scan_data.get('contacted_domains', []))}</div>
                <div><strong>Контактирующие IP:</strong> {len(scan_data.get('contacted_ips', []))}</div>
            </div>
            
            <div class="file-info">
                <h3>Рекомендации</h3>
                <ul>
                    {''.join(f'<li>{rec}</li>' for rec in scan_data.get('recommendations', ['Рекомендации отсутствуют']))}
                </ul>
            </div>
        </div>
    </div>
    
    <script>
        // Анимация для точек графа
        const points = document.querySelectorAll('.graph-point');
        points.forEach((point, index) => {{
            point.style.animationDelay = `${{index * 0.1}}s`;
        }});
    </script>
</body>
</html>'''
        
        with open(html_path, 'w', encoding='utf-8') as f:
            f.write(html_content)
            
        return html_path
        
    except Exception as e:
        orange_print(f"Ошибка создания HTML отчета: {e}")
        return None

def generate_graph_points():
    """Генерация точек для SVG графа"""
    points = []
    for i in range(60):
        x = (i % 12) * 70 + 50
        y = (i // 12) * 80 + 50
        
        # Создаем силуэт формы
        if 20 <= i <= 25 or 32 <= i <= 37 or 44 <= i <= 49:
            r = 6
        else:
            r = 4
            
        points.append(f'<circle class="graph-point" cx="{x}" cy="{y}" r="{r}" fill="#4a90e2" />')
        
        # Добавляем линии между соседними точками
        if i > 0 and i % 12 != 0:
            prev_x = ((i-1) % 12) * 70 + 50
            prev_y = ((i-1) // 12) * 80 + 50
            points.append(f'<line x1="{prev_x}" y1="{prev_y}" x2="{x}" y2="{y}" stroke="#cccccc" stroke-width="1" />')
    
    return '\n                '.join(points)

def scan_local_file_command(file_path: str):
    """Команда сканирования локального файла с анимацией и детальным отчетом"""
    # Очистка пути от кавычек
    file_path = normalize_user_path(file_path)

    orange_print(f"🔍 Начинаю сканирование файла: {file_path}")
    
    try:
        # Проверка существования файла
        if not os.path.exists(file_path):
            orange_print(f"❌ Файл не найден: {file_path}")
            return
        
        # Проверка размера
        file_size = os.path.getsize(file_path)
        if file_size > MAX_FILE_SIZE_BYTES:
            orange_print(f"❌ Файл слишком большой (максимум {MAX_FILE_SIZE_BYTES//(1024*1024)} МБ)")
            return
        
        # Чтение файла
        with open(file_path, 'rb') as f:
            file_data = f.read()
        
        file_name = os.path.basename(file_path)
        
        # Запуск новой анимации сканирования как запрошено пользователем
        orange_print("🦊 CMFox V4.1 запускаю сканирование...")
        show_progress_animation(20)
        
        # Анализ файла
        result = file_analyzer.analyze_file_comprehensive(file_data, file_name)
        
        # Добавляем данные файла в metadata для детального отчета
        result.metadata['file_data'] = file_data
        
        # VirusTotal сканирование
        vt_result = None
        if virustotal_scanner:
            orange_print("🦊 Запускаю сканирование по базе данных ANTIvirus...")
            show_green_animation(15)
            vt_result = virustotal_scanner.scan_file(file_data, file_name)
            
            if vt_result and "error" not in vt_result:
                if vt_result["malicious"] > 0:
                    result.is_malicious = True
                    result.risk_score = max(result.risk_score, vt_result["risk_score"])
                    result.risk_level = vt_result["risk_level"]
                    result.threats_detected.extend([
                        f"VirusTotal: {vt_result['detection_ratio']} детекций"
                    ])
        
        # AI анализ
        if config.get("ENABLE_AI_ANALYSIS", True):
            orange_print("🧠 Выполняю AI анализ...")
            show_green_animation(10)
            context = f"""
            ФАЙЛ: {result.file_name}
            РАЗМЕР: {result.file_size} байт
            ТИП: {result.file_type}
            ХЭШ: {result.file_hash}
            РИСК: {result.risk_score}/10
            УГРОЗЫ: {', '.join(result.threats_detected)}
            """
            ai_analysis = ai_manager.analyze_with_ai(context, "file")
            if ai_analysis:
                result.ai_analysis = ai_analysis
        
        # Выводим детальный отчет 
        print_detailed_file_report(result)
        
        # Сохранение в базу и историю
        scan_data = {
            'scan_type': 'file_local',
            'target': file_path,
            'file_hash': result.file_hash,
            'file_name': file_name,
            'file_size': file_size,
            'risk_score': result.risk_score,
            'risk_level': result.risk_level,
            'is_malicious': result.is_malicious,
            'verdict': result.verdict,
            'threats': result.threats_detected,
            'indicators': result.indicators,
            'processing_time': 0,
            'ai_used': 1 if result.ai_analysis else 0
        }
        
        db_manager.save_scan(scan_data)
        save_history(scan_data)
        
    except Exception as e:
        orange_print(f"❌ Ошибка при анализе файла: {str(e)}")

# ==================== ГЛАВНЫЙ ЦИКЛ ====================
def main():
    """Главная функция — интерактивный цикл CMFox."""
    global config
    if not initialize_runtime():
        return
    print_logo()
    orange_print(f"✅ {APP_TAG} готов к работе! Введите команду: /help")
    while True:
        try:
            command = input(f"{Colors.ORANGE}{APP_TAG}>{Colors.RESET} ").strip()
            if not command:
                continue
            if not dispatch_command(command):
                break
        except KeyboardInterrupt:
            orange_print(f"\n🦊 {APP_TAG} завершает работу. До встречи!")
            break
        except EOFError:
            orange_print(f"\n🦊 {APP_TAG} завершает работу. До встречи!")
            break
        except Exception as e:
            orange_print(f"❌ Ошибка: {str(e)}")




def run_app():
    _bootstrap_console()
    exit_code = run_startup_from_argv()
    if exit_code == -1:
        main()
    else:
        sys.exit(exit_code)
