import pyshark
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from collections import Counter
import os

# НАСТРОЙКИ
# Укажи здесь точное имя скачанного файла
PCAP_FILE = 'dns.cap' 

def analyze_network_dump(file_path):
    print(f"[*] Начинаю анализ файла: {file_path}...")
    
    # Проверка наличия файла
    if not os.path.exists(file_path):
        print(f"[!] Файл {file_path} не найден. Проверь путь.")
        return

    # Списки для хранения данных
    dns_records = []
    ip_conversations = []

    try:
        # Загрузка дампа (display_filter помогает ускорить процесс)
        cap = pyshark.FileCapture(file_path, keep_packets=False)
        
        print("[*] Чтение пакетов... Это может занять время.")
        
        for packet in cap:
            try:
                timestamp = packet.sniff_time
                
                # 1. Извлечение DNS запросов
                if 'DNS' in packet:
                    if hasattr(packet.dns, 'qry_name'):
                        dns_records.append({
                            'time': timestamp,
                            'query': packet.dns.qry_name,
                            'type': 'DNS'
                        })
                
                # 2. Извлечение IP (для статистики соединений)
                if 'IP' in packet:
                    src_ip = packet.ip.src
                    dst_ip = packet.ip.dst
                    ip_conversations.append(f"{src_ip} -> {dst_ip}")
                    
            except AttributeError:
                continue
                
        cap.close()
        print(f"[*] Анализ завершен. Найдено DNS-запросов: {len(dns_records)}")
        
        return dns_records, ip_conversations

    except Exception as e:
        print(f"[!] Произошла ошибка: {e}")
        return [], []

def visualize_results(dns_data, ip_data):
    if not dns_data:
        print("[!] Нет данных для визуализации.")
        return

    # Преобразуем в DataFrame
    df_dns = pd.DataFrame(dns_data)
    
    # --- ВИЗУАЛИЗАЦИЯ 1: Топ-10 DNS запросов ---
    plt.figure(figsize=(12, 6))
    top_dns = df_dns['query'].value_counts().head(10)
    sns.barplot(x=top_dns.values, y=top_dns.index, palette='viridis')
    plt.title('Топ-10 DNS запросов')
    plt.xlabel('Количество запросов')
    plt.ylabel('Доменное имя')
    plt.tight_layout()
    plt.savefig('dns_top10.png') # Сохраняем график
    print("[*] График dns_top10.png сохранен.")
    plt.show()

    # --- ЛОГ В CSV (Требование задания) ---
    df_dns.to_csv('dns_log.csv', index=False)
    print("[*] Лог dns_log.csv сохранен.")
    
    # --- АНАЛИЗ IP ---
    if ip_data:
        ip_counts = Counter(ip_data)
        print("\n--- Топ 5 сетевых соединений ---")
        for conn, count in ip_counts.most_common(5):
            print(f"{conn}: {count} пакетов")

if __name__ == "__main__":
    # Запускаем анализ
    # Важно: убедись, что файл трафика лежит рядом
    dns_recs, ip_convs = analyze_network_dump(PCAP_FILE)
    
    if dns_recs:
        visualize_results(dns_recs, ip_convs)