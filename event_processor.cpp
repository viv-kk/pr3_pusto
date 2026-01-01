#include "event_processor.h"
#include "siem_agent.h"
#include <iostream>
#include <iomanip>
#include <chrono>
#include <sstream>
#include <regex>
#include <ctime>
#include <cstring>
#include <algorithm>
#include <unistd.h>
#include <pwd.h>

using namespace std;

EventProcessor::EventProcessor(const Vector<string>& filters)
    : exclude_patterns(filters) {
}

SecurityEvent EventProcessor::processEvent(SecurityEvent& base_event,
                                          const string& log_line,
                                          const string& agent_id) {
    SecurityEvent event = base_event;
    
    // Устанавливаем timestamp в правильном формате, если он отсутствует
    if (event.timestamp.empty()) {
        auto now = chrono::system_clock::now();
        auto time_t_now = chrono::system_clock::to_time_t(now);
        stringstream ss;
        ss << put_time(gmtime(&time_t_now), "%Y-%m-%dT%H:%M:%SZ");
        event.timestamp = ss.str();
    }
    
    // Извлекаем и корректируем пользователя, если отсутствует или неверный
    if (event.user.empty() || event.user == "unknown" || isTimestampOrInvalidUsername(event.user)) {
        string extracted_user = extractUser(log_line);
        if (!extracted_user.empty() && extracted_user != "unknown" && 
            !isTimestampOrInvalidUsername(extracted_user)) {
            event.user = extracted_user;
        }
    }
    
    // Извлекаем и корректируем процесс, если отсутствует или неверный
    if (event.process.empty() || event.process == "unknown" || 
        isTimestampOrInvalidUsername(event.process)) {
        string extracted_process = extractProcess(log_line);
        if (!extracted_process.empty() && extracted_process != "unknown" && 
            !isTimestampOrInvalidUsername(extracted_process)) {
            event.process = extracted_process;
        }
    }
    
    // Извлекаем команду, если отсутствует
    if (event.command.empty()) {
        string extracted_command = extractCommand(log_line);
        if (!extracted_command.empty()) {
            event.command = extracted_command;
        } else {
            event.command = "";  // Пустая строка вместо "N/A"
        }
    }
    
    return event;
}

string generateEventId(const SecurityEvent& event) {
    string unique_str = event.timestamp + event.source + event.raw_log;

    size_t hash = 0;
    for (char c : unique_str) {
        hash = hash * 31 + c;
    }

    return "evt_" + to_string(hash);
}

SecurityEvent EventProcessor::processLogLine(const string& source,
                                           const string& log_line,
                                           const string& agent_id) {
    SecurityEvent event;

    if (shouldExclude(log_line)) {
        return event;
    }
    
    cout << "\n[PROCESS_LOG] ==================================" << endl;
    cout << "[PROCESS_LOG] Source: " << source << endl;
    cout << "[PROCESS_LOG] Line: " << log_line.substr(0, 150) << endl;

    cout << "[PROCESS_LOG] Processing: source=" << source
         << ", line='" << log_line.substr(0, 100) << "'" << endl;

    // Сначала устанавливаем общие поля
    event.source = source;
    event.agent_id = agent_id;
    event.raw_log = log_line;

    char hostname[256];
    gethostname(hostname, sizeof(hostname));
    event.hostname = hostname;

    // Генерируем timestamp ПРИ ОБРАБОТКЕ
    auto now = chrono::system_clock::now();
    auto time_t_now = chrono::system_clock::to_time_t(now);
    stringstream ss;
    ss << put_time(gmtime(&time_t_now), "%Y-%m-%dT%H:%M:%SZ");
    event.timestamp = ss.str();
    cout << "[PROCESS_LOG] Generated timestamp: " << event.timestamp << endl;

    // Обрабатываем специальные источники
    if (source == "auditd") {
        processAuditdDetails(log_line, event);
    } else if (source == "syslog" || source == "auth") {
        processSyslogDetails(log_line, event);
    } else if (source == "bash_history" || source == "bash_history_user") {
        // Используем имя пользователя, установленное в LogCollector, без перезаписи
        string username = event.user;
        processBashHistoryDetails(log_line, event, username);
    }

    // Централизованная обработка полей с приоритетами и проверками
    // 1. Определяем тип события, если не установлен
    if (event.event_type.empty()) {
        event.event_type = determineEventType(source, log_line);
    }

    // 2. Определяем критичность, если не установлена
    if (event.severity.empty()) {
        event.severity = determineSeverity(event.event_type, log_line);
    }

    // 3. Проверяем и корректируем пользователя
    if (event.user.empty() || event.user == "unknown" || isTimestampOrInvalidUsername(event.user)) {
        string extracted_user = extractUser(log_line);
        if (!extracted_user.empty() && extracted_user != "unknown" && 
            !isTimestampOrInvalidUsername(extracted_user)) {
            event.user = extracted_user;
        } else {
            // Пробуем проверить и исправить существующего пользователя
            string checked_user = validateAndFixUsername(event.user, log_line);
            if (checked_user != event.user && !isTimestampOrInvalidUsername(checked_user)) {
                cout << "[PROCESS_LOG] Corrected username from '" << event.user 
                     << "' to '" << checked_user << "'" << endl;
                event.user = checked_user;
            } else if (event.user.empty() || event.user == "unknown") {
                event.user = "unknown";
            }
        }
    }

    // 4. Проверяем и корректируем процесс
    if (event.process.empty() || event.process == "unknown" || 
        isTimestampOrInvalidUsername(event.process)) {
        string extracted_process = extractProcess(log_line);
        if (!extracted_process.empty() && extracted_process != "unknown" && 
            !isTimestampOrInvalidUsername(extracted_process)) {
            event.process = extracted_process;
        } else {
            event.process = "unknown";
        }
    }

    // 5. Проверяем и устанавливаем команду
    if (event.command.empty()) {
        string extracted_command = extractCommand(log_line);
        if (!extracted_command.empty()) {
            event.command = extracted_command;
        } else {
            event.command = "";
        }
    }

    return event;
}

void EventProcessor::processAuditdDetails(const string& log_line, SecurityEvent& event) {

    // Извлекаем audit_id для кеширования контекста
    string audit_id;
    regex audit_id_regex(R"(audit\((\d+\.\d+:\d+)\))");
    smatch match;
    if (regex_search(log_line, match, audit_id_regex) && match.size() > 1) {
        audit_id = match[1].str();
    }

    // 1. Определяем тип события
    if (event.event_type.empty()) {
        string extracted_type = extractAuditdField(log_line, "type");
        if (!extracted_type.empty() && extracted_type != "type=") {
            event.event_type = extracted_type;
        } else {
            event.event_type = determineEventType("auditd", log_line);
        }
    }

    // 2. Извлекаем пользователя (ПРИОРИТЕТ: auid -> uid -> из msg= -> из кеша)
    if (event.user.empty() || event.user == "unknown") {
        string audit_user;
        
        // Сначала пробуем auid
        audit_user = extractAuditdField(log_line, "auid");
        
        if (audit_user.empty() || audit_user == "unset" || audit_user == "-1" || 
            audit_user.find("type=") == 0 || audit_user.find("msg=") == 0) {
            // Пробуем uid
            audit_user = extractAuditdField(log_line, "uid");
        }
        
        // Если все еще не нашли, пробуем извлечь из msg=
        if (audit_user.empty() || audit_user == "unset" || audit_user == "-1" ||
            audit_user.find("type=") == 0 || audit_user.find("msg=") == 0) {
            size_t msg_pos = log_line.find("msg=");
            if (msg_pos != string::npos) {
                string msg_part = log_line.substr(msg_pos);
                
                // Ищем uid= в сообщении
                size_t uid_pos = msg_part.find("uid=");
                if (uid_pos != string::npos) {
                    size_t start = uid_pos + 4;
                    size_t end = msg_part.find_first_of(" \n)", start);
                    if (end != string::npos) {
                        audit_user = msg_part.substr(start, end - start);
                    }
                }
                
                // Ищем auid= в сообщении
                if (audit_user.empty() || audit_user == "unset" || audit_user == "-1") {
                    size_t auid_pos = msg_part.find("auid=");
                    if (auid_pos != string::npos) {
                        size_t start = auid_pos + 5;
                        size_t end = msg_part.find_first_of(" \n)", start);
                        if (end != string::npos) {
                            audit_user = msg_part.substr(start, end - start);
                        }
                    }
                }
            }
        }

        // ИСПРАВЛЕНИЕ: Преобразуем числовые UID в имена пользователей
        if (!audit_user.empty() && audit_user != "unset" && audit_user != "-1" &&
            audit_user.find("type=") != 0 && audit_user.find("msg=") != 0) {
            
            // Проверяем, является ли это числом (UID)
            bool is_number = true;
            for (char c : audit_user) {
                if (!isdigit(c)) {
                    is_number = false;
                    break;
                }
            }
            
            if (is_number) {
                try {
                    long uid = stol(audit_user);
                    if (uid == 0) {
                        event.user = "root";
                    } else if (uid == 4294967295) {
                        event.user = "unset";
                    } else {
                        // Пробуем получить имя пользователя из UID
                        struct passwd* pw = getpwuid(uid);
                        if (pw != nullptr && pw->pw_name != nullptr) {
                            string username = pw->pw_name;
                            if (!username.empty()) {
                                event.user = username;
                            } else {
                                event.user = "uid_" + audit_user;
                            }
                        } else {
                            event.user = "uid_" + audit_user;
                        }
                    }
                } catch (...) {
                    event.user = audit_user;
                }
            } else if (!isTimestampOrInvalidUsername(audit_user)) {
                event.user = audit_user;
            } else {
                event.user = "unknown";
            }
            
            // Сохраняем в кеш, если есть audit_id
            if (!event.user.empty() && event.user != "unknown" && !audit_id.empty()) {
                audit_context_cache.put(audit_id, event.user);
            }
            
        } else {
            // Если не нашли в текущем событии, проверяем кеш
            if (!audit_id.empty()) {
                string cached_user;
                if (audit_context_cache.get(audit_id, cached_user)) {
                    event.user = cached_user;
                } else {
                    event.user = "unknown";
                }
            } else {
                event.user = "unknown";
            }
        }
    } else {
        // Если пользователь уже установлен, все равно сохраняем в кеш для других событий
        if (!audit_id.empty() && !event.user.empty() && event.user != "unknown") {
            audit_context_cache.put(audit_id, event.user);
        }
    }

    // 3. Извлекаем процесс (ПРИОРИТЕТ: comm -> exe -> proctitle -> по типу события)
    if (event.process.empty() || event.process == "unknown" || 
        event.process.find("type=") == 0 || event.process.find("msg=") == 0) {
        
        string process_name = "unknown";
        
        // Сначала пробуем comm= (наиболее надежное)
        string comm = extractAuditdField(log_line, "comm");
        
        if (!comm.empty() && comm != "?" && comm != "\"?\"" && 
            comm.find("type=") != 0 && comm.find("msg=") != 0 &&
            comm.length() < 50) {
            process_name = comm;
        }
        
        // Если comm не найден или некорректен, пробуем exe=
        if (process_name == "unknown" || process_name.find("type=") == 0) {
            string exe = extractAuditdField(log_line, "exe");
            
            if (!exe.empty() && exe != "?" && exe != "\"?\"" &&
                exe.find("type=") != 0 && exe.find("msg=") != 0) {
                
                // Извлекаем имя файла из пути
                size_t last_slash = exe.find_last_of('/');
                if (last_slash != string::npos && last_slash + 1 < exe.length()) {
                    process_name = exe.substr(last_slash + 1);
                } else {
                    process_name = exe;
                }
                
                // Очищаем от кавычек если есть
                if (process_name.length() >= 2 && 
                    process_name[0] == '"' && process_name[process_name.length()-1] == '"') {
                    process_name = process_name.substr(1, process_name.length() - 2);
                }
            }
        }
        
        // Если все еще не нашли, устанавливаем по типу события
        if (process_name == "unknown" || process_name.find("type=") == 0) {
            if (event.event_type == "LOGIN") {
                process_name = "login";
            } else if (event.event_type == "AVC") {
                process_name = "apparmor";
            } else if (event.event_type == "SYSCALL") {
                process_name = "system_call";
            } else if (event.event_type == "PROCTITLE") {
                // Для PROCTITLE пробуем извлечь команду
                string proctitle = extractAuditdField(log_line, "proctitle");
                if (!proctitle.empty() && proctitle != "?") {
                    // Берем первое слово из proctitle
                    size_t space_pos = proctitle.find(' ');
                    if (space_pos != string::npos) {
                        process_name = proctitle.substr(0, space_pos);
                        
                        // Убираем путь если есть
                        size_t slash_pos = process_name.find_last_of('/');
                        if (slash_pos != string::npos) {
                            process_name = process_name.substr(slash_pos + 1);
                        }
                    } else {
                        process_name = proctitle;
                    }
                } else {
                    process_name = "unknown_proc";
                }
            } else {
                process_name = "auditd";
            }
        }
        
        event.process = process_name;
    }

    // 4. Извлекаем команду
    if (event.command.empty()) {
        event.command = extractAuditdField(log_line, "cmd");
    }

    // 5. Определяем критичность если еще не установлена
    if (event.severity.empty()) {
        event.severity = determineSeverity(event.event_type, log_line);
    }
}

void EventProcessor::processSyslogDetails(const string& log_line, SecurityEvent& event) {
    // ИСПРАВЛЕНИЕ: Сначала пытаемся извлечь пользователя из строки
    if (event.user.empty() || event.user == "unknown") {
        // Улучшенное извлечение для syslog/auth
        string syslog_user = extractSyslogUser(log_line);
        if (!syslog_user.empty() && syslog_user != "unknown") {
            // Дополнительная проверка, что это не числовой PID
            bool is_number = true;
            for (char c : syslog_user) {
                if (!isdigit(c)) {
                    is_number = false;
                    break;
                }
            }
            
            if (is_number) {
                try {
                    int num = stoi(syslog_user);
                    if (num < 10000) {  // Вероятно PID
                        event.user = "system";
                    } else {
                        event.user = syslog_user;
                    }
                } catch (...) {
                    event.user = syslog_user;
                }
            } else {
                event.user = syslog_user;
            }
        }
    }

    if (log_line.length() >= 15) {
        // Формат: "Dec 31 10:30:00"
        string log_time = log_line.substr(0, 15);
        // Преобразовать в ISO формат
    }

    // ИСПРАВЛЕНИЕ: Проверяем, не является ли строка только timestamp
    if (log_line.find('[') == string::npos && log_line.find(']') == string::npos) {
        // Это не стандартный syslog формат, возможно только timestamp        
        // Не пытаемся извлечь процесс из timestamp!
        if (event.process == "unknown") {
            event.process = "system";  // или оставить "unknown"
        }
        return;
    }

    // Оригинальный код для нормальных syslog строк
    regex syslog_regex("^[^ ]+\\s+(\\S+)\\s+(\\S+?)\\[(\\d+)\\]:\\s+(.*)$");
    smatch match;

    if (regex_search(log_line, match, syslog_regex) && match.size() > 4) {
        string log_hostname = match[1].str();
        string process_name = match[2].str();
        string pid = match[3].str();
        string message = match[4].str();

        // Устанавливаем только если еще не установлено
        if (event.process.empty() || event.process == "unknown") {
            event.process = process_name;
        }

        if (event.event_type.empty()) {
            event.event_type = determineEventType("syslog", message);
        }

        if (event.severity.empty()) {
            event.severity = determineSeverity(event.event_type, message);
        }

        // Извлекаем пользователя из сообщения с проверкой
        if (event.user.empty() || event.user == "unknown") {
            string extracted_user = extractUser(message);
            if (!extracted_user.empty() && extracted_user != "unknown" && 
                !isTimestampOrInvalidUsername(extracted_user)) {
                event.user = extracted_user;
            }
        }

        if (event.command.empty()) {
            event.command = extractCommand(message);
        }
    } else {
        // Fallback - парсим всю строку
        event.event_type = determineEventType("syslog", log_line);
        event.severity = determineSeverity(event.event_type, log_line);
        
        // Проверяем user при fallback
        if ((event.user.empty() || event.user == "unknown") && 
            !isTimestampOrInvalidUsername(log_line)) {
            event.user = extractUser(log_line);
        }
    }
}

string EventProcessor::extractSyslogUser(const string& log_line) {    
    // ИСПРАВЛЕНИЕ: Пропускаем строки, которые содержат только timestamp
    // Паттерн: 2025-12-31T03:23:48.544933+07:00
    regex timestamp_only_regex("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}\\.\\d+[+-]\\d{2}:\\d{2}$");
    if (regex_match(log_line, timestamp_only_regex)) {
        return "unknown";
    }
    
    // ИСПРАВЛЕНИЕ: Игнорируем PID в квадратных скобках [1], [2587] и т.д.
    regex pid_pattern(R"(\[(\d+)\])");
    smatch pid_match;
    
    // Проверяем, не является ли найденное число PID
    string test_line = log_line;
    while (regex_search(test_line, pid_match, pid_pattern)) {
        string potential_pid = pid_match[1].str();        
        // Если это маленькое число (PID), это не пользователь
        try {
            int pid = stoi(potential_pid);
            if (pid < 10000) {  // PID обычно < 10000
                // Удаляем этот PID из дальнейшего поиска
                test_line = pid_match.suffix();
                continue;
            }
        } catch (...) {
            // не число, продолжаем
        }
        break;
    }
    
    // 1. SSH Accepted/Failed форматы
    if (log_line.find("Accepted") != string::npos || log_line.find("Failed") != string::npos) {
        // Формат: "Accepted password for root from 192.168.1.1"
        regex ssh_user_regex("(?:Accepted|Failed).*?(?:for|user)\\s+(\\S+)");
        smatch match;
        
        if (regex_search(log_line, match, ssh_user_regex) && match.size() > 1) {
            string user = match[1].str();
            
            // Убираем "invalid" если есть
            if (user == "invalid") {
                size_t invalid_pos = log_line.find("invalid user");
                if (invalid_pos != string::npos) {
                    size_t start = invalid_pos + 12;
                    while (start < log_line.length() && log_line[start] == ' ') start++;
                    size_t end = log_line.find(' ', start);
                    if (end == string::npos) end = log_line.length();
                    user = log_line.substr(start, end - start);
                }
            }
            
            // ИСПРАВЛЕНИЕ: Проверяем, что это не число (PID)
            if (!user.empty() && user != "invalid" && 
                !isTimestampOrInvalidUsername(user)) {
                // Проверяем, что это не только цифры (PID)
                bool is_all_digits = true;
                for (char c : user) {
                    if (!isdigit(c)) {
                        is_all_digits = false;
                        break;
                    }
                }
                
                if (is_all_digits) {
                    // Это число, возможно PID, а не пользователь
                    try {
                        long pid = stol(user);
                        if (pid > 100 && pid < 100000) {
                            return "unknown";
                        }
                    } catch (...) {
                        // Не число, продолжаем
                    }
                }                
                return user;
            }
        }
    }
    
    // 2. SUDO форматы
    if (log_line.find("sudo:") != string::npos) {
        // Формат: "session opened for user root"
        regex sudo_user_regex("(?:session\\s+(?:opened|closed)\\s+for\\s+user|USER=)\\s*(\\S+)");
        smatch match;
        
        if (regex_search(log_line, match, sudo_user_regex) && match.size() > 1) {
            string user = match[1].str();
            
            // Убираем точку с запятой если есть
            if (user.back() == ';') {
                user.pop_back();
            }
            
            if (!user.empty() && !isTimestampOrInvalidUsername(user)) {
                // Проверяем, что это не число (PID)
                bool is_all_digits = true;
                for (char c : user) {
                    if (!isdigit(c)) {
                        is_all_digits = false;
                        break;
                    }
                }
                
                if (!is_all_digits) {
                    return user;
                }
            }
        }
        
        // Альтернативный поиск
        size_t user_pos = log_line.find("user=");
        if (user_pos != string::npos) {
            size_t start = user_pos + 5;
            size_t end = log_line.find_first_of(" ;\n", start);
            if (end == string::npos) end = log_line.length();
            
            string user = log_line.substr(start, end - start);
            if (!user.empty() && !isTimestampOrInvalidUsername(user)) {
                return user;
            }
        }
    }
    
    // 3. PAM форматы
    if (log_line.find("pam_unix") != string::npos) {
        // Ищем пользователя после двоеточия
        size_t colon_pos = log_line.find(":");
        if (colon_pos != string::npos && colon_pos + 2 < log_line.length()) {
            string after_colon = log_line.substr(colon_pos + 1);
            
            // Ищем слово "user"
            size_t user_word = after_colon.find("user");
            if (user_word != string::npos) {
                size_t start = user_word + 4;
                while (start < after_colon.length() && after_colon[start] == ' ') start++;
                
                size_t end = after_colon.find_first_of(" \n)", start);
                if (end == string::npos) end = after_colon.length();
                
                string user = after_colon.substr(start, end - start);
                if (!user.empty() && !isTimestampOrInvalidUsername(user)) {
                    return user;
                }
            }
        }
    }
    
    // 4. Для systemd событий - нет пользователя
    if (log_line.find("systemd[") != string::npos ||
        log_line.find("systemd-") != string::npos ||
        log_line.find("Started") != string::npos ||
        log_line.find("Stopped") != string::npos ||
        log_line.find("Mounted") != string::npos ||
        log_line.find("Finished") != string::npos ||
        log_line.find("Deactivated") != string::npos ||
        log_line.find("Inserted") != string::npos) {
        return "system";
    }
    
    // 5. Для kernel событий
    if (log_line.find("kernel:") != string::npos) {
        return "kernel";
    }
    
    // 6. Поиск по общим паттернам
    vector<regex> patterns = {
        regex("user\\s*=\\s*([^\\s;]+)"),
        regex("USER\\s*=\\s*([^\\s;]+)"),
        regex("\\b(\\w+)\\s+from\\s+[0-9]"),  // "user from IP"
        regex("\\[(\\w+)\\]"),  // [username] в конце строки
    };
    
    for (const auto& pattern : patterns) {
        smatch match;
        if (regex_search(log_line, match, pattern) && match.size() > 1) {
            string user = match[1].str();
            if (!user.empty() && user != "msg" && user != "type" && 
                !isTimestampOrInvalidUsername(user)) {
                // Проверяем, что это не PID (не только цифры)
                bool is_all_digits = true;
                for (char c : user) {
                    if (!isdigit(c)) {
                        is_all_digits = false;
                        break;
                    }
                }
                
                if (!is_all_digits || user.length() < 3) { // Короткие числа могут быть UID
                    return user;
                } else {
                    // Это число, проверяем диапазон
                    try {
                        long num = stol(user);
                        if (num > 100000) { // Слишком большое для UID, вероятно PID
                            cout << "[EXTRACT_SYSLOG_USER] Skipping large number (PID?): " << user << endl;
                        } else if (num < 1000) {
                            // Системный UID
                            return "uid_" + user;
                        } else {
                            // Нормальный UID
                            struct passwd* pw = getpwuid(num);
                            if (pw != nullptr && pw->pw_name != nullptr) {
                                string username = pw->pw_name;
                                if (!username.empty()) {
                                    return username;
                                }
                            }
                            return "uid_" + user;
                        }
                    } catch (...) {
                        // Не число, продолжаем
                    }
                }
            }
        }
    }
    return "unknown";
}

// Вспомогательная функция для bash history
void EventProcessor::processBashHistoryDetails(const string& log_line,
                                               SecurityEvent& event,
                                               const string& username) {
    if (log_line.empty()) {
        return;
    }

    // Устанавливаем пользователя только если еще не установлен или неправильный
    if (event.user.empty() || event.user == "unknown" || isTimestampOrInvalidUsername(event.user)) {
        // Проверяем предоставленное имя пользователя
        if (!username.empty() && username != "unknown" && 
            !isTimestampOrInvalidUsername(username)) {
            event.user = username;
        }
        // Не устанавливаем "bash_user" по умолчанию, пусть обработчик решает
    }

    // Устанавливаем тип события только если не установлен
    if (event.event_type.empty()) {
        event.event_type = "shell_command";
    }

    // Устанавливаем критичность только если не установлена
    if (event.severity.empty()) {
        event.severity = determineSeverity("shell_command", log_line);
    }

    // Устанавливаем процесс только если не установлен или неправильный
    if (event.process.empty() || event.process == "unknown" || isTimestampOrInvalidUsername(event.process)) {
        event.process = "bash";
    }

    // Устанавливаем команду только если не установлена
    if (event.command.empty()) {
        event.command = log_line;
    }
}

// Замените функцию shouldExclude на эту версию:

bool EventProcessor::shouldExclude(const string& log_line) {
    // Быстрая проверка пустых строк
    if (log_line.empty() || log_line.length() < 10) return true;
    
    // Исключающие паттерны
    for (const auto& pattern : exclude_patterns) {
        if (log_line.find(pattern) != string::npos) {
            return true;
        }
    }
    
    // Проверка timestamp-only строк
    if (regex_match(log_line, regex("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}\\.\\d+[+-]\\d{2}:\\d{2}$"))) {
        return true;
    }
    
    return false;
}

string EventProcessor::determineEventType(const string& source, const string& log_line) {
    string line_lower = log_line;
    transform(line_lower.begin(), line_lower.end(), line_lower.begin(), ::tolower);
    
    // Аудитные события
    if (source == "auditd") {
        // Пробуем извлечь тип из строки напрямую
        if (log_line.find("type=LOGIN") != string::npos) return "user_login";
        if (log_line.find("type=USER_LOGIN") != string::npos) return "user_login";
        if (log_line.find("type=SYSCALL") != string::npos) return "syscall";
        if (log_line.find("type=AVC") != string::npos) return "apparmor_denied";
        if (log_line.find("type=PROCTITLE") != string::npos) return "process_execution";
        if (log_line.find("type=SERVICE_START") != string::npos) return "service_start";
        if (log_line.find("type=SERVICE_STOP") != string::npos) return "service_stop";
        if (log_line.find("type=CRED_") != string::npos) return "credential_change";
        if (log_line.find("type=USER_") != string::npos) return "user_session";
        return "audit_event";
    }
    
    // Системные логи
    if (source == "syslog" || source == "auth") {
        if (line_lower.find("failed password") != string::npos) return "auth_failed";
        if (line_lower.find("accepted password") != string::npos) return "auth_success";
        if (line_lower.find("invalid user") != string::npos) return "invalid_user";
        if (line_lower.find("sudo:") != string::npos) return "sudo_command";
        if (line_lower.find("session opened") != string::npos) return "session_opened";
        if (line_lower.find("session closed") != string::npos) return "session_closed";
        return "system_event";
    }
    
    // Bash history
    if (source.find("bash") != string::npos) {
        return "shell_command";
    }
    
    return "unknown_event";
}

string EventProcessor::determineSeverity(const string& event_type, const string& log_line) {
    if (event_type == "auth_failed" || event_type == "failed_login") {
        return "high";
    }

    if (event_type == "auth_success") {
        return "medium";
    }
    if (event_type == "service_started" ||
        event_type == "service_stopped" ||
        event_type == "service_finished" ||
        event_type == "service_deactivated" ||
        event_type == "mount_event" ||
        event_type == "systemd_event" ||
        event_type == "kernel_event" ||
        event_type == "module_loaded" ||
        event_type == "timestamp_only") {
        return "low";
    }

    if (event_type == "failed_login" ||
        event_type == "ssh_login_failed" ||
        event_type == "pam_auth_failure" ||
        event_type == "auth_failure" ||
        event_type == "invalid_user" ||
        event_type == "brute_force") {
        return "high";
    }

    // Средняя критичность - УСПЕШНЫЕ ЛОГИНЫ
    if (event_type == "successful_login" ||
        event_type == "ssh_login_success" ||
        event_type == "pam_auth_success" ||
        event_type == "USER_LOGIN" ||
        event_type == "session_opened" ||
        event_type == "session_closed") {
        return "medium";
    }

    // Высокая критичность
    if (event_type == "failed_login" ||
        event_type == "auth_failure" ||
        event_type == "invalid_user" ||
        event_type == "brute_force") {
        return "high";
    }

    // Для auditd событий
    if (event_type == "SYSCALL" ||
        event_type == "EXECVE" ||
        event_type == "PROCTITLE" ||
        event_type == "USER_ACCT" ||
        event_type == "USER_CMD" ||
        event_type == "USER_LOGIN") {
        return "medium";
    }

    // Для AVC (AppArmor/SELinux) - может быть high или medium
    if (event_type == "AVC") {
        return "medium";
    }

    // Средняя критичность
    if (event_type == "sudo_command" ||
        event_type == "user_login" ||
        event_type == "command_execution" ||
        event_type == "system_call" ||
        event_type == "ssh_event" ||
        event_type == "session_opened" ||
        event_type == "session_closed") {
        return "medium";
    }

    // shell_command - проверяем содержимое
    if (event_type == "shell_command") {
        string line_lower = log_line;
        transform(line_lower.begin(), line_lower.end(), line_lower.begin(), ::tolower);

        if (line_lower.find("sudo") != string::npos ||
            line_lower.find("rm -rf") != string::npos ||
            line_lower.find("chmod 777") != string::npos ||
            line_lower.find("/etc/shadow") != string::npos ||
            line_lower.find("passwd") != string::npos) {
            return "medium";
        }
        return "low";
    }

    // Низкая критичность по умолчанию
    return "low";
}

bool EventProcessor::isTimestampOrInvalidUsername(const string& str) {
    if (str.empty() || str == "unknown") {
        return false;
    }
    
    // 1. Если это просто число (UID), это НЕ timestamp
    bool all_digits = !str.empty();
    for (char c : str) {
        if (!isdigit(c)) {
            all_digits = false;
            break;
        }
    }
    
    // Числа меньше 100000 - это UID, а не timestamp
    if (all_digits) {
        try {
            long uid = stol(str);
            if (uid >= 0 && uid < 100000) {
                return false; // Это UID, не timestamp
            }
        } catch (...) {
            // Продолжаем проверку
        }
    }
    
    // 2. Проверяем паттерны timestamp (улучшенная версия)
    // Варианты:
    // - 2025-12-31T02:50:35
    // - 2025-12-31T02:50
    // - 2025-12-31T02
    // - 2025-12-31
    // - 02:50:35
    
    // Проверяем общие паттерны timestamp
    regex timestamp_patterns[] = {
        regex(R"(\d{4}-\d{2}-\d{2}[T ]?\d{2}:\d{2}:\d{2})"),  // Полный ISO
        regex(R"(\d{4}-\d{2}-\d{2}[T ]?\d{2}:\d{2})"),         // Без секунд
        regex(R"(\d{4}-\d{2}-\d{2}[T ]?\d{2})"),              // Только дата и час
        regex(R"(\d{4}-\d{2}-\d{2})"),                        // Только дата
        regex(R"(\d{2}:\d{2}:\d{2})"),                        // Только время
        regex(R"(\d{10,})"),                                  // Epoch > 10 цифр
        regex(R"(\d+\.\d+)")                                  // Epoch с точкой
    };
    
    for (const auto& pattern : timestamp_patterns) {
        if (regex_match(str, pattern)) {
            return true;
        }
    }
    
    // 3. Проверяем частичные совпадения с timestamp
    // Если строка содержит и дефисы, и двоеточия, и цифры - это похоже на timestamp
    if (str.find('-') != string::npos && 
        (str.find(':') != string::npos || str.find('T') != string::npos) &&
        str.length() >= 8) {
        
        // Проверяем, что начинается с цифр (год)
        if (str.length() >= 4 && isdigit(str[0]) && isdigit(str[1]) && 
            isdigit(str[2]) && isdigit(str[3])) {
            return true;
        }
    }
    
    // 4. Проверяем Epoch timestamps (большие числа)
    if (all_digits && str.length() > 8) {
        try {
            long long timestamp = stoll(str);
            // Проверяем, похоже ли на timestamp (обычно > 1000000000 для современных дат)
            if (timestamp > 1000000000 && timestamp < 5000000000) {
                return true;
            }
        } catch (...) {
            // Не число
        }
    }
    
    return false;
}

string EventProcessor::validateAndFixUsername(const string& username, const string& log_line) {
    if (username.empty() || username == "unknown") {
        return username;
    }
    
    // ИСПРАВЛЕНИЕ: Проверяем, не является ли username путем к файлу
    if (username.find('/') != string::npos) {        
        // Пробуем извлечь последний компонент пути
        size_t last_slash = username.find_last_of('/');
        if (last_slash != string::npos && last_slash + 1 < username.length()) {
            string filename = username.substr(last_slash + 1);
            
            // Проверяем, может это исполняемый файл (firefox, bash и т.д.)
            if (filename.find('.') == string::npos && filename.length() > 1) {
                // Это процесс, а не пользователь
                return "unknown";
            }
        }
        
        return "unknown";
    }
    
    // Проверяем, не является ли username timestamp'ом
    if (isTimestampOrInvalidUsername(username)) {        
        // Пробуем извлечь корректное имя из log_line
        string new_user = extractUser(log_line);
        if (!new_user.empty() && new_user != "unknown" && 
            !isTimestampOrInvalidUsername(new_user)) {
            return new_user;
        }
        
        return "unknown";
    }
    
    // ИСПРАВЛЕНИЕ: Разрешаем пробелы в именах пользователей для случаев типа "invalid user testuser"
    // Но заменяем пробелы на подчеркивания для корректного JSON
    if (username.find(' ') != string::npos) {
        
        // Проверяем, не является ли это фразой типа "invalid user testuser"
        // Если да, то преобразуем пробелы в подчеркивания
        string cleaned = username;
        size_t pos = 0;
        while ((pos = cleaned.find(' ', pos)) != string::npos) {
            cleaned.replace(pos, 1, "_");
            pos += 1;
        }
        
        return cleaned;
    }
    
    // Проверяем на наличие других недопустимых символов
    for (char c : username) {
        if (!isalnum(c) && c != '_' && c != '-' && c != '.' && c != '@') {
            
            // Пробуем очистить
            string cleaned;
            for (char ch : username) {
                if (isalnum(ch) || ch == '_' || ch == '-' || ch == '.' || ch == '@') {
                    cleaned += ch;
                }
            }
            
            if (!cleaned.empty()) {
                return cleaned;
            }
            
            return "unknown";
        }
    }
    
    return username;  // Все ок
}

string EventProcessor::extractUser(const string& log_line) {
    // Упрощенная и исправленная версия:
    
    // 1. Ищем в формате: user=Ilyinykh (без кавычек)
    regex user_regex1("\\buser=([^\\s\"]+)");
    smatch match;
    
    if (regex_search(log_line, match, user_regex1) && match.size() > 1) {
        string user = match[1].str();
        if (!user.empty() && user != "unset" && user != "(unknown)" && 
            user != "-1" && !isTimestampOrInvalidUsername(user)) {
            return user;
        }
    }
    
    // 2. Ищем в формате: UID="Ilyinykh" (с кавычками)
    regex user_regex2("\\b(?:UID|AUID|FSUID)=\"([^\"]+)\"");
    if (regex_search(log_line, match, user_regex2) && match.size() > 1) {
        string user = match[1].str();
        if (!user.empty() && user != "unset" && user != "(unknown)" && 
            !isTimestampOrInvalidUsername(user)) {
            return user;
        }
    }
    
    // 3. Ищем числовой uid и преобразуем в имя
    regex uid_regex("\\b(?:uid|auid)=(\\d+)");
    if (regex_search(log_line, match, uid_regex) && match.size() > 1) {
        string uid_str = match[1].str();
        try {
            uid_t uid = stoi(uid_str);
            if (uid == 0) return "root";
            
            struct passwd* pw = getpwuid(uid);
            if (pw != nullptr && pw->pw_name != nullptr) {
                string username = pw->pw_name;
                if (!username.empty()) {
                    return username;
                }
            }
            // Если не нашли имя, возвращаем uid_<число>
            return "uid_" + uid_str;
        } catch (...) {
            // Продолжаем
        }
    }
    
    // 4. Ищем по паттернам SSH/sudo
    if (log_line.find("Accepted password for") != string::npos) {
        size_t pos = log_line.find("Accepted password for") + 22;
        size_t end = log_line.find(" ", pos);
        if (end == string::npos) end = log_line.length();
        string user = log_line.substr(pos, end - pos);
        if (!user.empty()) return user;
    }
    
    return "";  // Пустая строка вместо "unknown"
}

string EventProcessor::extractProcess(const string& log_line) {
    // 1. AUDITD формат: exe="/usr/bin/bash"
    regex auditd_exe_regex("\\bexe=\"([^\"]+)\"");
    smatch match;
    if (regex_search(log_line, match, auditd_exe_regex) && match.size() > 1) {
        string exe = match[1].str();
        
        size_t last_slash = exe.find_last_of('/');
        if (last_slash != string::npos) {
            string process = exe.substr(last_slash + 1);
            return process;
        }
        return exe;
    } 

    // 2. SYSLOG формат: sshd[1234]: ...
    regex syslog_process_regex("^(\\S+?)\\[\\d+\\]:");
    if (regex_search(log_line, match, syslog_process_regex) && match.size() > 1) {
        string process = match[1].str();
        return process;
    } 

    // 3. Из COMMAND= в auditd
    if (log_line.find("COMMAND=") != string::npos) {
        size_t start = log_line.find("COMMAND=") + 8;
        string rest = log_line.substr(start);

        // Убираем кавычки если есть
        if (!rest.empty() && rest[0] == '"') {
            size_t end_quote = rest.find('"', 1);
            if (end_quote != string::npos) {
                string command = rest.substr(1, end_quote - 1);
                
                // Берем только первую часть команды (программу)
                size_t space_pos = command.find(' ');
                if (space_pos != string::npos) {
                    command = command.substr(0, space_pos);
                }
                
                // Убираем путь если есть
                size_t slash_pos = command.find_last_of('/');
                if (slash_pos != string::npos) {
                    command = command.substr(slash_pos + 1);
                }
                
                return command;
            }
        } else {
            // Без кавычек
            size_t end = rest.find(' ');
            if (end == string::npos) end = rest.length();
            string command = rest.substr(0, end);
            
            size_t slash_pos = command.find_last_of('/');
            if (slash_pos != string::npos) {
                command = command.substr(slash_pos + 1);
            }
            
            return command;
        }
    }

    // 4. По типу события (контекстуальный поиск)
    if (log_line.find("sshd") != string::npos) {
        return "sshd";
    }
    if (log_line.find("sudo") != string::npos) {
        return "sudo";
    }
    if (log_line.find("login") != string::npos) {
        return "login";
    }
    if (log_line.find("bash") != string::npos || log_line.find(".bash_history") != string::npos) {
        return "bash";
    }
    if (log_line.find("firefox") != string::npos) {
        return "firefox";
    }

    // 5. Ищем слово перед первым пробелом в начале строки
    size_t first_space = log_line.find(' ');
    if (first_space != string::npos && first_space > 0 && first_space < 50) {
        string potential_process = log_line.substr(0, first_space);
        
        // Проверяем, что это похоже на имя процесса
        if (!potential_process.empty() &&
            potential_process.find('[') == string::npos &&
            potential_process.find(':') == string::npos &&
            !isTimestampOrInvalidUsername(potential_process) &&
            potential_process.find('.') == string::npos) { 
            return potential_process;
        } 
    }

    // 6. Ищем comm= в auditd
    regex auditd_comm_regex("\\bcomm=\"([^\"]+)\"");
    if (regex_search(log_line, match, auditd_comm_regex) && match.size() > 1) {
        string comm = match[1].str();
        return comm;
    }

    // 7. Ищем proctitle= в auditd
    if (log_line.find("proctitle=") != string::npos) {
        size_t start = log_line.find("proctitle=") + 10;
        size_t end = log_line.find(' ', start);
        if (end == string::npos) end = log_line.length();
        
        string proctitle = log_line.substr(start, end - start);
        
        // Берем первое слово из proctitle
        size_t space_pos = proctitle.find(' ');
        if (space_pos != string::npos) {
            proctitle = proctitle.substr(0, space_pos);
        }
        
        // Убираем кавычки если есть
        if (!proctitle.empty() && proctitle[0] == '"' && proctitle[proctitle.length()-1] == '"') {
            proctitle = proctitle.substr(1, proctitle.length() - 2);
        }
        return proctitle;
    }
    return "unknown";
}

string EventProcessor::extractCommand(const string& log_line) {

     // СНАЧАЛА ПРОВЕРЯЕМ SYSTEMD СОБЫТИЯ
    if (log_line.find("systemd[") != string::npos ||
        log_line.find("systemd-") != string::npos) {
        
        // Ищем паттерн: "service_name.service"
        regex service_regex(R"((\S+\.(?:service|mount|socket))\s*-)");
        smatch match;
        
        if (regex_search(log_line, match, service_regex) && match.size() > 1) {
            string service = match[1].str();
            return service;
        }
        
        // Или просто первое слово после двоеточия
        size_t colon_pos = log_line.find("]: ");
        if (colon_pos != string::npos) {
            string after_colon = log_line.substr(colon_pos + 3);
            // Берем первое слово (Stopped, Started и т.д.)
            size_t space_pos = after_colon.find(' ');
            if (space_pos != string::npos) {
                string command = after_colon.substr(0, space_pos);
                return command;
            }
        }
        
        return "systemd";
    }

    // AUDITD формат: cmd="something"
    regex auditd_cmd_regex("\\bcmd=\"([^\"]+)\"");
    smatch match;
    if (regex_search(log_line, match, auditd_cmd_regex) && match.size() > 1) {
        return match[1].str();
    }

    if (log_line.find("/.bash_history") != string::npos) {
        return log_line;
    }

    if (log_line.find("COMMAND=") != string::npos) {
        size_t start = log_line.find("COMMAND=") + 8;
        size_t end = log_line.find(" ", start);
        if (end == string::npos) end = log_line.length();
        return log_line.substr(start, end - start);
    }

    return "";
}

string EventProcessor::extractAuditId(const string& log_line) {
    // Ищем паттерн audit(1767253762.477:624)
    regex audit_id_regex(R"(audit\((\d+\.\d+:\d+)\))");
    smatch match;
    
    if (regex_search(log_line, match, audit_id_regex) && match.size() > 1) {
        return match[1].str();
    }
    
    return "";
}

void EventProcessor::cleanupOldCache() {
    auto items = audit_context_cache.items();
    // Можно добавить логику очистки по времени
    // Пока просто ограничим размер кеша
    if (items.size() > 1000) {
        // Удаляем первые 500 старых записей
        for (size_t i = 0; i < 500 && i < items.size(); i++) {
            audit_context_cache.remove(items[i].first);
        }
    }
}

string EventProcessor::extractAuditdField(const string& log_line, const string& field) {
    // Для поля "type" ищем "type=SOMETHING"
    if (field == "type") {
        // Ищем паттерн: type=LOGIN или type=AVC
        size_t pos = log_line.find("type=");
        if (pos != string::npos) {
            pos += 5; // длина "type="
            size_t end = log_line.find(' ', pos);
            if (end == string::npos) end = log_line.length();
            string type = log_line.substr(pos, end - pos);
            
            // Убираем лишние символы если есть
            size_t colon_pos = type.find(':');
            if (colon_pos != string::npos) {
                type = type.substr(0, colon_pos);
            }
            
            return type;
        }
        return "";
    }
    
    // Оригинальный код для других полей
    string pattern = "\\b" + field + "=([^\\s\"]+|\"[^\"]+\")";
    regex field_regex(pattern);
    smatch match;

    if (regex_search(log_line, match, field_regex) && match.size() > 1) {
        string value = match[1].str();
        
        // Удаляем кавычки если они есть
        if (value.length() >= 2) {
            if (value[0] == '"' && value[value.length()-1] == '"') {
                value = value.substr(1, value.length() - 2);
            }
            // Также удаляем одиночные кавычки
            if (value[0] == '\'' && value[value.length()-1] == '\'') {
                value = value.substr(1, value.length() - 2);
            }
        }
        
        // Обрабатываем escaped кавычки
        size_t pos = 0;
        while ((pos = value.find("\\\"", pos)) != string::npos) {
            value.replace(pos, 2, "\"");
            pos += 1;
        }
        
        return value;
    }

    return "";
}

string EventProcessor::normalizeTimestamp(const string& timestamp) {
    if (timestamp.empty()) {
        time_t now = time(nullptr);
        struct tm* gm_time = gmtime(&now);
        char buffer[100];
        strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", gm_time);
        return string(buffer);
    }

    // Уже правильный ISO формат с Z?
    if (timestamp.length() >= 20 && timestamp[4] == '-' && timestamp[7] == '-' &&
        timestamp[10] == 'T' && timestamp[13] == ':' && timestamp[16] == ':' &&
        timestamp[19] == 'Z') {
        return timestamp;
    }

    // ISO с часовым поясом? (2025-12-28T00:22:24.289115+07:00)
    if (timestamp.length() >= 25 && timestamp.find('+') != string::npos) {
        size_t plus_pos = timestamp.find('+');
        if (plus_pos != string::npos && plus_pos > 19) {
            // TODO: Здесь нужно правильно конвертировать часовой пояс
            // Пока просто обрезаем часовой пояс и добавляем Z
            string datetime_part = timestamp.substr(0, plus_pos);
            // Убираем миллисекунды если есть
            size_t dot_pos = datetime_part.find('.');
            if (dot_pos != string::npos) {
                datetime_part = datetime_part.substr(0, dot_pos);
            }
            return datetime_part + "Z";
        }
    }

    // ISO формат без Z и без часового пояса? (2025-12-28T10:30:00)
    if (timestamp.length() >= 19 && timestamp[4] == '-' && timestamp[7] == '-' &&
        timestamp[10] == 'T' && timestamp[13] == ':' && timestamp[16] == ':') {
        return timestamp + "Z";
    }

    // Epoch с точкой (1703831400.123)
    if (timestamp.find('.') != string::npos) {
        try {
            double epoch = stod(timestamp);
            time_t t = static_cast<time_t>(epoch);
            struct tm* gm_time = gmtime(&t);
            char buffer[100];
            strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", gm_time);
            return string(buffer);
        } catch (...) {
            // continue
        }
    }

    // Epoch целое
    if (!timestamp.empty() && isdigit(timestamp[0])) {
        try {
            time_t t = static_cast<time_t>(stoll(timestamp));
            struct tm* gm_time = gmtime(&t);
            char buffer[100];
            strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", gm_time);
            return string(buffer);
        } catch (...) {
            // continue
        }
    }

    // Старый syslog формат (Dec 28 10:27:09)
    struct tm tm_time = {};
    if (strptime(timestamp.c_str(), "%b %d %H:%M:%S", &tm_time)) {
        time_t now = time(nullptr);
        struct tm* current_tm = localtime(&now);

        tm_time.tm_year = current_tm->tm_year;
        tm_time.tm_mon = current_tm->tm_mon;
        tm_time.tm_isdst = -1;

        time_t event_time = mktime(&tm_time);

        // Если в будущем - значит прошлый год
        if (event_time > now) {
            tm_time.tm_year = current_tm->tm_year - 1;
            event_time = mktime(&tm_time);
        }

        struct tm* gm_time = gmtime(&event_time);
        char buffer[100];
        strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", gm_time);
        return string(buffer);
    }

    // Fallback: текущее время
    time_t now = time(nullptr);
    struct tm* gm_time = gmtime(&now);
    char buffer[100];
    strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", gm_time);
    return string(buffer);
}
