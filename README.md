# Crit — Система контроля безопасности ИТ-активов, ИИ-аналитики и мониторинга угроз БДУ ФСТЭК РФ

## Архитектура
- **Backend (`backend/`)**: Python 3.12 + FastAPI + SQLAlchemy (Async) + PostgreSQL 18.
- **Аналитический ИИ-контур**: Поведенческий анализ входов (Isolation Forest), корреляция рисков, интегральный индекс опасности (0-100), синхронизация с БДУ ФСТЭК РФ (автоматически раз в 24 часа и по запросу), 15-дневная история изменений.
- **Агент (`agent/`)**: Кроссплатформенный агент на Go (Windows Service / Linux systemd) на нативном Win32 API (без вызова powershell.exe/netsh.exe) с асимметричным расписанием опроса (61 сек / 61 мин / 610 мин).
- **Frontend (`frontend/`)**: Веб-панель администратора с отчётами для SOC и руководства (PDF / CSV).

## Быстрое развертывание на новом ПК

### 1. База данных PostgreSQL 18
```bash
sudo -u postgres psql -c "CREATE USER crit_user WITH PASSWORD 'crit_pass_2026';"
sudo -u postgres psql -c "CREATE DATABASE crit_db OWNER crit_user;"
PGPASSWORD=crit_pass_2026 psql -h 127.0.0.1 -p 5435 -U crit_user -d crit_db -f database/schema.sql
```

### 2. Запуск сервера (Backend + Web UI)
```bash
cd backend
python3 -m venv venv
source venv/bin/activate
pip install fastapi uvicorn sqlalchemy asyncpg pydantic-settings python-jose passlib bcrypt python-multipart scikit-learn numpy httpx
uvicorn app.main:app --host 0.0.0.0 --port 8000
```
*Веб-интерфейс доступен по адресу `http://localhost:8000` (логин/пароль по умолчанию: `admin` / `admin123`).*

### 3. Сборка и установка агента как системной службы
```bash
cd agent
go mod tidy
GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o crit-agent-windows.exe ./cmd
GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o crit-agent-linux ./cmd
```
* **Windows (от имени Администратора):** `crit-agent-windows.exe install -server http://<IP_СЕРВЕРА>:8000 -token crit-secret-enroll-2026`
* **Linux (root):** `sudo ./crit-agent-linux install -server http://<IP_СЕРВЕРА>:8000 -token crit-secret-enroll-2026`
