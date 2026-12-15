CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 1. Пользователи (Администраторы)
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username VARCHAR(100) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(50) DEFAULT 'ADMIN',
    ui_preferences JSONB DEFAULT '{"theme": "dark", "refresh_rate": 15, "compact_mode": false}'::jsonb,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- 2. IT-активы
CREATE TABLE IF NOT EXISTS assets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    machine_id VARCHAR(255) UNIQUE NOT NULL,
    hostname VARCHAR(255) NOT NULL,
    os_type VARCHAR(50) NOT NULL,
    os_version VARCHAR(255),
    kernel_version VARCHAR(255),
    uptime_seconds BIGINT DEFAULT 0,
    ip_addresses JSONB DEFAULT '[]'::jsonb,
    mac_addresses JSONB DEFAULT '[]'::jsonb,
    firewall_enabled BOOLEAN DEFAULT FALSE,
    api_key_hash VARCHAR(255) NOT NULL,
    status VARCHAR(20) DEFAULT 'ONLINE',
    last_seen TIMESTAMPTZ DEFAULT NOW(),
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- 3. Журнал входов (за 15 дней)
CREATE TABLE IF NOT EXISTS auth_logs (
    id BIGSERIAL PRIMARY KEY,
    asset_id UUID REFERENCES assets(id) ON DELETE CASCADE,
    username VARCHAR(255) NOT NULL,
    source_ip VARCHAR(100),
    logon_type VARCHAR(50),
    status VARCHAR(20) NOT NULL,
    ai_anomaly_score NUMERIC(4,3),
    event_time TIMESTAMPTZ NOT NULL
);

-- 4. Установленное ПО
CREATE TABLE IF NOT EXISTS installed_software (
    id BIGSERIAL PRIMARY KEY,
    asset_id UUID REFERENCES assets(id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,
    version VARCHAR(100),
    publisher VARCHAR(255),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    UNIQUE(asset_id, name, version)
);

-- 5. Сетевая активность
CREATE TABLE IF NOT EXISTS network_state (
    asset_id UUID PRIMARY KEY REFERENCES assets(id) ON DELETE CASCADE,
    open_ports JSONB DEFAULT '[]'::jsonb,
    active_connections JSONB DEFAULT '[]'::jsonb,
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- 6. Инциденты безопасности
CREATE TABLE IF NOT EXISTS alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    asset_id UUID REFERENCES assets(id) ON DELETE CASCADE,
    source VARCHAR(50) NOT NULL,
    rule_code VARCHAR(100) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    title VARCHAR(255) NOT NULL,
    description TEXT,
    details JSONB,
    status VARCHAR(20) DEFAULT 'OPEN',
    created_at TIMESTAMPTZ DEFAULT NOW(),
    resolved_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_auth_logs_asset_time ON auth_logs(asset_id, event_time DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_status_severity ON alerts(status, severity);
