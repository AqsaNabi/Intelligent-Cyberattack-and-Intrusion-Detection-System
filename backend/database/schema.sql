
-- ==========================================
-- 1. USERS
-- ==========================================

CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY,

    full_name VARCHAR(150) NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,

    role VARCHAR(30) NOT NULL DEFAULT 'user'
        CHECK (role IN ('admin', 'analyst', 'user')),

    is_active BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);


-- ==========================================
-- 2. ANALYSIS SESSIONS
-- ==========================================

CREATE TABLE IF NOT EXISTS analysis_sessions (
    id BIGSERIAL PRIMARY KEY,

    user_id BIGINT NOT NULL
        REFERENCES users(id) ON DELETE CASCADE,

    dataset_name VARCHAR(255) NOT NULL,
    dataset_path TEXT,

    total_records BIGINT NOT NULL DEFAULT 0,
    normal_records BIGINT NOT NULL DEFAULT 0,
    suspicious_records BIGINT NOT NULL DEFAULT 0,

    status VARCHAR(30) NOT NULL DEFAULT 'pending'
        CHECK (
            status IN (
                'pending',
                'processing',
                'completed',
                'failed'
            )
        ),

    started_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
    completed_at TIMESTAMPTZ,

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);


-- ==========================================
-- 3. DETECTION RESULTS
-- ==========================================

CREATE TABLE IF NOT EXISTS detection_results (
    id BIGSERIAL PRIMARY KEY,

    session_id BIGINT NOT NULL
        REFERENCES analysis_sessions(id) ON DELETE CASCADE,

    source_row_number BIGINT,

    predicted_label VARCHAR(100) NOT NULL,

    confidence_score DOUBLE PRECISION
        CHECK (
            confidence_score IS NULL
            OR confidence_score BETWEEN 0 AND 1
        ),

    anomaly_score DOUBLE PRECISION,

    severity VARCHAR(20)
        CHECK (
            severity IS NULL
            OR severity IN ('low', 'medium', 'high', 'critical')
        ),

    record_features JSONB,

    detected_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);


-- ==========================================
-- 4. SECURITY ALERTS
-- ==========================================

CREATE TABLE IF NOT EXISTS security_alerts (
    id BIGSERIAL PRIMARY KEY,

    detection_result_id BIGINT NOT NULL
        REFERENCES detection_results(id) ON DELETE CASCADE,

    title VARCHAR(255) NOT NULL,
    description TEXT,

    attack_type VARCHAR(100),
    severity VARCHAR(20) NOT NULL
        CHECK (
            severity IN ('low', 'medium', 'high', 'critical')
        ),

    status VARCHAR(30) NOT NULL DEFAULT 'new'
        CHECK (
            status IN (
                'new',
                'acknowledged',
                'investigating',
                'resolved'
            )
        ),

    acknowledged_by BIGINT
        REFERENCES users(id) ON DELETE SET NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);


-- ==========================================
-- 5. INCIDENTS
-- ==========================================

CREATE TABLE IF NOT EXISTS incidents (
    id BIGSERIAL PRIMARY KEY,

    alert_id BIGINT NOT NULL
        REFERENCES security_alerts(id) ON DELETE CASCADE,

    assigned_to BIGINT
        REFERENCES users(id) ON DELETE SET NULL,

    incident_title VARCHAR(255) NOT NULL,
    investigation_notes TEXT,

    status VARCHAR(30) NOT NULL DEFAULT 'open'
        CHECK (
            status IN (
                'open',
                'investigating',
                'resolved',
                'closed'
            )
        ),

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    resolved_at TIMESTAMPTZ
);


-- ==========================================
-- 6. MODEL METRICS
-- ==========================================

CREATE TABLE IF NOT EXISTS model_metrics (
    id BIGSERIAL PRIMARY KEY,

    session_id BIGINT
        REFERENCES analysis_sessions(id) ON DELETE CASCADE,

    model_name VARCHAR(100) NOT NULL,

    accuracy DOUBLE PRECISION,
    precision_score DOUBLE PRECISION,
    recall_score DOUBLE PRECISION,
    f1_score DOUBLE PRECISION,

    false_positive_rate DOUBLE PRECISION,
    training_time_seconds DOUBLE PRECISION,
    prediction_time_seconds DOUBLE PRECISION,

    confusion_matrix JSONB,

    evaluated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);


-- ==========================================
-- INDEXES
-- ==========================================

CREATE INDEX IF NOT EXISTS idx_users_email
ON users(email);

CREATE INDEX IF NOT EXISTS idx_sessions_user
ON analysis_sessions(user_id);

CREATE INDEX IF NOT EXISTS idx_detection_session
ON detection_results(session_id);

CREATE INDEX IF NOT EXISTS idx_detection_label
ON detection_results(predicted_label);

CREATE INDEX IF NOT EXISTS idx_alert_status
ON security_alerts(status);

CREATE INDEX IF NOT EXISTS idx_alert_severity
ON security_alerts(severity);

CREATE INDEX IF NOT EXISTS idx_incident_status
ON incidents(status);

CREATE INDEX IF NOT EXISTS idx_model_session
ON model_metrics(session_id);
