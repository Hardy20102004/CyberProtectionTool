-- AEGIS AI — TimescaleDB & PostgreSQL Initialization Script
-- Enable TimescaleDB and required extensions
CREATE EXTENSION IF NOT EXISTS timescaledb CASCADE;
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Ensure timezone is UTC for forensic accuracy
SET timezone = 'UTC';

-- Create default indexes or schemas if necessary
CREATE TABLE IF NOT EXISTS system_health_check (
    id SERIAL PRIMARY KEY,
    status VARCHAR(50) DEFAULT 'HEALTHY',
    checked_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO system_health_check (status) VALUES ('INITIALIZED');
