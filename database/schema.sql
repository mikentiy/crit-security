--
-- PostgreSQL database dump
--

\restrict bbpPSfL1PDa7ASFWPrtEeJPqsfAAB9PM4Jh8Nxd0FQjYEBXOSU8WCV0BGslgNpf

-- Dumped from database version 18.7 (Ubuntu 18.7-0ubuntu0.26.04.1)
-- Dumped by pg_dump version 18.7 (Ubuntu 18.7-0ubuntu0.26.04.1)

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET transaction_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

--
-- Name: pgcrypto; Type: EXTENSION; Schema: -; Owner: -
--

CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;


--
-- Name: EXTENSION pgcrypto; Type: COMMENT; Schema: -; Owner: -
--

COMMENT ON EXTENSION pgcrypto IS 'cryptographic functions';


SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- Name: alerts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.alerts (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    asset_id uuid,
    source character varying(50) NOT NULL,
    rule_code character varying(100) NOT NULL,
    severity character varying(20) NOT NULL,
    title character varying(255) NOT NULL,
    description text,
    details jsonb,
    status character varying(20) DEFAULT 'OPEN'::character varying,
    created_at timestamp with time zone DEFAULT now(),
    resolved_at timestamp with time zone
);


--
-- Name: asset_fstec_threats; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.asset_fstec_threats (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    asset_id uuid,
    bdu_id character varying(50) NOT NULL,
    cve_id character varying(100),
    software_name character varying(255) NOT NULL,
    software_version character varying(100),
    severity character varying(20) NOT NULL,
    title character varying(500) NOT NULL,
    description text,
    remediation text,
    detected_at timestamp with time zone DEFAULT now()
);


--
-- Name: asset_history_15d; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.asset_history_15d (
    id bigint NOT NULL,
    asset_id uuid,
    event_type character varying(50) NOT NULL,
    threat_level character varying(20),
    risk_score integer,
    summary text NOT NULL,
    recorded_at timestamp with time zone DEFAULT now()
);


--
-- Name: asset_history_15d_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.asset_history_15d_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: asset_history_15d_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.asset_history_15d_id_seq OWNED BY public.asset_history_15d.id;


--
-- Name: asset_vulnerabilities; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.asset_vulnerabilities (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    asset_id uuid,
    software_name character varying(255) NOT NULL,
    software_version character varying(100),
    cve_id character varying(100) NOT NULL,
    severity character varying(20) NOT NULL,
    summary text,
    fixed_version character varying(100),
    detected_at timestamp with time zone DEFAULT now()
);


--
-- Name: assets; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.assets (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    machine_id character varying(255) NOT NULL,
    hostname character varying(255) NOT NULL,
    os_type character varying(50) NOT NULL,
    os_version character varying(255),
    kernel_version character varying(255),
    uptime_seconds bigint DEFAULT 0,
    ip_addresses jsonb DEFAULT '[]'::jsonb,
    mac_addresses jsonb DEFAULT '[]'::jsonb,
    firewall_enabled boolean DEFAULT false,
    api_key_hash character varying(255) NOT NULL,
    status character varying(20) DEFAULT 'ONLINE'::character varying,
    last_seen timestamp with time zone DEFAULT now(),
    created_at timestamp with time zone DEFAULT now(),
    risk_score integer DEFAULT 0,
    threat_level character varying(20) DEFAULT 'SAFE'::character varying,
    ai_verdict text DEFAULT 'Отклонений не выявлено'::text
);


--
-- Name: auth_logs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.auth_logs (
    id bigint NOT NULL,
    asset_id uuid,
    username character varying(255) NOT NULL,
    source_ip character varying(100),
    logon_type character varying(50),
    status character varying(20) NOT NULL,
    ai_anomaly_score numeric(4,3),
    event_time timestamp with time zone NOT NULL
);


--
-- Name: auth_logs_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.auth_logs_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: auth_logs_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.auth_logs_id_seq OWNED BY public.auth_logs.id;


--
-- Name: fstec_bdu_catalog; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.fstec_bdu_catalog (
    bdu_id character varying(50) NOT NULL,
    cve_id character varying(100),
    title character varying(500) NOT NULL,
    software_keyword character varying(255) NOT NULL,
    max_vulnerable_version character varying(100),
    severity character varying(20) NOT NULL,
    description text,
    remediation text,
    updated_at timestamp with time zone DEFAULT now()
);


--
-- Name: installed_software; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.installed_software (
    id bigint NOT NULL,
    asset_id uuid,
    name character varying(255) NOT NULL,
    version character varying(100),
    publisher character varying(255),
    updated_at timestamp with time zone DEFAULT now()
);


--
-- Name: installed_software_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.installed_software_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: installed_software_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.installed_software_id_seq OWNED BY public.installed_software.id;


--
-- Name: network_state; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.network_state (
    asset_id uuid NOT NULL,
    open_ports jsonb DEFAULT '[]'::jsonb,
    active_connections jsonb DEFAULT '[]'::jsonb,
    updated_at timestamp with time zone DEFAULT now()
);


--
-- Name: users; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.users (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    username character varying(100) NOT NULL,
    password_hash character varying(255) NOT NULL,
    role character varying(50) DEFAULT 'ADMIN'::character varying,
    ui_preferences jsonb DEFAULT '{"theme": "dark", "compact_mode": false, "refresh_rate": 15}'::jsonb,
    created_at timestamp with time zone DEFAULT now()
);


--
-- Name: asset_history_15d id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.asset_history_15d ALTER COLUMN id SET DEFAULT nextval('public.asset_history_15d_id_seq'::regclass);


--
-- Name: auth_logs id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.auth_logs ALTER COLUMN id SET DEFAULT nextval('public.auth_logs_id_seq'::regclass);


--
-- Name: installed_software id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.installed_software ALTER COLUMN id SET DEFAULT nextval('public.installed_software_id_seq'::regclass);


--
-- Name: alerts alerts_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.alerts
    ADD CONSTRAINT alerts_pkey PRIMARY KEY (id);


--
-- Name: asset_fstec_threats asset_fstec_threats_asset_id_bdu_id_software_name_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.asset_fstec_threats
    ADD CONSTRAINT asset_fstec_threats_asset_id_bdu_id_software_name_key UNIQUE (asset_id, bdu_id, software_name);


--
-- Name: asset_fstec_threats asset_fstec_threats_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.asset_fstec_threats
    ADD CONSTRAINT asset_fstec_threats_pkey PRIMARY KEY (id);


--
-- Name: asset_history_15d asset_history_15d_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.asset_history_15d
    ADD CONSTRAINT asset_history_15d_pkey PRIMARY KEY (id);


--
-- Name: asset_vulnerabilities asset_vulnerabilities_asset_id_software_name_cve_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.asset_vulnerabilities
    ADD CONSTRAINT asset_vulnerabilities_asset_id_software_name_cve_id_key UNIQUE (asset_id, software_name, cve_id);


--
-- Name: asset_vulnerabilities asset_vulnerabilities_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.asset_vulnerabilities
    ADD CONSTRAINT asset_vulnerabilities_pkey PRIMARY KEY (id);


--
-- Name: assets assets_machine_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.assets
    ADD CONSTRAINT assets_machine_id_key UNIQUE (machine_id);


--
-- Name: assets assets_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.assets
    ADD CONSTRAINT assets_pkey PRIMARY KEY (id);


--
-- Name: auth_logs auth_logs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.auth_logs
    ADD CONSTRAINT auth_logs_pkey PRIMARY KEY (id);


--
-- Name: fstec_bdu_catalog fstec_bdu_catalog_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.fstec_bdu_catalog
    ADD CONSTRAINT fstec_bdu_catalog_pkey PRIMARY KEY (bdu_id);


--
-- Name: installed_software installed_software_asset_id_name_version_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.installed_software
    ADD CONSTRAINT installed_software_asset_id_name_version_key UNIQUE (asset_id, name, version);


--
-- Name: installed_software installed_software_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.installed_software
    ADD CONSTRAINT installed_software_pkey PRIMARY KEY (id);


--
-- Name: network_state network_state_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.network_state
    ADD CONSTRAINT network_state_pkey PRIMARY KEY (asset_id);


--
-- Name: users users_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_pkey PRIMARY KEY (id);


--
-- Name: users users_username_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_username_key UNIQUE (username);


--
-- Name: idx_alerts_status_severity; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_alerts_status_severity ON public.alerts USING btree (status, severity);


--
-- Name: idx_auth_logs_asset_time; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_auth_logs_asset_time ON public.auth_logs USING btree (asset_id, event_time DESC);


--
-- Name: idx_fstec_asset; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_fstec_asset ON public.asset_fstec_threats USING btree (asset_id);


--
-- Name: idx_history_asset_time; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_history_asset_time ON public.asset_history_15d USING btree (asset_id, recorded_at DESC);


--
-- Name: idx_vuln_asset; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_vuln_asset ON public.asset_vulnerabilities USING btree (asset_id);


--
-- Name: alerts alerts_asset_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.alerts
    ADD CONSTRAINT alerts_asset_id_fkey FOREIGN KEY (asset_id) REFERENCES public.assets(id) ON DELETE CASCADE;


--
-- Name: asset_fstec_threats asset_fstec_threats_asset_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.asset_fstec_threats
    ADD CONSTRAINT asset_fstec_threats_asset_id_fkey FOREIGN KEY (asset_id) REFERENCES public.assets(id) ON DELETE CASCADE;


--
-- Name: asset_history_15d asset_history_15d_asset_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.asset_history_15d
    ADD CONSTRAINT asset_history_15d_asset_id_fkey FOREIGN KEY (asset_id) REFERENCES public.assets(id) ON DELETE CASCADE;


--
-- Name: asset_vulnerabilities asset_vulnerabilities_asset_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.asset_vulnerabilities
    ADD CONSTRAINT asset_vulnerabilities_asset_id_fkey FOREIGN KEY (asset_id) REFERENCES public.assets(id) ON DELETE CASCADE;


--
-- Name: auth_logs auth_logs_asset_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.auth_logs
    ADD CONSTRAINT auth_logs_asset_id_fkey FOREIGN KEY (asset_id) REFERENCES public.assets(id) ON DELETE CASCADE;


--
-- Name: installed_software installed_software_asset_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.installed_software
    ADD CONSTRAINT installed_software_asset_id_fkey FOREIGN KEY (asset_id) REFERENCES public.assets(id) ON DELETE CASCADE;


--
-- Name: network_state network_state_asset_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.network_state
    ADD CONSTRAINT network_state_asset_id_fkey FOREIGN KEY (asset_id) REFERENCES public.assets(id) ON DELETE CASCADE;


--
-- PostgreSQL database dump complete
--

\unrestrict bbpPSfL1PDa7ASFWPrtEeJPqsfAAB9PM4Jh8Nxd0FQjYEBXOSU8WCV0BGslgNpf

