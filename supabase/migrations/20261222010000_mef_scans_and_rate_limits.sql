-- MEF: caché de resultados (24 h) y límite de escaneos. Cero PII.

-- summary_json solo lleva conteos, semáforos y metadatos públicos (ver src/lib/mef/report.ts).
CREATE TABLE mef_scans (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  domain TEXT NOT NULL CHECK (domain = lower(domain) AND length(domain) <= 253),
  scan_mode TEXT NOT NULL CHECK (scan_mode IN ('public_passive', 'verified_full')),
  overall_risk TEXT NOT NULL CHECK (overall_risk IN ('low', 'medium', 'high', 'critical')),
  summary_json JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_mef_scans_domain_created ON mef_scans (domain, created_at DESC);
CREATE INDEX idx_mef_scans_created ON mef_scans (created_at);

-- key = acción + HMAC de la IP. La IP en claro nunca llega a la base.
CREATE TABLE mef_rate_limits (
  key TEXT PRIMARY KEY CHECK (key ~ '^[a-z]+:[0-9a-f]{64}$'),
  hits INTEGER NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_mef_rate_limits_expires ON mef_rate_limits (expires_at);

-- Cuenta un intento de forma atómica y dice si está permitido. La ventana empieza en el primer intento.
-- De paso borra lo caducado; SKIP LOCKED evita bloqueos entre peticiones simultáneas.
CREATE FUNCTION mef_consume_rate_limit(p_key TEXT, p_limit INTEGER, p_window_seconds INTEGER)
RETURNS TABLE (allowed BOOLEAN, retry_after INTEGER)
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = ''
AS $$
DECLARE
  v_hits INTEGER;
  v_expires TIMESTAMPTZ;
BEGIN
  INSERT INTO public.mef_rate_limits AS r (key, hits, expires_at)
  VALUES (p_key, 1, now() + make_interval(secs => p_window_seconds))
  ON CONFLICT (key) DO UPDATE SET
    hits = CASE WHEN r.expires_at <= now() THEN 1 ELSE least(r.hits + 1, p_limit + 1) END,
    expires_at = CASE WHEN r.expires_at <= now() THEN excluded.expires_at ELSE r.expires_at END
  RETURNING r.hits, r.expires_at INTO v_hits, v_expires;

  DELETE FROM public.mef_rate_limits WHERE key IN (
    SELECT l.key FROM public.mef_rate_limits l WHERE l.expires_at <= now() LIMIT 100 FOR UPDATE SKIP LOCKED
  );
  DELETE FROM public.mef_scans WHERE id IN (
    SELECT s.id FROM public.mef_scans s WHERE s.created_at <= now() - INTERVAL '24 hours' LIMIT 100 FOR UPDATE SKIP LOCKED
  );

  RETURN QUERY SELECT v_hits <= p_limit, greatest(1, ceil(extract(epoch FROM v_expires - now())))::INTEGER;
END;
$$;

-- Sin políticas: los roles públicos no pueden leer, escribir ni llamar a la función.
ALTER TABLE mef_scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE mef_rate_limits ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON mef_scans, mef_rate_limits FROM anon, authenticated;
REVOKE ALL ON FUNCTION mef_consume_rate_limit(TEXT, INTEGER, INTEGER) FROM PUBLIC, anon, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON mef_scans TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON mef_rate_limits TO service_role;
GRANT EXECUTE ON FUNCTION mef_consume_rate_limit(TEXT, INTEGER, INTEGER) TO service_role;
