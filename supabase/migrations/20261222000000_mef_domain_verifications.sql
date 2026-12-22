-- MEF §5: verificaciones de dominio por DNS TXT. Cero PII.
-- txt_token es el hash público que aparece en el TXT; la llave de acceso del solicitante nunca se guarda.
CREATE TABLE mef_domain_verifications (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  domain TEXT NOT NULL UNIQUE CHECK (domain = lower(domain) AND length(domain) <= 253),
  txt_token TEXT NOT NULL CHECK (txt_token ~ '^[0-9a-f]{64}$'),
  verified_at TIMESTAMPTZ,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ DEFAULT now()
);

-- Sin políticas: los roles públicos (anon, authenticated) no pueden leer ni escribir.
-- Solo accede el servidor con la llave de servicio.
ALTER TABLE mef_domain_verifications ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON mef_domain_verifications FROM anon, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON mef_domain_verifications TO service_role;
