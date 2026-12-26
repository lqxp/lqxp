-- Labels of the map carry their kind in their first bits since this
-- version. In an older map the entries sit under labels nobody asks for
-- any more: a revocation there would be ignored without a word. A map
-- only grows, so it cannot be converted: the server refuses to start.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM kt_entries) THEN
        RAISE EXCEPTION 'this key-transparency map was written before label kinds and its revocations would be ignored: start a new Vitrine log (explain/migrations.md)';
    END IF;
END
$$;
