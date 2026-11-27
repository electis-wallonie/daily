-- Daily — schéma compact pour D1 (offre gratuite)
-- Une seule table de documents JSON. "rev" permet de ne renvoyer que ce qui a changé.
-- data NULL = document supprimé (pierre tombale), purgé au bout de 30 jours.
CREATE TABLE IF NOT EXISTS docs (
  col     TEXT    NOT NULL,
  id      TEXT    NOT NULL,
  data    TEXT,
  rev     INTEGER NOT NULL,
  updated INTEGER NOT NULL,   -- secondes Unix
  by      TEXT,
  PRIMARY KEY (col, id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS docs_rev ON docs (rev);
CREATE TABLE IF NOT EXISTS meta (
  k TEXT PRIMARY KEY,
  v INTEGER NOT NULL
) WITHOUT ROWID;
INSERT OR IGNORE INTO meta (k, v) VALUES ('rev', 0), ('pruned', 0);
