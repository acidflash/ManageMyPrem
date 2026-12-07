-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- The GUI builder (decided 1 Dec 2026): a TASK is written in a form, stored here as an unsigned draft, and turned
-- into a signing request for mmp-sign: one file with the TASK draft and, when the box is ticked, the CATALOG draft
-- that lists it. The signed file comes back through the GUI and is imported with the checks of mmp-admin import.
-- Nothing in this table is trusted: a draft is the author's text, a request is what the server built from it, and
-- only signatures that verify at import make a task. kind CATALOG is a request that only adds an imported item to
-- the catalog (a task that was signed without the catalog).
--
-- state: draft (editable) -> requested (the request file is fixed; object_digest and catalog_digest are the only
-- objects its upload may import) -> imported, or back to draft; discarded hides a draft (the run-time account
-- can't delete here).
CREATE TABLE builder_drafts (
  draft_id        CHAR(36)     NOT NULL PRIMARY KEY,
  kind            VARCHAR(16)  NOT NULL,
  item_id         VARCHAR(64)  NOT NULL,
  version         VARCHAR(255) NOT NULL,
  name            VARCHAR(255) NOT NULL,
  payload         MEDIUMBLOB   NOT NULL,
  add_to_catalog  TINYINT(1)   NOT NULL DEFAULT 1,
  state           VARCHAR(16)  NOT NULL,
  request         MEDIUMBLOB   NULL,
  object_digest   CHAR(71)     NULL,
  catalog_digest  CHAR(71)     NULL,
  base_generation BIGINT       NULL,
  outcome         VARCHAR(255) NULL,
  created_by      VARCHAR(255) NOT NULL,
  created_at      DATETIME(6)  NOT NULL,
  updated_by      VARCHAR(255) NOT NULL,
  updated_at      DATETIME(6)  NOT NULL,
  KEY ix_builder_state (state, updated_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
