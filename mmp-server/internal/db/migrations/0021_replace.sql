-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- GUI builder step 3 (N385, decided 4 Dec 2026): a CATALOG that takes an active TASK version out replaces it.
-- Devices refuse an inactive task at start (E_TASK_UNKNOWN), so the server follows every such import up: the
-- schedules the builder request ticked move to the new version, the replaced version's jobs that haven't started are
-- cancelled (a signed CANCEL where a device holds them), moved schedules plan again at once, and schedules that
-- stay on the old version raise the alert schedule_task_inactive.
--
-- task_replacements: one row per (catalog generation, replaced task digest), written by the import in its own
-- transaction (any path: the builder, mmp-admin import, the admin API). state pending -> done when the follow-up ran
-- (package replace; the worker runs it too, so a path without the job key is covered). new_digest is the active
-- version of the same task_id in that catalog, NULL if the catalog has none.
CREATE TABLE task_replacements (
  generation     BIGINT       NOT NULL,
  old_digest     CHAR(71)     NOT NULL,
  new_digest     CHAR(71)     NULL,
  catalog_digest CHAR(71)     NOT NULL,
  task_id        VARCHAR(64)  NOT NULL,
  state          VARCHAR(16)  NOT NULL DEFAULT 'pending',
  summary        TEXT         NULL,
  created_at     DATETIME(6)  NOT NULL,
  applied_at     DATETIME(6)  NULL,
  PRIMARY KEY (generation, old_digest),
  KEY ix_task_replacements_state (state)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- The schedule choices of a builder request ("move to the new version when the catalog is imported"), made on the
-- summary page and kept with the request. Not in any signed object: JSON list of {schedule_id, name, from, move}.
ALTER TABLE builder_drafts ADD COLUMN schedule_moves TEXT NULL;
