-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- An optional free-text label on a job or batch (decided 29 Nov 2026). It is display text of the server
-- only: it is in no signed object, no device and no approver's key ever sees it, and mmp-approve doesn't show it.
-- The GUI lists a job by its label when it has one, else by task and device (or the rollout or schedule name), and
-- marks a label as unsigned wherever it stands next to verified content.
ALTER TABLE jobs ADD COLUMN label VARCHAR(120) NULL;
ALTER TABLE batches ADD COLUMN label VARCHAR(120) NULL;
