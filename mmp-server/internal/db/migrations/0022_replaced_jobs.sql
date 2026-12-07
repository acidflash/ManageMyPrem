-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- N389 (lab test 5 Dec 2026): the jobs the follow-up of a replaced task version cancelled (package replace). A
-- schedule's occurrence whose jobs were all cancelled this way, also while their devices haven't confirmed the
-- CANCEL yet (cancel_pending), is planned again with the schedule's current version; a job cancelled for any other
-- reason still ends its occurrence.
CREATE TABLE task_replacement_jobs (
  job_id      CHAR(36)    NOT NULL PRIMARY KEY,
  generation  BIGINT      NOT NULL,
  old_digest  CHAR(71)    NOT NULL,
  created_at  DATETIME(6) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
