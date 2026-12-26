-- Reports to the server's admins, each sealed for every admin device that
-- reads them (qxp_core::report). The older table `reports` held them in the
-- clear; nothing writes it any more and its rows end with their retention.

-- Admin devices that read reports: the hash of the admin key and the key
-- reports are sealed for. The order is the one they were added in.
CREATE TABLE report_readers (
    admin BYTEA     PRIMARY KEY CHECK (length(admin) = 32),
    key   BYTEA     NOT NULL CHECK (length(key) = 1216),
    place BIGSERIAL NOT NULL UNIQUE
);

-- No account, address, kind or hour: only the UTC day, for the retention.
CREATE TABLE sealed_reports (
    id     BIGSERIAL PRIMARY KEY,
    day    INTEGER   NOT NULL,
    -- Digest of the request: the same report sent again is not a second one.
    digest BYTEA     NOT NULL UNIQUE CHECK (length(digest) = 32),
    -- Hash of the readers it was sealed for, needed to open it.
    list   BYTEA     NOT NULL CHECK (length(list) = 32)
);
CREATE INDEX sealed_reports_day ON sealed_reports (day);

-- One copy for each reader, gone with the reader or the report.
CREATE TABLE report_parts (
    report BIGINT  NOT NULL REFERENCES sealed_reports (id) ON DELETE CASCADE,
    admin  BYTEA   NOT NULL REFERENCES report_readers (admin) ON DELETE CASCADE,
    part   BYTEA   NOT NULL CHECK (length(part) = 5232),
    -- Marked by this reader, for itself.
    done   BOOLEAN NOT NULL DEFAULT false,
    PRIMARY KEY (admin, report)
);
CREATE INDEX report_parts_report ON report_parts (report);
