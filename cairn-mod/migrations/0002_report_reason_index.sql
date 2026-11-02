-- The queue's reason filter: a status row carries no reason, so the
-- filter joins the subject's report events. Reason first, so a filter on a
-- rare reason reads only its reports.
CREATE INDEX moderation_event_report_reason_idx
    ON moderation_event (report_type, subject_did, subject_record_path)
    WHERE action = 'modEventReport';
