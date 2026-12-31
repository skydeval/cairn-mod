-- Reports a scheduled takedown closes when it is made (`reportAction` on
-- `scheduleAction`). Both columns are null on every row from before.
--
-- scheduled_action.report_event_id: the scheduling event, when the schedule
--             was asked to close reports. No foreign key, like
--             execution_event_id.
-- report.closing_schedule_id: the schedule that made the report's current
--             closure. It stays once the schedule has run; every other
--             change of status clears it. No foreign key: a schedule goes
--             only with its labeler, whose reports go first.
SET LOCAL lock_timeout = '5s';

ALTER TABLE scheduled_action ADD COLUMN report_event_id bigint;
ALTER TABLE report ADD COLUMN closing_schedule_id bigint;
CREATE INDEX report_closing_schedule_idx
    ON report (closing_schedule_id, id)
    WHERE closing_schedule_id IS NOT NULL;
