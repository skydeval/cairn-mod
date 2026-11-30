-- `author_notification` is replaced by `inbox_notification`, written by the
-- moderation-event producer in its place. No released database holds its
-- rows; a development database loses its unread markers only.

DROP TABLE author_notification;
