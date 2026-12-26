CREATE DATABASE IF NOT EXISTS glyph;

CREATE TABLE IF NOT EXISTS glyph.events
(
    event_time DateTime64(3, 'UTC'),
    event_type LowCardinality(String),
    request_id String,
    host String,
    decision LowCardinality(String),
    payload String
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(event_time)
ORDER BY (event_time, event_type, request_id);

CREATE TABLE IF NOT EXISTS glyph.events_queue
(
    message String
)
ENGINE = Kafka
SETTINGS
    kafka_broker_list = 'glyph-glyph-kafka:9092',
    kafka_topic_list = 'glyph.events',
    kafka_group_name = 'glyph-clickhouse-events',
    kafka_format = 'JSONAsString',
    kafka_num_consumers = 1,
    kafka_handle_error_mode = 'stream';

CREATE MATERIALIZED VIEW IF NOT EXISTS glyph.events_consumer
TO glyph.events
AS SELECT
    coalesce(
        parseDateTime64BestEffortOrNull(nullIf(JSONExtractString(message, 'timestamp'), ''), 3, 'UTC'),
        if(
            JSONExtractFloat(message, 'timestamp') > 0,
            fromUnixTimestamp64Milli(toInt64(JSONExtractFloat(message, 'timestamp') * 1000), 'UTC'),
            NULL
        ),
        parseDateTime64BestEffortOrNull(nullIf(JSONExtractString(message, 'ingestedAt'), ''), 3, 'UTC'),
        now64(3, 'UTC')
    ) AS event_time,
    if(
        empty(JSONExtractString(message, 'type')),
        if(empty(JSONExtractString(message, 'action')), 'security_event', JSONExtractString(message, 'action')),
        JSONExtractString(message, 'type')
    ) AS event_type,
    JSONExtractString(message, 'request_id') AS request_id,
    JSONExtractString(message, 'host') AS host,
    JSONExtractString(message, 'decision') AS decision,
    message AS payload
FROM glyph.events_queue;
