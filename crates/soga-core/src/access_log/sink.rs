use std::future::Future;
use std::pin::Pin;

use super::AccessLogRecord;

pub type SinkBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Asynchronous non-blocking access log sink backend (`local` rotating file or `clickhouse` batcher).
pub trait AccessLogSink: Send + Sync {
    fn mode_name(&self) -> &'static str;

    /// Non-blocking enqueue from the proxy connection hot path.
    fn enqueue(&self, record: AccessLogRecord);

    /// Flushes all currently queued records to disk or remote storage.
    fn flush<'a>(&'a self) -> SinkBoxFuture<'a, ()>;

    /// Flushes remaining buffered records and terminates background worker tasks.
    fn shutdown<'a>(&'a self) -> SinkBoxFuture<'a, ()>;
}
