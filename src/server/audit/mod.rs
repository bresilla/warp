//! Warp audit logging: OCSF events, HMAC hash chain, SQLite sink.

pub mod chain;
pub mod class;
pub mod config;
pub mod emitter;
pub mod event;
pub mod postgres;
pub mod sink;
pub mod stream;
pub mod verify;
pub mod worker;

pub use chain::{CURRENT_SCHEMA_VERSION, GENESIS_HASH, canonical_v1, compute_entry_hash};
pub use class::*;
pub use config::AuditConfig;
pub use emitter::{AuditEmitter, start_worker};
pub use event::{Actor, AuditEvent, AuditIngestEvent, AuditIngestRequest, Diff, Target};
pub use postgres::PostgresPgSink;
pub use sink::AuditSink;
pub use stream::{AuditStream, S3AuditArchiveStream, WebhookStream};
pub use verify::{VerifyReport, verify_org_chain};
