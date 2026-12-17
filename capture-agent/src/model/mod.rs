//! KAN-210: the shared observability data model. The living reference
//! is `docs/data-model.md`; `lib/model.ts` mirrors these types.

pub mod evidence;
pub mod provenance;
pub mod retention;
pub mod subject;

pub use evidence::{EvidenceKind, EvidenceRef};
pub use provenance::Completeness;
pub use retention::RetentionClass;
pub use subject::Subject;
