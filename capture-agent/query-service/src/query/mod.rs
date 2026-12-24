//! Serving queries (KAN-447 stage 3): the socket, the closed request set,
//! and the read-only execution behind it.

pub mod coverage;
pub mod exec;
pub mod handler;
pub mod limits;
pub mod pool;
pub mod request;
pub mod response;
pub mod server;
