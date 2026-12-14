//! ai-preflight: will AI work on this customer's network?
//!
//! Everything here uses the Rust standard library only, so the program builds
//! into one file that the customer's IT can run without installing anything.

pub mod checks;
pub mod cli;
pub mod dns;
pub mod issuers;
pub mod net;
pub mod proxy;
pub mod report;
pub mod target;
pub mod time;
pub mod tls;
pub mod url;
pub mod x509;
