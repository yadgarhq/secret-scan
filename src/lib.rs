//! yadgar-secret-scan: the shared synchronous secret scanner.
//!
//! One scanner for every yadgar module that must refuse text carrying a
//! secret before it stores or forwards that text (ADR-1672, ADR-1702).
//! This crate holds no behaviour yet; later stages add it.
