
pub(crate) mod SMC;
pub mod hash;
pub(crate) mod handler;
pub(crate) mod profile;
pub(crate) mod usage_determiner;
pub(crate) mod logger;

// System Metric Capsule - SMC


use crate::usage_determiner::UsageDeterminer;

fn main() {
    UsageDeterminer::new().run();
}

