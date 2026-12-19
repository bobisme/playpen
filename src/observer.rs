//! The observer of `--profile observed-native` (docs/sandbox-plan.md 8,
//! 14.17).

pub mod admission;
pub mod collect;
pub mod coverage;
pub mod evaluate;
pub mod guard;
pub mod install;
pub mod journal;
pub mod judge;
pub mod load;
pub mod mappings;
pub mod origin;
pub mod policy;
pub mod registry;
pub mod respond;
pub mod service;

#[cfg(test)]
mod judge_differential_tests;
