//! Core forge domain types and logic.

#![no_std]

extern crate alloc;

pub mod account;
pub mod action;
pub mod auth;
pub mod authority_switch;
pub mod batch_rehearsal;
pub mod budget;
pub mod check_class;
pub mod ci_evidence;
pub mod claim;
pub mod codeowners;
pub mod culprit;
pub mod derived;
pub mod diff;
pub mod failure_class;
pub mod fork_maintenance;
pub mod git_http;
pub mod git_ssh;
pub mod hosted_repo;
pub mod incident;
pub mod landing_order;
pub mod mirror;
pub mod next_step;
pub mod packet;
pub mod push;
pub mod queue_control;
pub mod refresh;
pub mod rehearsal;
pub mod repo_import;
pub mod report;
pub mod reproduce;
pub mod result_applicability;
pub mod review;
pub mod routing;
pub mod runner;
pub mod runner_report;
pub mod sim;
pub mod trunk;
pub mod vcs;
pub mod why;
pub mod write_policy;

#[cfg(test)]
#[path = "../../../fixtures/adversarial/corpus.rs"]
#[allow(dead_code)]
pub(crate) mod adversarial_corpus;
