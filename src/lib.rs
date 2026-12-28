//! DebTune: configuración de sistemas Debian desde una TUI y una CLI.
//!
//! Capas (02 §3.1): `cli` y `ui` (la TUI) solo llaman a `app`, la API de casos de uso con
//! peticiones y respuestas tipadas (DA-07); `app` usa `model` e `inventory`, los detectores de
//! solo lectura. Las escrituras de P2 se construyen sobre `fsops` (la única vía de escritura),
//! `state` (DA-03) y `lock` (DA-06); ninguna orden de este build las usa todavía.

pub mod adapters;
pub mod app;
pub mod cli;
pub mod executor;
pub mod fsops;
pub mod inventory;
pub mod lock;
pub mod model;
pub mod planner;
pub mod procfs;
pub mod state;
pub mod ui;
