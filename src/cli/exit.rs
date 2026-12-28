//! Exit codes de la CLI (glosario DA-10). El uso incorrecto de la orden sale con 2, el valor de
//! clap, antes de empezar ninguna operación; no es uno de estos resultados. No se usan 1, 101
//! (panic), 126, 127 ni 128+n.

use crate::model::ErrorCode;

/// Los siete resultados que distingue la salida estructurada (DA-10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Committed,
    NoChanges,
    ValidationFailed,
    Blocked,
    AwaitingConfirmation,
    Failed,
    InterventionRequired,
}

impl Outcome {
    pub const fn exit_code(self) -> u8 {
        match self {
            Outcome::Committed | Outcome::NoChanges => 0,
            Outcome::ValidationFailed => 3,
            Outcome::Blocked => 4,
            Outcome::AwaitingConfirmation => 5,
            Outcome::Failed => 6,
            Outcome::InterventionRequired => 7,
        }
    }

    /// Resultado de un error que detuvo la operación antes de cambiar el sistema objetivo: los
    /// códigos de receta son validación fallida y cualquier otra causa, con código o sin él, es
    /// bloqueo previo. Las consultas (`validate`, `inventory`, `status`) no cambian nada, así que
    /// todos sus errores son de este tipo. Un fallo después de empezar a aplicar se clasifica por
    /// el estado de la transacción, no por el código (DA-10).
    pub fn before_change(code: Option<ErrorCode>) -> Self {
        match code {
            Some(ErrorCode::InvalidRecipe | ErrorCode::UnsupportedSchemaVersion) => {
                Outcome::ValidationFailed
            }
            _ => Outcome::Blocked,
        }
    }
}
