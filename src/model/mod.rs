//! Tipos de la API v1 (DA-07) y receta. Los valores serializados son los del glosario del
//! proyecto, que manda: cada enumeración coincide exactamente, en valores y en orden, con su tabla,
//! y un test del repositorio de desarrollo lo comprueba.

pub mod recipe;

use std::fmt;

/// Versión de la API que llevan todas las respuestas en `api_version`.
pub const API_VERSION: u32 = 1;

/// Sistema objetivo (03 B1 y D2, `target`). En la v1 siempre `live`; la raíz solo es otra en los
/// tests.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Target {
    pub kind: TargetKind,
    pub root: std::path::PathBuf,
}

/// Enumeración cerrada del glosario: cada variante con su valor serializado literal, `ALL` con
/// todas en el orden del glosario y `Display` con ese mismo valor.
macro_rules! closed_enum {
    ($(#[$meta:meta])* $name:ident { $($variant:ident = $wire:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
        pub enum $name {
            $(#[serde(rename = $wire)] $variant),+
        }

        impl $name {
            /// Todas las variantes, en el orden del glosario.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// Valor serializado (el del glosario).
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $wire),+
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

closed_enum! {
    /// Capacidad de una función en un contexto (glosario §4).
    Capability {
        Supported = "supported",
        ReadOnly = "read_only",
        Deferred = "deferred",
        Unsupported = "unsupported",
        Ambiguous = "ambiguous",
        Unavailable = "unavailable",
        Unknown = "unknown",
    }
}

closed_enum! {
    /// Estado de un plan, el cambio antes de ejecutarse (glosario §7).
    PlanStatus {
        Draft = "draft",
        Validated = "validated",
        Planned = "planned",
        NoChanges = "no_changes",
        Blocked = "blocked",
        Stale = "stale",
    }
}

closed_enum! {
    /// Estado de una transacción, la ejecución de un plan autorizado (glosario §7).
    TransactionState {
        Armed = "armed",
        Applying = "applying",
        Verifying = "verifying",
        AwaitingConfirmation = "awaiting_confirmation",
        Committed = "committed",
        Unverified = "unverified",
        Partial = "partial",
        RollingBack = "rolling_back",
        RolledBack = "rolled_back",
        Failed = "failed",
        Unknown = "unknown",
    }
}

closed_enum! {
    /// Clase de reversibilidad de un adaptador o de un cambio (glosario §8).
    Reversibility {
        Reversible = "reversible",
        Conditional = "conditional",
        Irreversible = "irreversible",
        Unsupported = "unsupported",
    }
}

closed_enum! {
    /// Código de error tipado (glosario §9).
    ErrorCode {
        UnsupportedSchemaVersion = "UNSUPPORTED_SCHEMA_VERSION",
        InvalidRecipe = "INVALID_RECIPE",
        AmbiguousBackend = "AMBIGUOUS_BACKEND",
        Unsupported = "UNSUPPORTED",
        MissingDependency = "MISSING_DEPENDENCY",
        PrivilegeRequired = "PRIVILEGE_REQUIRED",
        PlanStale = "PLAN_STALE",
        RollbackUnavailable = "ROLLBACK_UNAVAILABLE",
        VerifyFailed = "VERIFY_FAILED",
        DriftConflict = "DRIFT_CONFLICT",
        OfflineDeferred = "OFFLINE_DEFERRED",
        AptLocked = "APT_LOCKED",
        PartialApply = "PARTIAL_APPLY",
        TargetLocked = "TARGET_LOCKED",
        ApprovalRequired = "APPROVAL_REQUIRED",
    }
}

closed_enum! {
    /// Contexto de ejecución, `target.kind` (glosario §10). El primer arranque no tiene valor.
    TargetKind {
        Live = "live",
        Image = "image",
    }
}

closed_enum! {
    /// Nivel de riesgo de un plan, `risk.level` (glosario §13).
    RiskLevel {
        Low = "low",
        High = "high",
    }
}

closed_enum! {
    /// Motivo de riesgo, `risk.reasons` (glosario §13; los de red se añaden en P3, los de paquetes
    /// en P4-3 y el de servicios en P4-4).
    RiskReason {
        HostnameChangeAffectsServices = "hostname_change_affects_services",
        ActiveManagementInterfaceWillChange = "active_management_interface_will_change",
        DefaultRouteWillChange = "default_route_will_change",
        SystemDnsWillChange = "system_dns_will_change",
        PackagesWillBeRemoved = "packages_will_be_removed",
        AccessOrBootPackageWillChange = "access_or_boot_package_will_change",
        AccessServiceWillChange = "access_service_will_change",
    }
}

closed_enum! {
    /// Precondición de un plan, `preconditions` (glosario §13).
    Precondition {
        NoDrift = "no_drift",
        OwnerConfirmed = "owner_confirmed",
        DependenciesPresent = "dependencies_present",
        RollbackArmed = "rollback_armed",
    }
}

closed_enum! {
    /// Verificación de un plan, `verification` (glosario §13; las de red, D16 del plan de P3).
    Verification {
        HostnamePersisted = "hostname_persisted",
        HostnameEffective = "hostname_effective",
        HostnameResolvable = "hostname_resolvable",
        TimezonePersisted = "timezone_persisted",
        TimezoneEffective = "timezone_effective",
        LocalesGenerated = "locales_generated",
        DefaultLocalePersisted = "default_locale_persisted",
        ConfiguredAddress = "configured_address",
        ConfiguredRoutes = "configured_routes",
        ConfiguredDns = "configured_dns",
        ManagementConnection = "management_connection",
    }
}

closed_enum! {
    /// Completitud del inventario, `collection.status` (glosario §13).
    CollectionStatus {
        Complete = "complete",
        Partial = "partial",
    }
}

closed_enum! {
    /// Confianza en el gestor detectado, `owner.confidence` (glosario §13).
    OwnerConfidence {
        Confirmed = "confirmed",
        Inferred = "inferred",
    }
}

closed_enum! {
    /// Estado operativo de una interfaz de red, `link` (glosario §13): el `operstate` del kernel
    /// (`/sys/class/net/<if>/operstate`, RFC 2863), sin traducir y en el orden de `IF_OPER_*`.
    LinkState {
        Unknown = "unknown",
        NotPresent = "notpresent",
        Down = "down",
        LowerLayerDown = "lowerlayerdown",
        Testing = "testing",
        Dormant = "dormant",
        Up = "up",
    }
}

closed_enum! {
    /// Gestor de la configuración de una interfaz, `owner.backend` (glosario §13). `unknown` sin
    /// señales o con señales de varios gestores (plan de P3, §2.6).
    NetworkBackend {
        SystemdNetworkd = "systemd-networkd",
        NetworkManager = "NetworkManager",
        Ifupdown = "ifupdown",
        Netplan = "netplan",
        Unknown = "unknown",
    }
}

closed_enum! {
    /// Qué dice una señal de un gestor sobre una interfaz, `owner.evidence.kind` (glosario §13):
    /// `config`, que su configuración persistida la reclama; `runtime`, que la configura ahora.
    EvidenceKind {
        Config = "config",
        Runtime = "runtime",
    }
}
