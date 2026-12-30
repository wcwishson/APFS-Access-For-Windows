//! Which write profile applies.

use crate::models::{
    MountAccessMode, NativeWriteEngineState, NativeWriteReadiness,
};
use crate::net::{eq_ignore_case, trim};
use crate::options::ServiceHostOptions;

pub fn resolve_engine_state(
    options: &ServiceHostOptions,
    access_mode: MountAccessMode,
    write_backend: &str,
    readiness: NativeWriteReadiness,
    recovery_active: bool,
) -> NativeWriteEngineState {
    if access_mode != MountAccessMode::ReadWrite || !eq_ignore_case(write_backend, "Native") {
        return NativeWriteEngineState::Scaffold;
    }
    if recovery_active || matches!(readiness, NativeWriteReadiness::Degraded | NativeWriteReadiness::RecoveryMode) {
        return NativeWriteEngineState::Transactional;
    }
    let policy = trim(&options.native_write_promotion_policy);
    if eq_ignore_case(policy, "Production") {
        return NativeWriteEngineState::Transactional;
    }
    if eq_ignore_case(policy, "Stable") {
        return NativeWriteEngineState::Stable;
    }
    if eq_ignore_case(policy, "PilotHardware") {
        return NativeWriteEngineState::HardwareValidated;
    }
    match readiness {
        NativeWriteReadiness::CommitReady | NativeWriteReadiness::MutationReady => NativeWriteEngineState::Transactional,
        _ => NativeWriteEngineState::Scaffold,
    }
}
