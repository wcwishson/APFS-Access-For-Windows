//! APFS Access control-pipe protocol.
//!
//! - [`messages`], [`constants`], [`volume_management`]: the wire records and stable strings.
//! - [`codec`]: `PipeEnvelope` and `PipeMessageCodec` (frame JSON, every validation rule and
//!   diagnostic of the 1.0.7 codec, schema 1 and 2).
//! - [`fingerprint`][]: `ApfsOperationFingerprint`.
//! - [`selected_target`], [`projection`]: `SelectedControlTarget`, `MountedStatusProjection`.
//! - [`peer`]: `PipePeer` newline-delimited framing over any blocking byte stream.
//! - [`auth`]: `NamedPipeEndpointAuthentication` (pure policy plus the Windows identity source).
//! - [`pipe`]: `NamedPipeMessageServer` / `NamedPipeMessageClient` over synchronous Win32 pipes.
//! - [`credential_transport`]: the pipe for the passwords of an image (APC1 frames).
//! - [`clients`]: the client `AgentControlClient`.
//! - [`proofs`]: `ContainerFixProof`, `ContainerVerificationProof`.
//!
//! Product cuts: Fusion (FusionControlEndpoint, Fusion messages and `RegisteredFusion` targets)
//! and the System+Data group browse are not ported; the non-Fusion wire shape is kept exactly.

pub mod app;
pub mod cancel;
pub mod codec;
pub mod constants;
pub mod de;
pub mod drives;
pub mod fingerprint;
pub mod messages;
pub mod net_enum;
pub mod node;
pub mod peer;
pub mod projection;
pub mod selected_target;
pub mod text;

pub mod auth;
pub mod clients;
pub mod credential_transport;
pub mod pipe;
mod win;
#[cfg(any(test, feature = "test-support"))]
pub mod for_tests;

pub use apfs_model::error::{Error, Result};
pub use codec::PipeEnvelope;
