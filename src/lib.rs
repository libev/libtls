/*
 * Copyright 2026 Ada Morgan, John Regan and the libev-tls contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

//! A series of tools for libev to assist in SSL & TLS layer.
//!
//! Use [`SecurityHandler`] to encrypt the channels of a libev [`SocketManager`](libev::SocketManager) with TLS 1.2
//! or 1.3, on the client or the server side. The handler drives a [`ClientConnection`](rustls::ClientConnection) or a
//! [`ServerConnection`](rustls::ServerConnection) built with rustls, one for every channel. On the client side
//! [`ConfigVerifierExt`](rustls_platform_verifier::ConfigVerifierExt) verifies the server with the roots of the
//! operating system:
//!
//! ```no_run
//! use libev::DefaultSocketManagerBuilder;
//! use libev_tls::DefaultSecurityManagerBuilder;
//! use libev_tls::handle::SecurityHandler;
//! use libev_tls::rustls_platform_verifier::ConfigVerifierExt;
//! use rustls::pki_types::ServerName;
//! use rustls::{ClientConfig, ClientConnection};
//! use std::sync::Arc;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let config = Arc::new(ClientConfig::with_platform_verifier()?);
//! let security = DefaultSecurityManagerBuilder::new().build();
//! let manager = DefaultSocketManagerBuilder::new()
//!     .add_event_listener_provider(move || {
//!         let host = ServerName::try_from("example.com").unwrap();
//!         let engine = ClientConnection::new(Arc::clone(&config), host).unwrap();
//!         SecurityHandler::new(engine, Arc::clone(&security))
//!     })
//!     .build()?;
//! manager.connect("example.com:443")?;
//! # Ok(())
//! # }
//! ```
//!
//! # Features
//!
//! * `brotli` - Compresses the certificates with brotli ([RFC 8879](https://www.rfc-editor.org/rfc/rfc8879))
//! * `zlib` - Compresses the certificates with zlib ([RFC 8879](https://www.rfc-editor.org/rfc/rfc8879))
//!
//! Both sides of the session need the same algorithm, otherwise the certificates are sent uncompressed.
//!
//! [`SecurityHandler`]: handle::SecurityHandler

/// The events that the handler fires to the next listeners of the channel.
pub mod events;
/// The handler that encrypts a channel.
pub mod handle;
/// The keys of the session tickets shared between servers.
pub mod utils;

mod default_security_manager_builder;
pub use default_security_manager_builder::DefaultSecurityManagerBuilder;
mod security_manager;
pub use security_manager::SecurityManager;

pub use rustls_platform_verifier;
