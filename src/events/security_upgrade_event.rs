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

use libev::events::GenericEvent;

/// Requests the handler to start the handshake on a channel that began in plaintext.
///
/// Send it with [`send_event`](libev::entities::channel::middleman::BufferedChannel::send_event) once both sides
/// agreed to upgrade. Only a handler with
/// [`set_upgrade_enabled`](crate::DefaultSecurityManagerBuilder::set_upgrade_enabled) handles it, every message written
/// before it is sent in plaintext.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SecurityUpgradeEvent;

impl GenericEvent for SecurityUpgradeEvent {}
