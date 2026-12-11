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

use std::time::Duration;

/// Settings of the [`SecurityHandler`](crate::handle::SecurityHandler) of every channel, created with
/// [`DefaultSecurityManagerBuilder`](crate::DefaultSecurityManagerBuilder).
#[derive(Clone, Debug)]
pub struct SecurityManager {
    pub(crate) handshake_timeout: Duration,
    pub(crate) upgrade_enabled: bool,
    pub(crate) secret_key: Option<(Vec<u8>, Option<Vec<u8>>, usize)>,
}

impl SecurityManager {
    /// This value is the timeout of the handshake, after which the channel is closed. `0` disables it.
    pub fn handshake_timeout(&self) -> Duration {
        self.handshake_timeout
    }

    /// Whether the channel starts in plaintext, until a next listener sends a
    /// [`SecurityUpgradeEvent`](crate::events::SecurityUpgradeEvent).
    pub fn is_upgrade_enabled(&self) -> bool {
        self.upgrade_enabled
    }
}
