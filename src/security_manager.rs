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

use libev::utils::concurrent::ScheduledThreadPoolExecutor;
use std::fmt;
use std::time::Duration;

/// Represents the settings of the [`SecurityHandler`](crate::handle::SecurityHandler) of every channel, created with
/// [`DefaultSecurityManagerBuilder`](crate::DefaultSecurityManagerBuilder).
#[derive(Clone)]
pub struct SecurityManager {
    pub(crate) handshake_timeout: Duration,
    pub(crate) upgrade_enabled: bool,
    pub(crate) secret_key: Option<Secret>,
    pub(crate) callback_pool: Option<ScheduledThreadPoolExecutor>,
}

#[derive(Clone, Debug)]
pub(crate) struct Secret {
    pub(crate) label: Vec<u8>,
    pub(crate) context: Option<Vec<u8>>,
    pub(crate) length: usize,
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

    /// The [`ScheduledThreadPoolExecutor`] that runs the steps of the handshake, or `None` if they run on the thread of
    /// the channel.
    pub fn callback_pool(&self) -> Option<&ScheduledThreadPoolExecutor> {
        self.callback_pool.as_ref()
    }
}

impl fmt::Debug for SecurityManager {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecurityManager")
            .field("handshake_timeout", &self.handshake_timeout)
            .field("upgrade_enabled", &self.upgrade_enabled)
            .field("secret_key", &self.secret_key)
            .field("callback_pool", &self.callback_pool.is_some())
            .finish()
    }
}
