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

use crate::SecurityManager;
use std::sync::Arc;
use std::time::Duration;

/// Used to create a new [`SecurityManager`] instance, which is shared by the
/// [`SecurityHandler`](crate::handle::SecurityHandler) of every channel.
///
/// ```
/// use libev_tls::DefaultSecurityManagerBuilder;
/// use std::time::Duration;
///
/// let manager = DefaultSecurityManagerBuilder::new()
///     .set_handshake_timeout(Duration::from_secs(5))
///     .build();
/// ```
#[derive(Clone, Debug)]
pub struct DefaultSecurityManagerBuilder {
    handshake_timeout: Duration,
    upgrade_enabled: bool,
}

impl Default for DefaultSecurityManagerBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl DefaultSecurityManagerBuilder {
    /// Creates a [`DefaultSecurityManagerBuilder`] with recommended default settings.
    ///
    /// Note that these defaults can potentially change in the future.
    pub fn new() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(10),
            upgrade_enabled: false,
        }
    }

    /// Sets the timeout of the handshake, after which the channel is closed. `0` disables it.
    ///
    /// Default: `10` seconds
    pub fn set_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Sets whether the channel starts in plaintext, until a next listener sends a
    /// [`SecurityUpgradeEvent`](crate::events::SecurityUpgradeEvent).
    ///
    /// Default: `false`
    pub fn set_upgrade_enabled(mut self, enable: bool) -> Self {
        self.upgrade_enabled = enable;
        self
    }

    /// Builds a new [`SecurityManager`] instance with the settings of this builder.
    pub fn build(&self) -> Arc<SecurityManager> {
        Arc::new(SecurityManager {
            handshake_timeout: self.handshake_timeout,
            upgrade_enabled: self.upgrade_enabled,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build() {
        let manager = DefaultSecurityManagerBuilder::new().build();
        assert_eq!(manager.handshake_timeout(), Duration::from_secs(10));
        assert!(!manager.is_upgrade_enabled());

        let manager = DefaultSecurityManagerBuilder::new()
            .set_handshake_timeout(Duration::ZERO)
            .set_upgrade_enabled(true)
            .build();
        assert_eq!(manager.handshake_timeout(), Duration::ZERO);
        assert!(manager.is_upgrade_enabled());
    }
}
