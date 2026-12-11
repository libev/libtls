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
use crate::security_manager::Secret;
use libev::utils::concurrent::ScheduledThreadPoolExecutor;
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
    manager: SecurityManager,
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
            manager: SecurityManager {
                handshake_timeout: Duration::from_secs(10),
                upgrade_enabled: false,
                secret_key: None,
                callback_pool: None,
            },
        }
    }

    /// Sets the timeout of the handshake, after which the channel is closed. `0` disables it.
    ///
    /// Default: `10` seconds
    pub fn set_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.manager.handshake_timeout = timeout;
        self
    }

    /// Sets whether the channel starts in plaintext, until a next listener sends a
    /// [`SecurityUpgradeEvent`](crate::events::SecurityUpgradeEvent).
    ///
    /// Default: `false`
    pub fn set_upgrade_enabled(mut self, enable: bool) -> Self {
        self.manager.upgrade_enabled = enable;
        self
    }

    /// Sets the label, context and length of the secret key exported from the session after the handshake
    /// ([RFC 5705](https://www.rfc-editor.org/rfc/rfc5705)), which the next listeners get with
    /// [`SecurityReadyEvent::secret_key`](crate::events::SecurityReadyEvent::secret_key). For example the label
    /// `EXPORTER-Channel-Binding`, no context and the length `32` for channel binding
    /// ([RFC 9266](https://www.rfc-editor.org/rfc/rfc9266)).
    ///
    /// Default: no secret key
    pub fn set_secret_key(
        mut self,
        label: Vec<u8>,
        context: Option<Vec<u8>>,
        length: usize,
    ) -> Self {
        self.manager.secret_key = Some(Secret {
            label,
            context,
            length,
        });
        self
    }

    /// Sets the [`ScheduledThreadPoolExecutor`] that runs the steps of the handshake which might block, like signing
    /// with a key kept in a hardware security module or a key management service. Use a separate pool, not the
    /// [`worker_pool`](libev::SocketManager::worker_pool), so the channels of the event loop are not blocked meanwhile.
    ///
    /// With a key in memory this only makes the handshake slower.
    ///
    /// Default: `None`, the handshake runs on the thread of the channel
    pub fn set_callback_pool(mut self, pool: ScheduledThreadPoolExecutor) -> Self {
        self.manager.callback_pool = Some(pool);
        self
    }

    /// Builds a new [`SecurityManager`] instance with the settings of this builder.
    pub fn build(&self) -> Arc<SecurityManager> {
        Arc::new(self.manager.clone())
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
        assert!(manager.callback_pool().is_none());

        let manager = DefaultSecurityManagerBuilder::new()
            .set_handshake_timeout(Duration::ZERO)
            .set_upgrade_enabled(true)
            .build();
        assert_eq!(manager.handshake_timeout(), Duration::ZERO);
        assert!(manager.is_upgrade_enabled());
    }
}
