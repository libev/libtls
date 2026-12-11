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

use std::fmt;

use aws_lc_rs::cipher::{
    AES_256, AES_CBC_IV_LEN, DecryptionContext, PaddedBlockDecryptingKey, PaddedBlockEncryptingKey,
    UnboundCipherKey,
};
use aws_lc_rs::hmac;
use aws_lc_rs::iv::FixedLength;

/// A key of the session tickets, as described in RFC 5077.
///
/// The tickets are encrypted with AES-256-CBC and authenticated with HMAC-SHA256. The 80 bytes of the name, the sign
/// key and the cipher key use the same layout as the ticket key files of OpenSSL.
///
/// Every server that shares the key can resume the sessions of the others, see
/// [`SecuritySessionFactory`](crate::utils::SecuritySessionFactory).
#[derive(Clone)]
pub struct TicketSecret {
    pub(crate) name: [u8; 16],
    sign: hmac::Key,
    cipher: [u8; 32],
}

impl TicketSecret {
    /// Creates a new key with the specified name, sign key and cipher key.
    ///
    /// The name identifies the key inside a ticket, so every key needs a different name.
    pub fn new(name: [u8; 16], sign: [u8; 32], cipher: [u8; 32]) -> Self {
        Self {
            name,
            sign: hmac::Key::new(hmac::HMAC_SHA256, &sign),
            cipher,
        }
    }

    pub(crate) fn encrypt(&self, message: &[u8]) -> Option<Vec<u8>> {
        let key = UnboundCipherKey::new(&AES_256, &self.cipher).ok()?;
        let key = PaddedBlockEncryptingKey::cbc_pkcs7(key).ok()?;
        let mut state = message.to_vec();
        let context = key.encrypt(&mut state).ok()?;
        let iv: &[u8] = (&context).try_into().ok()?;
        let tag = hmac::sign(&self.sign, &self.sign_data(iv, &state)?);
        let mut ticket =
            Vec::with_capacity(self.name.len() + iv.len() + state.len() + tag.as_ref().len());
        ticket.extend_from_slice(&self.name);
        ticket.extend_from_slice(iv);
        ticket.extend_from_slice(&state);
        ticket.extend_from_slice(tag.as_ref());
        Some(ticket)
    }

    pub(crate) fn decrypt(&self, ticket: &[u8]) -> Option<Vec<u8>> {
        let ticket = ticket.strip_prefix(&self.name)?;
        let (iv, ticket) = ticket.split_at_checked(AES_CBC_IV_LEN)?;
        let tag_len = self.sign.algorithm().digest_algorithm().output_len();
        let (state, tag) = ticket.split_at_checked(ticket.len().checked_sub(tag_len)?)?;
        hmac::verify(&self.sign, &self.sign_data(iv, state)?, tag).ok()?;
        let key = UnboundCipherKey::new(&AES_256, &self.cipher).ok()?;
        let key = PaddedBlockDecryptingKey::cbc_pkcs7(key).ok()?;
        let context = DecryptionContext::Iv128(FixedLength::try_from(iv).ok()?);
        let mut message = state.to_vec();
        let length = key.decrypt(&mut message, context).ok()?.len();
        message.truncate(length);
        Some(message)
    }

    fn sign_data(&self, iv: &[u8], state: &[u8]) -> Option<Vec<u8>> {
        let mut data = Vec::with_capacity(self.name.len() + iv.len() + 2 + state.len());
        data.extend_from_slice(&self.name);
        data.extend_from_slice(iv);
        data.extend_from_slice(&u16::try_from(state.len()).ok()?.to_be_bytes());
        data.extend_from_slice(state);
        Some(data)
    }
}

impl fmt::Debug for TicketSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TicketSecret")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decrypt() {
        let secret = TicketSecret::new([1; 16], [2; 32], [3; 32]);
        let ticket = secret.encrypt(b"session").unwrap();
        assert_eq!(secret.decrypt(&ticket).unwrap(), b"session");
    }

    #[test]
    fn decrypt_invalid() {
        let secret = TicketSecret::new([1; 16], [2; 32], [3; 32]);
        let mut ticket = secret.encrypt(b"session").unwrap();
        let other = TicketSecret::new([1; 16], [4; 32], [3; 32]);
        assert!(other.decrypt(&ticket).is_none());
        let last = ticket.len() - 1;
        ticket[last] ^= 1;
        assert!(secret.decrypt(&ticket).is_none());
        assert!(secret.decrypt(&ticket[..20]).is_none());
    }
}
