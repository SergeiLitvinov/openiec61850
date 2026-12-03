//! Resumption isolation preserving application-owned storage and certificate selection.
//!
//! Standard baseline: IEC 62351-3:2023, Edition 2.0. Verification: `PROVISIONAL`.

use super::{ClientConfig, ServerConfig};
use ::rustls::client::ResolvesClientCert;
use ::rustls::server::{ProducesTickets, StoresServerSessions};
use ::rustls::{SignatureScheme, sign::CertifiedKey};
use std::sync::Arc;

pub(super) fn client_config(mut config: Arc<ClientConfig>) -> Arc<ClientConfig> {
    // Pinned rustls checks resolver Arc identity before accepting a cached client session.
    // Create this once per registration, not once per connection, so in-profile resumption works.
    let inner = config.client_auth_cert_resolver.clone();
    Arc::make_mut(&mut config).client_auth_cert_resolver =
        Arc::new(RegisteredClientIdentity { inner });
    config
}

#[derive(Debug)]
struct RegisteredClientIdentity {
    inner: Arc<dyn ResolvesClientCert>,
}

impl ResolvesClientCert for RegisteredClientIdentity {
    fn resolve(
        &self,
        root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.inner.resolve(root_hint_subjects, sigschemes)
    }

    fn only_raw_public_keys(&self) -> bool {
        self.inner.only_raw_public_keys()
    }

    fn has_certs(&self) -> bool {
        self.inner.has_certs()
    }
}

pub(super) fn server_config(original: &ServerConfig, scope: [u8; 32]) -> ServerConfig {
    let mut config = original.clone();
    config.session_storage = Arc::new(ScopedStore {
        inner: original.session_storage.clone(),
        scope,
    });
    config.ticketer = Arc::new(ScopedTickets {
        inner: original.ticketer.clone(),
        scope,
    });
    config
}

#[derive(Debug)]
struct ScopedStore {
    inner: Arc<dyn StoresServerSessions>,
    scope: [u8; 32],
}

impl ScopedStore {
    fn key(&self, key: &[u8]) -> Vec<u8> {
        let mut scoped = self.scope.to_vec();
        scoped.extend_from_slice(key);
        scoped
    }
}

impl StoresServerSessions for ScopedStore {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        self.inner.put(self.key(&key), value)
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.inner.get(&self.key(key))
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.inner.take(&self.key(key))
    }

    fn can_cache(&self) -> bool {
        self.inner.can_cache()
    }
}

#[derive(Debug)]
struct ScopedTickets {
    inner: Arc<dyn ProducesTickets>,
    scope: [u8; 32],
}

impl ProducesTickets for ScopedTickets {
    fn enabled(&self) -> bool {
        self.inner.enabled()
    }

    fn lifetime(&self) -> u32 {
        self.inner.lifetime()
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        let mut scoped = self.scope.to_vec();
        scoped.extend_from_slice(plain);
        self.inner.encrypt(&scoped)
    }

    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        let mut plain = self.inner.decrypt(cipher)?;
        if !plain.starts_with(&self.scope) {
            return None;
        }
        plain.drain(..self.scope.len());
        Some(plain)
    }
}
