# libtls

This open source library is intended for encrypting the connections of [libev](https://github.com/libev/libev) with
TLS, using [rustls](https://github.com/rustls/rustls). It provides event based functionality to build clients and
servers of any kind, without changing the rest of your application.

## Overview

The core concepts of libtls have been developed to make encrypting connections easy:

1. Interaction  
    Providing the `SecurityHandler` to encrypt every channel with TLS 1.2 or 1.3, on the client and the server side.
2. Event System  
    Providing simplified events for the handshake, to respond to its result and the end of a session without much
    hassle.
3. Setup  
    Taking the configurations of rustls as they are, letting you choose every setting of rustls, with the platform
    verifier to trust the roots of the operating system out of the box.

You can learn more by referencing our [documentation](https://docs.rs/libev-tls).

## Installation

This library is available on crates.io. The latest version is always shown in the
[GitHub Release](https://github.com/libev/libtls/releases/latest).

```toml
[dependencies]
libev-tls = "$VERSION" # replace $VERSION with the latest version
libev = "0.11" # required for the SocketManager the handler is added to
rustls = "0.23" # required for the configurations of the handler
```

The minimum Rust version supported by libtls is **Rust 1.86**.

To compress certificates ([RFC 8879](https://www.rfc-editor.org/rfc/rfc8879)), you can also enable the `brotli` or
the `zlib` feature:

```toml
libev-tls = { version = "$VERSION", features = ["brotli"] }
```

## Examples

We provide a [client](examples/echo_client.rs) and a [server](examples/echo_server.rs) as examples to introduce you to
libtls. Here are some possible use-cases:

### Client

Simply connecting to a server, trusting the roots of the operating system:

```rust
fn main() -> Result<(), Box<dyn Error>> {
    // Trusts the roots of the operating system
    let mut config = ClientConfig::with_platform_verifier()?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let config = Arc::new(config);
    let security = DefaultSecurityManagerBuilder::new().build();

    // The handler goes first, so it sees the channel before your listener does
    let manager = DefaultSocketManagerBuilder::new()
        .add_event_listener_provider(move || {
            let host = ServerName::try_from("example.com").unwrap();
            let engine = ClientConnection::new(Arc::clone(&config), host).unwrap();
            SecurityHandler::new(engine, Arc::clone(&security))
        })
        .add_event_listener_provider(|| HttpClient) // gets on_ready once the handshake is complete
        .build()?;
    manager.connect("example.com:443")?.get()?;
    Ok(())
}
```

### Server

Accepting clients with the certificate and the key from PEM files:

```rust
fn main() -> Result<(), Box<dyn Error>> {
    let chain = CertificateDer::pem_file_iter("fullchain.pem")?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file("privkey.pem")?;
    let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    let config = Arc::new(config);
    let security = DefaultSecurityManagerBuilder::new()
        .set_handshake_timeout(Duration::from_secs(5))
        .build();

    let manager = DefaultSocketManagerBuilder::new()
        .add_event_listener_provider(move || {
            let engine = ServerConnection::new(Arc::clone(&config)).unwrap();
            SecurityHandler::new(engine, Arc::clone(&security))
        })
        .add_event_listener_provider(|| HttpServer)
        .build()?;
    println!("Server listening on address: {}", manager.bind("0.0.0.0:443")?);
    Ok(())
}
```

Since every channel needs its own session, the handler is added with `add_event_listener_provider`, which creates a new
connection for each channel. Creating a connection only fails with an invalid configuration, so you will notice it with
the first channel. The settings of the handler, like the timeout of the handshake, are kept in one `SecurityManager`
shared by every channel, which you create with `DefaultSecurityManagerBuilder`.

### Choosing the Configuration

A server that hosts more than one name often needs a different `ServerConfig` for each of them, with its own
certificate, client verifier or application protocols. In that case, use `SecurityEndpointHandler` instead of
`SecurityHandler`. It reads the `ClientHello` of the client and asks your `SecurityContextProvider` for the
configuration of the name the client sends.

For instance, a server that keeps the configurations of its tenants in a map:

```rust
#[derive(Clone)]
struct Tenants {
    contexts: Arc<HashMap<String, Arc<ServerConfig>>>,
}

impl SecurityContextProvider for Tenants {
    async fn provide(&self, host: Option<&str>) -> io::Result<Arc<ServerConfig>> {
        // The host is None if the client sent no name
        host.and_then(|host| self.contexts.get(host))
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown host"))
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let tenants = Tenants { contexts: Arc::new(contexts) };
    let security = DefaultSecurityManagerBuilder::new()
        .set_handshake_timeout(Duration::from_secs(5))
        .build();

    let manager = DefaultSocketManagerBuilder::new()
        // Every channel gets its own handler, the tenants are shared
        .add_event_listener_provider(move || SecurityEndpointHandler::new(tenants.clone(), Arc::clone(&security)))
        .add_event_listener_provider(|| HttpServer)
        .build()?;
    println!("Server listening on address: {}", manager.bind("0.0.0.0:443")?);
    Ok(())
}
```

Since `provide` is async, the configuration can also be loaded from a database or another service. It runs on the
thread of the channel, so a slow lookup should run on another thread and complete a `CompletableFuture` that you await
in `provide`. The timeout of the handshake applies to the lookup as well, and a lookup that fails or takes too long
fires a `SecurityInvalidEvent` and closes the channel.

If you only need a different certificate for each name, `ResolvesServerCertUsingSni` of rustls is enough.

### Using Events

The handler provides a number of events to tell your listeners about the session:

* `SecurityReadyEvent` - Fired once the handshake is complete, with the protocol, cipher suite, key exchange group,
  application protocol, server name and certificates of the remote side
* `SecurityLookupEvent` - Fired once `SecurityEndpointHandler` chose the configuration, with the name the client asked
  for
* `SecurityInvalidEvent` - Fired if the handshake fails or times out, the channel is closed right after
* `SecurityInactiveEvent` - Fired once the remote side closes the session with a `close_notify` alert
* `SecurityShutdownEvent` - Fired if the channel disconnects without a `close_notify` alert, so the data might be
  truncated, unless your listener closed the channel first

Your event listener could look like this:

```rust
impl EventListener<BytesMut, BytesMut> for HttpClient {
    async fn on_generic_event(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
        mut event: Box<dyn GenericEvent>,
    ) -> io::Result<()> {
        if let Some(event) = event.downcast_mut::<SecurityReadyEvent>() {
            println!("Connected with {:?}", event.protocol());
        } else if let Some(event) = event.downcast_mut::<SecurityInvalidEvent>() {
            println!("Handshake failed: {}", event.error());
        }
        Ok(())
    }
}
```

## Setup

libtls has no settings of its own for the session. Every setting is configured on the `ClientConfig` or the
`ServerConfig` of rustls, so take a close look at the documentation of rustls as well.

For instance, a server that only accepts clients with a certificate uses `WebPkiClientVerifier`:

```rust
fn main() -> Result<(), Box<dyn Error>> {
    // Only accepts clients with a certificate signed by one of the roots
    // Use allow_unauthenticated to make the certificate optional
    let provider = Arc::new(default_provider());
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider)).build()?;
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)?;
    let config = Arc::new(config);
    // ...
}
```

The certificates of the client are available with `SecurityReadyEvent::peer_certificates` once the handshake is done.

Other settings you might need:

- `ResolvesServerCertUsingSni` to choose the certificate by the name the client sends
- `session_storage`, `ticketer` and `resumption` to resume sessions
- `SecuritySessionFactory` of libtls to resume sessions on every server that shares the same keys
- `with_crls` to reject revoked certificates
- `with_single_cert_with_ocsp` to send whether the certificate is revoked
- `AlwaysResolvesServerRawPublicKeys` and `AlwaysResolvesClientRawPublicKeys` to send a raw public key instead of a
  certificate ([RFC 7250](https://www.rfc-editor.org/rfc/rfc7250)), with a verifier that requires raw public keys
- `with_ech` to encrypt the name the client sends (Encrypted Client Hello)
- `enable_early_data` and `max_early_data_size` to send the first messages before the handshake is complete (0-RTT),
  which a server only accepts without a `ticketer`, so not together with `SecuritySessionFactory`
- `KeyLogFile` to write the keys of every session to the file in `SSLKEYLOGFILE`

The handler itself has a few settings, which you collect in a `SecurityManager` with `DefaultSecurityManagerBuilder`:

- `set_handshake_timeout` to close the channel if the handshake takes too long
- `set_upgrade_enabled` to start in plaintext until a `SecurityUpgradeEvent`, for protocols with STARTTLS
- `set_secret_key` to get a secret key of the session with `SecurityReadyEvent::secret_key`, for channel binding
  ([RFC 9266](https://www.rfc-editor.org/rfc/rfc9266))
- `set_callback_pool` to sign on a separate pool, for keys kept in a hardware security module or a key management
  service

## libev

libtls is an extension of [libev](https://github.com/libev/libev) and does not open any sockets on its own. The
`SecurityHandler` is an event listener of libev, which decrypts every message before your listeners receive it and
encrypts every message they send. Everything else, like connecting, binding, threads and timeouts, is handled by the
`SocketManager` of libev. You can learn more by referencing its [documentation](https://docs.rs/libev).

## libdtls

If you need the same over UDP, take a look at [libdtls](https://github.com/libudp/libdtls). It is the DTLS layer of
[libudp](https://github.com/libudp/libudp), built the same way as libtls is for libev.

## Contributing to libtls

If you want to contribute to libtls, make sure to base your branch off of our **master** branch (or a feature-branch)
and create your PR into that **same** branch.

Please follow our [Contributing Guidelines](https://github.com/libev/libtls/blob/master/.github/CONTRIBUTING.md).
