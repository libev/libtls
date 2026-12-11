# libtls

A series of tools for [libev](https://github.com/libev/libev) to assist in SSL & TLS layer, built on
[rustls](https://github.com/rustls/rustls).

## Overview

The core concepts of libtls have been developed to make encrypted connections easy, on both sides of the connection:

1. Interaction  
    Providing `SecurityHandler` to encrypt every channel with TLS 1.2 or 1.3, as a client with a `ClientConnection`
    or as a server with a `ServerConnection` of rustls.
2. Event System  
    Providing a `SecurityReadyEvent` with the parameters of the session once the handshake is complete, and a
    `SecurityInvalidEvent` if it fails, to know the result of the handshake without much hassle.
3. Configuration  
    Taking the `ClientConfig` and `ServerConfig` of rustls as they are, so every setting of rustls is available, with
    the platform verifier to trust the roots of the operating system.

## Installation

Replace the `$VERSION` with the latest release version.

```toml
[dependencies]
libev-tls = "$VERSION"
libev = "0.10" # required for the SocketManager the handler is added to
rustls = "0.23" # required for the configurations of the handler
```

The minimum Rust version supported by libtls is Rust 1.86.

To compress the certificates ([RFC 8879](https://www.rfc-editor.org/rfc/rfc8879)), enable the `brotli` or the `zlib`
feature:

```toml
libev-tls = { version = "$VERSION", features = ["brotli"] }
```

## Examples

Some small example usages of the handler supported by this library.

There is a complete [client](examples/echo_client.rs) and [server](examples/echo_server.rs) written as examples.

### Client

```rust
fn main() -> Result<(), Box<dyn Error>> {
    // Trusts the roots of the operating system
    let mut config = ClientConfig::with_platform_verifier()?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let config = Arc::new(config);

    // The handler goes first, so it sees the channel before your listener does
    let manager = DefaultSocketManagerBuilder::new()
        .add_event_listener_provider(move || {
            let host = ServerName::try_from("example.com").unwrap();
            SecurityHandler::new(ClientConnection::new(Arc::clone(&config), host).unwrap())
        })
        .add_event_listener_provider(|| HttpClient) // gets on_ready once the handshake is complete
        .build()?;
    manager.connect("example.com:443")?.get()?;
    Ok(())
}
```

### Server

```rust
fn main() -> Result<(), Box<dyn Error>> {
    let chain = CertificateDer::pem_file_iter("fullchain.pem")?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file("privkey.pem")?;
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    let config = Arc::new(config);

    let manager = DefaultSocketManagerBuilder::new()
        .add_event_listener_provider(move || {
            let engine = ServerConnection::new(Arc::clone(&config)).unwrap();
            SecurityHandler::new(engine).set_handshake_timeout(Duration::from_secs(5))
        })
        .add_event_listener_provider(|| HttpServer)
        .build()?;
    println!("Server listening on address: {}", manager.bind("0.0.0.0:443")?);
    Ok(())
}
```

Every channel needs its own session, so the handler is added with `add_event_listener_provider`, which creates a new
connection for each channel. Creating it fails only if the config is invalid, so it fails on the first channel already.

### Using Events

The handler fires its events to the next listeners of the channel:

* `SecurityReadyEvent` - The handshake is complete, with the protocol, the cipher suite, the key exchange group, the
  application protocol, the server name and the certificates of the remote side
* `SecurityInvalidEvent` - The handshake failed or timed out, and the channel is closed
* `SecurityInactiveEvent` - The remote side closed the session with a `close_notify` alert
* `SecurityShutdownEvent` - The channel was disconnected without a `close_notify` alert, so the data may be truncated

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

## libev

libtls is an extension of [libev](https://github.com/libev/libev), and does not open sockets on its own. The
`SecurityHandler` is an event listener of libev: it decrypts every message before the next listeners get it, and
encrypts every message they send. Everything else, such as connecting, binding, threads and timeouts, is done by the
`SocketManager` of libev, so read its [documentation](https://docs.rs/libev) to build the rest of your application.

## Contributing to libtls

If you want to contribute to libtls, make sure to base your branch off of the master branch (or a feature-branch) and
create your PR into that same branch.

Please follow the [Contributing Guidelines](https://github.com/libev/libev/blob/master/.github/CONTRIBUTING.md) of
libev.
