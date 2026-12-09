//! Which hybrid key exchange group TLS settles on: ML-KEM-1024 between
//! compadrix ends, X25519MLKEM768 with a peer that only speaks the standard
//! group, and nothing classical.

use std::sync::Arc;

use compadrix_crypto::kx;
use rustls::{
    ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConfig, ServerConnection,
    crypto::CryptoProvider,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
};

/// A provider that only knows the standard group.
fn standard_only() -> Arc<CryptoProvider> {
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![kx::X25519_MLKEM768];
    Arc::new(provider)
}

/// A provider with classical groups only.
fn classical_only() -> Arc<CryptoProvider> {
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

fn configs(
    client: Arc<CryptoProvider>,
    server: Arc<CryptoProvider>,
) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let cert = rcgen::generate_simple_self_signed(vec!["lh.example".to_owned()]).unwrap();
    let der = CertificateDer::from(cert.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));

    let mut roots = RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let client = ClientConfig::builder_with_provider(client)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = ServerConfig::builder_with_provider(server)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], key)
        .unwrap();
    (Arc::new(client), Arc::new(server))
}

/// Run an in-memory handshake; the negotiated group, or `None` if it failed.
/// Also returns how many ClientHellos the client sent (2 = HelloRetryRequest).
fn handshake(
    client: Arc<CryptoProvider>,
    server: Arc<CryptoProvider>,
) -> Option<(NamedGroup, usize)> {
    let (client_config, server_config) = configs(client, server);
    let name = ServerName::try_from("lh.example").unwrap();
    let mut client = ClientConnection::new(client_config, name).unwrap();
    let mut server = ServerConnection::new(server_config).unwrap();
    let mut client_flights = 0;

    for _ in 0..10 {
        let mut buf = Vec::new();
        if client.wants_write() {
            client_flights += 1;
        }
        while client.wants_write() {
            client.write_tls(&mut buf).unwrap();
        }
        if !buf.is_empty() {
            server.read_tls(&mut buf.as_slice()).unwrap();
            if server.process_new_packets().is_err() {
                return None;
            }
        }
        buf.clear();
        while server.wants_write() {
            server.write_tls(&mut buf).unwrap();
        }
        if !buf.is_empty() {
            client.read_tls(&mut buf.as_slice()).unwrap();
            if client.process_new_packets().is_err() {
                return None;
            }
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            let group = client.negotiated_key_exchange_group().unwrap().name();
            assert_eq!(
                group,
                server.negotiated_key_exchange_group().unwrap().name()
            );
            return Some((group, client_flights));
        }
    }
    panic!("handshake did not finish");
}

#[test]
fn compadrix_ends_use_mlkem1024_without_retry() {
    let (group, flights) = handshake(
        compadrix_net::crypto_provider(),
        compadrix_net::crypto_provider(),
    )
    .unwrap();
    assert_eq!(group, kx::GROUP);
    // ClientHello, then Finished: no HelloRetryRequest round trip.
    assert_eq!(flights, 2);
}

#[test]
fn node_falls_back_to_mlkem768_with_a_standard_server() {
    // The server asks for X25519MLKEM768 with a HelloRetryRequest.
    let (group, flights) = handshake(compadrix_net::crypto_provider(), standard_only()).unwrap();
    assert_eq!(group, kx::GROUP_MLKEM768);
    assert_eq!(flights, 3, "one HelloRetryRequest round trip");
}

#[test]
fn lighthouse_accepts_mlkem768_from_a_standard_client() {
    // The client offers only the standard group.
    let (group, _) = handshake(standard_only(), compadrix_net::crypto_provider()).unwrap();
    assert_eq!(group, kx::GROUP_MLKEM768);
}

#[test]
fn classical_key_exchange_is_refused() {
    assert!(handshake(compadrix_net::crypto_provider(), classical_only()).is_none());
    assert!(handshake(classical_only(), compadrix_net::crypto_provider()).is_none());
}
