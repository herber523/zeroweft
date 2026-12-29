use zeroweft_net::ensure_crypto_provider;

#[test]
#[allow(deprecated)]
fn rustls_default_crypto_provider_initializes_idempotently() {
    ensure_crypto_provider();
    ensure_crypto_provider();
    assert!(rustls::crypto::CryptoProvider::get_default().is_some());
    let _builder = rustls::ClientConfig::builder();
}
