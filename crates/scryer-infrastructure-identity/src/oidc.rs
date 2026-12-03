//! OpenID Connect protocol client: discovery, authorization-code exchange and
//! ID-token validation against the provider's JWKS.

use async_trait::async_trait;
use scryer_application::{
    AppResult, OidcClient, OidcCodeExchange, OidcProviderMetadata, VerifiedOidcClaims,
};
use scryer_outbound_http::generic_reqwest_client;

pub struct HttpOidcClient {
    #[allow(dead_code)]
    client: reqwest::Client,
}

impl HttpOidcClient {
    pub fn new() -> Self {
        Self {
            client: generic_reqwest_client(),
        }
    }
}

impl Default for HttpOidcClient {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl OidcClient for HttpOidcClient {
    async fn discover(&self, issuer_url: &str) -> AppResult<OidcProviderMetadata> {
        let _ = issuer_url;
        todo!("oidc: HttpOidcClient::discover")
    }

    async fn exchange_code(&self, exchange: OidcCodeExchange) -> AppResult<VerifiedOidcClaims> {
        let _ = exchange;
        todo!("oidc: HttpOidcClient::exchange_code")
    }
}
