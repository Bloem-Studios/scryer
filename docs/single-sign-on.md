# Single Sign-On with OpenID Connect

Tessera can let people sign in through an OpenID Connect (OIDC) identity
provider. The login page then shows a **Sign in with &lt;name&gt;** button next to
the username and password form. This guide uses Authentik, which the feature
was built and tested against.

Single sign-on is what Tessera adds to Scryer; official Scryer builds do not
have it. See [Building and running Tessera](building-from-source.md) for the
container image, building from source, and running it behind a reverse proxy.

Single sign-on is an extra way to sign in. Password login stays available, and
you should keep at least one administrator who can sign in with a password.

## How it works

1. The browser opens `<public URL>/auth/oidc/start`. Tessera reads the
   provider's discovery document and sends the browser to the provider.
2. The person signs in at the provider. Tessera uses the authorization code
   flow with PKCE (S256) and a nonce, and binds the request to the browser
   with a short-lived HttpOnly cookie.
3. The provider sends the browser back to `<public URL>/auth/oidc/callback`.
   Tessera exchanges the code for an ID token and checks its signature,
   issuer, audience, expiry and nonce.
4. Tessera finds the Tessera user linked to that provider account, or creates
   one, and returns the browser to the login page, which finishes the
   sign-in.

A sign-in must finish within 10 minutes of pressing the button. Sign-ins in
progress are held in memory, so a restart means starting again.

Tessera links a provider account to a Tessera user by the issuer and the
account's subject (`sub`). It never matches users by username or email.

## Before you start

- **A public URL.** Tessera builds the redirect URI from it. Set it in
  **Settings → Security & Access → Network → Public URL**, or with the
  `SCRYER_PUBLIC_URL` environment variable. Single sign-on stays unavailable
  until a public URL is set.
- **HTTPS.** Use HTTPS for both Tessera and the provider. Tessera marks the
  sign-in cookie `Secure` when it is reached over HTTPS.
- **Tessera can reach the provider.** Tessera fetches the provider's discovery
  document, signing keys and token endpoint itself, from the host or container
  it runs in. The browser does not do this for it.
- **Form login is on.** Single sign-on is offered only while Tessera's own
  login page is in use. If Tessera runs without login, the button is not shown.
- **An administrator account.** Changing the settings needs the **Manage
  system settings** permission, and the settings are on the **Security &
  Access** page.

## Set up Authentik

Open the redirect URI first. In Tessera, go to **Settings → Security & Access**
and find the **OpenID Connect (single sign-on)** card. It shows the **Redirect
URI** with a copy button. It has the form:

```text
https://tessera.example.com/auth/oidc/callback
```

If Tessera is served under a base path, the base path is part of it.

### 1. Create the provider

In the Authentik admin interface, go to **Applications → Providers** and
create an **OAuth2/OpenID Provider**:

- **Name:** for example `Tessera`.
- **Authorization flow:** either the explicit-consent or the implicit-consent
  flow.
- **Client type:** `Confidential`.
- **Redirect URIs:** one entry, matching mode `Strict`, with Tessera's redirect
  URI exactly as Tessera shows it.
- **Signing key:** choose an RSA certificate, such as `authentik Self-signed
  Certificate`. Do not leave it empty: without a signing key Authentik signs
  ID tokens with the client secret (HS256), which Tessera refuses.
- **Encryption key:** leave empty. Tessera does not read encrypted ID tokens.
- **Advanced protocol settings → Scopes:** keep `openid`, `profile` and
  `email`.
- **Include claims in id_token:** on. Tessera reads the username, email and
  groups from the ID token only.
- **Subject mode:** the default is fine. Do not change it after people have
  signed in: a different subject is a different account to Tessera.

Note the **Client ID** and **Client Secret**.

Authentik's default `profile` scope mapping adds a `groups` claim that lists
the names of the user's groups. Tessera reads that claim by default.

### 2. Create the application

Go to **Applications → Applications** and create an application:

- **Name:** for example `Tessera`.
- **Slug:** for example `tessera`. The slug is part of the issuer URL.
- **Provider:** the provider from step 1.

The issuer URL is:

```text
https://authentik.example.com/application/o/<slug>/
```

### 3. Decide who may sign in

You can limit access in Authentik, in Tessera, or both:

- In Authentik, bind groups or users to the application (**Policy / Group /
  User Bindings**). People without a binding are stopped at Authentik.
- In Tessera, list groups under **Allowed groups**. Tessera refuses anyone
  whose ID token does not name one of them.

Create a group for Tessera administrators, such as `tessera-admins`, if you want
Tessera to make some people administrators.

## Configure Tessera

In **Settings → Security & Access**, fill in the **OpenID Connect (single
sign-on)** card and save.

| Field | What it does | Default |
|---|---|---|
| Allow sign-in with OpenID Connect | Turns single sign-on on. Needs an issuer URL, a client ID and a button label. | Off |
| Button label | Provider name on the login button, as in "Sign in with Authentik". | `SSO` |
| Issuer URL | The provider's issuer. Tessera reads `<issuer>/.well-known/openid-configuration`. Must be an absolute http or https URL without a username, password, query or fragment. | Empty |
| Test discovery | Reads the discovery document for the issuer URL in the field, without saving. Shows the issuer it found. | |
| Client ID | Client ID from the provider. | Empty |
| Client secret | Client secret from the provider. Never shown again after saving. Leave the field empty to keep the saved secret; use **Clear secret** to remove it. | Empty |
| Additional scopes | Scopes requested in addition to `openid`, which is always sent. Separate them with spaces or commas. | `profile email` |
| Groups claim | The ID token claim that lists the user's groups. It may hold a list or a single string. | `groups` |
| Allowed groups | Only members of one of these groups may sign in. Leave empty to allow everyone the provider lets through. Separate groups with commas. | Empty |
| Admin groups | Members of one of these groups become administrators. Separate groups with commas. | Empty |
| Create users on first sign-in | Creates a Tessera user the first time an unknown provider account signs in. When off, only provider accounts already linked to a Tessera user can sign in. | On |
| Redirect URI | Read-only. The callback URL to register with the provider. | |

Group names are compared exactly, including case, against the values in the
groups claim. Authentik puts group names there, so enter the names as they
appear in Authentik.

Press **Test discovery** before saving. A result such as "Found issuer
https://authentik.example.com/application/o/tessera/" means Tessera can reach
the provider and the issuer matches. Then save, sign out, and check that the
login page shows the button.

## Link your existing administrator account first

Before anyone uses the button, link your own administrator account to your
Authentik account:

1. Sign in to Tessera with your password.
2. Go to **Settings → Profile** and find the **Single sign-on** card.
3. Press **Link &lt;name&gt; account**. Tessera asks you to verify your account
   security first if you have not done so recently.
4. Sign in at Authentik. You return to your profile with the account linked.

Do this before your first sign-in with the button. If you press **Sign in
with &lt;name&gt;** first while **Create users on first sign-in** is on, Tessera
creates a new, separate user for your Authentik account instead of using your
existing one. Tessera does not merge users. To recover, remove the extra user
in **Settings → Users**, then link your account from your profile.

Each Tessera user can link one account from the provider, and each provider
account can be linked to one Tessera user.

The Single sign-on card also lists linked accounts and lets you unlink them.
Tessera refuses to unlink an account when it is your only way to sign in: you
need a password, a passkey, another linked account, or another external
sign-in first.

## New users and administrators

When **Create users on first sign-in** is on, a provider account that is not
linked to anyone gets a new Tessera user at its first sign-in:

- The username comes from `preferred_username`, or else the part of the email
  address before `@`, or else `oidc-user`. When that name is taken, Tessera
  adds `-2`, `-3` or a random suffix.
- The user has no password and signs in through the provider.
- Members of an **Admin group** get the full set of administrator
  permissions: Manage users, Manage permissions, Manage system settings,
  Manage catalog settings and Manage lists. Everyone else starts with no
  permissions. Grant them what they need in **Settings → Users**.

When **Admin groups** is not empty, Tessera re-applies administrator status at
every sign-in, but only to users it created from a provider account. A user in
an admin group gets the administrator permissions; a user in none of them has
those permissions removed. Grant administrator access through the admin group,
not by hand, for these users. Users that existed before and were linked from
their profile, such as your original administrator, keep the permissions you
gave them.

Tessera does not ask for its own authenticator code during a single sign-on
sign-in. Require multi-factor authentication in Authentik if you want it.

## Keep password login as a way back in

Single sign-on depends on the provider, the network and the public URL. If
any of them breaks, nobody can sign in through the button. Keep the password
on at least one administrator account, and keep form login on. Do not unlink
or remove the password of your last administrator who can sign in without the
provider.

## Other providers

Tessera works with any provider that offers OpenID Connect discovery, the
authorization code flow with PKCE, and signed ID tokens. Keycloak, Authelia
and Pocket ID are set up the same way: register a confidential client with
Tessera's redirect URI, then enter the issuer, client ID and secret in Tessera.

Check these on the provider:

- ID tokens are signed with RS256, RS384, RS512, PS256, PS384, PS512, ES256,
  ES384 or EdDSA. Tessera refuses HMAC-signed (HS256) and unsigned tokens.
- ID tokens are not encrypted.
- The groups you use in Tessera appear in the ID token under the claim named
  in **Groups claim**. Tessera does not call the userinfo endpoint.
- The client authenticates at the token endpoint with `client_secret_basic`
  or `client_secret_post`. Tessera uses `client_secret_post` only when the
  provider lists it and not `client_secret_basic`.

## Troubleshooting

When single sign-on fails, Tessera returns the browser to the login page (or,
while linking, to **Settings → Profile**) with `?oidc_error=<CODE>` in the
address. The page shows a translated message. The code tells you which step
failed. Tessera also logs a warning with more detail for discovery, token
exchange and ID token failures; search the logs for `OIDC`.

Tessera caches a provider's discovery document for 15 minutes. It fetches the
signing keys again when a token names a key it does not know.

| Code | Meaning | Fix |
|---|---|---|
| `OIDC_NOT_CONFIGURED` | Single sign-on is off, or the issuer URL or client ID is missing. | Turn it on and fill in the issuer URL and client ID. |
| `OIDC_SIGN_IN_UNAVAILABLE` | Login is turned off for this instance, so single sign-on is too. | Turn login back on in **Settings → Security & Access**. If an environment variable sets the auth mode, change it there. |
| `OIDC_PUBLIC_URL_REQUIRED` | No public URL is set, so Tessera cannot build the redirect URI. | Set the public URL in **Settings → Security & Access → Network**, or `SCRYER_PUBLIC_URL`. |
| `OIDC_SETTINGS_INCOMPLETE` | Turning single sign-on on needs an issuer URL, a client ID and a button label. | Fill in the missing field and save. |
| `OIDC_ISSUER_URL_INVALID` | The issuer URL is not an absolute http or https URL, or has a username, password, query or fragment. | Enter the issuer URL as the provider shows it, such as `https://authentik.example.com/application/o/tessera/`. |
| `OIDC_SETTINGS_INVALID` | A setting is too long, or a scope, claim or group name has characters it may not have. | Scopes are single tokens without spaces or quotes. Remove control characters. At most 32 scopes and 64 groups per list. |
| `OIDC_DISCOVERY_FAILED` | Tessera could not read the discovery document or signing keys, or the document names a different issuer. | Press **Test discovery**. Check the issuer URL, including the application slug, and that Tessera's host or container can reach the provider and trusts its certificate. Tessera does not follow redirects. |
| `OIDC_STATE_INVALID` | The sign-in request is unknown, already used or expired, or began in another browser. | Start again from the login page in one browser. Finish within 10 minutes. A Tessera restart during a sign-in also causes this. |
| `OIDC_PROVIDER_ERROR` | The provider refused or cancelled the sign-in, for example when the redirect URI does not match or the user is not bound to the application. | Check the provider's own error page or logs. Make sure the provider's redirect URI matches Tessera's exactly and the user may use the application. |
| `OIDC_TOKEN_EXCHANGE_FAILED` | The provider did not exchange the code for tokens, or returned no ID token. | Check the client ID and client secret, and that the client is confidential. Re-enter the secret if in doubt. |
| `OIDC_ID_TOKEN_INVALID` | The ID token failed validation: signature, algorithm, issuer, audience, expiry, nonce or subject. | In Authentik, choose an RSA signing key and leave the encryption key empty. Check that the clocks of Tessera and the provider agree to within a minute. The log names the failed check. |
| `OIDC_GROUP_NOT_ALLOWED` | The account is in none of the **Allowed groups**. | Add the user to an allowed group, or check that the groups claim carries group names (Authentik: `profile` scope, claims included in the ID token) and that the names match exactly. |
| `OIDC_ACCOUNT_NOT_PROVISIONED` | No Tessera user is linked to this account, and **Create users on first sign-in** is off. | Have the person link the account from their profile, or turn user creation on. |
| `OIDC_ACCOUNT_DISABLED` | The linked Tessera user may not sign in. | Use **Enable login** for that user in **Settings → Users**. |
| `OIDC_TICKET_INVALID` | The one-time sign-in ticket is unknown, already used or expired (it lasts 2 minutes). | Sign in again. |
| `OIDC_IDENTITY_LINKED_ELSEWHERE` | This provider account is already linked to another Tessera user. | Unlink it from that user first, or remove the user Tessera created for it. |
| `OIDC_ALREADY_LINKED` | This Tessera user already has an account from this provider linked. | Unlink the old one first if you want to link a different account. |
| `OIDC_LINK_INTENT_INVALID` | The link request is unknown, already used or expired (it lasts 5 minutes). | Press **Link &lt;name&gt; account** in your profile again. |
| `OIDC_USERNAME_UNAVAILABLE` | Tessera could not find a free username for a new user. | Create the user by hand and have them link the account, or change the username at the provider. |
| `OIDC_IDENTITY_NOT_FOUND` | The linked account to unlink was not found. It may already be unlinked. | Reload the profile page. |
| `OIDC_LAST_SIGN_IN_METHOD` | Unlinking would leave the user with no way to sign in. | Set a password, add a passkey, or link another account first. |
| `OIDC_START_FAILED` | Tessera could not start the sign-in. | Try again. If it keeps failing, check Tessera's logs. |

At the start of a sign-in, an unexpected error is shown as
`OIDC_START_FAILED`. At the callback, an unexpected error is shown as
`OIDC_PROVIDER_ERROR`, so check Tessera's logs as well as the provider's when
you see that code.

If the button does not appear on the login page, single sign-on is off, the
issuer URL or client ID is missing, no public URL is set, or form login is off.

## GraphQL operations

The settings card and the login and profile pages use these operations, which
API clients can call too:

| Operation | Kind | Purpose |
|---|---|---|
| `oidcSettings` | query | Saved settings and the redirect URI. Never returns the secret. Needs **Manage system settings**. |
| `updateOidcSettings` | mutation | Saves a full replacement of the settings. Needs **Manage system settings**, and MFA step-up when that is required for configuration changes. Omitting `clientSecret` keeps the saved secret; an empty string clears it. |
| `testOidcDiscovery` | mutation | Reads a discovery document without saving. Needs **Manage system settings**, and MFA step-up when that is required for configuration changes. |
| `externalAuthRuntimeSettings { oidc { displayName } }` | query | What the login page offers; `oidc` is null when single sign-on is not available. |
| `loginWithOidc` | mutation | Redeems the one-time ticket from the callback for a session. |
| `startOidcLink` | mutation | Starts linking a provider account to the signed-in user. Interactive session with a fresh account-security check only. |
| `myOidcIdentities` | query | The signed-in user's linked provider accounts. |
| `unlinkOidcIdentity` | mutation | Unlinks one of them. Interactive session with a fresh account-security check only. |
