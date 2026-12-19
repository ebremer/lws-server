---
title: Home
nav_order: 1
---

# LWS Server

A [Linked Web Storage](https://w3c.github.io/lws-protocol/) (LWS) server implementing the W3C LWS
Protocol, written as plain Jakarta servlets and bootstrapped (for now) by Spring Boot on an embedded
Eclipse Jetty container.

It is a personal storage server: clients create, read, update and delete RDF and binary resources
organised into containers, authenticate with any of the LWS credential suites, exchange that
credential for an access token at the storage's own authorization server, and the owner (or
fine-grained access rules) decide who may do what.

## What it implements

- **[LWS Core](https://w3c.github.io/lws-protocol/lws10-core/)** — the resource/containment model and
  CRUD operations, and the storage description as a Controlled Identifier document
  (`application/cid`) served at the storage URI.
- **[LWS Vocabulary](https://w3c.github.io/lws-protocol/lws10-vocab/)** — the `https://www.w3.org/ns/lws#` terms.
- **[LWS OAuth Profile](https://w3c.github.io/lws-protocol/lws10-oauth/)** (core's Authentication and
  Authorization until 23 November 2026) — the OAuth 2.0 baseline: an embedded authorization server (Token Exchange, RFC 8693; metadata at
  `/.well-known/lws-configuration`) issuing RFC 9068 access tokens for this storage, validation of
  those tokens (and of trusted external servers'), and `401` challenges that point to RFC 9728 protected
  resource metadata.
- **Authentication** — the three current LWS suites:
  [OpenID Connect](https://w3c.github.io/lws-protocol/lws10-authn-openid/),
  [SAML 2.0](https://w3c.github.io/lws-protocol/lws10-authn-saml/), and
  [Self-signed Controlled Identifier](https://w3c.github.io/lws-protocol/lws10-authn-ssi-cid/)
  (HTTPS, `did:key` and `did:web` subjects) — plus proof-of-possession via DPoP. The discontinued
  [self-signed did:key](https://w3c.github.io/lws-protocol/lws10-authn-ssi-did-key/) suite's
  credentials are still accepted, deprecated.
- **[Notifications](https://w3c.github.io/lws-protocol/lws10-core/#notifications)** — the core
  notification data model and the [webhook suite](https://w3c.github.io/lws-protocol/lws10-notifications-webhook/),
  signed with RFC 9421 HTTP Message Signatures verifiable from the storage description.
- **[Search & Type Index](https://w3c.github.io/lws-protocol/lws10-index/)** — the `TypeIndexService`
  and the `QUERY`-based `TypeSearchService`, authorization-filtered per client.
- **[Access Requests & Grants](https://w3c.github.io/lws-protocol/lws10-access/)** with the
  [ODRL Access Profile](https://w3c.github.io/lws-protocol/lws10-odrl-profile/) — enforced and revocable.
- **Web Access Control** — multi-user authorization as an alternative to single owner/public-read.

## Standards

| Area | Standard |
|---|---|
| Resource & containment model | LWS Core, LDP / Solid conventions |
| Storage description | [Controlled Identifiers 1.0](https://www.w3.org/TR/cid-1.0/) (`application/cid`) |
| RDF metadata + linkset | RDF 1.1, [RFC 9264](https://www.rfc-editor.org/rfc/rfc9264) Linksets |
| Patch formats | [RFC 6902](https://www.rfc-editor.org/rfc/rfc6902) JSON Patch, [RFC 7396](https://www.rfc-editor.org/rfc/rfc7396) Merge Patch, SPARQL 1.1 Update |
| Conditional / range requests | RFC 9110, [RFC 7233](https://www.rfc-editor.org/rfc/rfc7233) |
| Search | the HTTP `QUERY` method with `application/lws-query+json` |
| Errors | [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) problem+json |
| Integrity | [RFC 9530](https://www.rfc-editor.org/info/rfc9530/) Digest Fields |
| Authorization | [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693) Token Exchange, [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) JWT access tokens, [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414) server metadata |
| Authentication | OpenID Connect, SAML 2.0, [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449) DPoP |
| Notifications | [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) HTTP Message Signatures, Activity Streams 2.0 |
| Preferences | [RFC 7240](https://www.rfc-editor.org/rfc/rfc7240) Prefer |
| TLS provisioning | ACME ([RFC 8555](https://www.rfc-editor.org/rfc/rfc8555)) via acme4j |

## Start here

- **[Getting Started](getting-started.md)** — build, run, mint the first owner, make your first requests.
- **[Architecture](architecture.md)** — how the server is wired and where data lives.
- **[Configuration](configuration.md)** — the `lws.*` settings.
- **[HTTP API](http-api.md)** — methods, headers, content negotiation, discovery, integrity.
- **[Deployment & TLS](deployment.md)** — behind a reverse proxy (at the root or under a path), or with built-in Let's Encrypt.
- **[Security](security.md)** — the consolidated security model and its limits.

> **Specification baseline.** The server follows the LWS drafts of **18 December 2026**
> (`w3c/lws-protocol` @ `e72696c`, the core Working Draft published that day: the services of the
> [storage description](http-api.md#discovery--the-storage-description) name the specification versions
> they implement); before it, those of 15 December (the LWS OAuth Profile's
> `realm` in every challenge and the requested URL as a token's `resource`, and the
> [access profile](access-requests.md) as a valid ODRL profile), 14 December (resource
> metadata in a section of its own, with read-only server links, links anchored anywhere, every linkset
> link a `Link` header and a [description resource](metadata-linksets.md#the-description-resource) per
> resource), 3 December (access requests and grants in specifications of their own, and an ID
> token's `aud` must include its client), 30 November (JSON-LD in the LWS profile, `application/cid`,
> representations, the LWS OAuth Profile), 9 November (*Target Not Found*), 19 October (RFC 9728
> discovery, the LWS profile, moving resources), 5 October and 21 September 2026. [COMPLIANCE.md](https://github.com/ebremer/lws-server/blob/master/COMPLIANCE.md)
> in the repository records what changed since the previous baseline and where the server departs
> from the drafts, deliberately. Where the drafts are still silent the implementation follows the
> LDP / Solid conventions it derives from (trailing-slash containers, `Link: rel="type"` interaction
> models, content negotiation, conditional requests). The drafts are in flux, so some details may
> change.
