# LWS Protocol Compliance: lws-server

**Date:** 2026-09-22; **last re-reviewed 2026-12-19** against the specifications as they stood on
**18 December 2026** (`w3c/lws-protocol` @ [`e72696c`](https://github.com/w3c/lws-protocol/commit/e72696c)):
the core Working Draft W3C published that day (`WD-lws10-core-20261218`), the OpenID Connect suite's Working
Draft of 3 December, the SAML and self-signed CID suites' of 16 November, and the editor's drafts of the LWS
OAuth Profile, the two access specifications, the vocabulary, the index services and the webhook suite. One
normative change since 15 December, needing code: #317 has the services of a storage description name the
versions of the specifications they implement in `conformsTo`, REQUIRED on `StorageRoot`. See
[Re-review of 18 December 2026](#re-review-of-18-december-2026). The review before it found two, both needing
code: #325, the LWS OAuth Profile without its dependency on core, has every `401` challenge carry `realm` (the protection space, the access token's audience) and the token
request name the URL requested as its `resource`, which the authorization server maps to its realm; #324 makes
the access profile a valid ODRL profile — each policy an ODRL `Request` or `Agreement` with `permission`s, a
single target covering one resource only, asset collections with `format`/`type` refinements, a context of its
own. See [Re-review of 15 December 2026](#re-review-of-15-december-2026); the day before that,
[14 December](#re-review-of-14-december-2026) (#323, resource metadata).
**Specification baseline:** the LWS drafts of **18 December 2026** — `w3c/lws-protocol` @
[`e72696c`](https://github.com/w3c/lws-protocol/commit/e72696c). Before it, the drafts of 15 December 2026
(`c7e94f0`, #325 and #324: the OAuth Profile's realm, the access profile as an ODRL profile; see
[Re-review of 15 December 2026](#re-review-of-15-december-2026)), of 14 December 2026
(`dee55cc`, #323: the core's Metadata section; see [Re-review of 14 December 2026](#re-review-of-14-december-2026)),
of 3 December 2026
(`c301ba4`, #315, #312 and #310: the client in an ID token's `aud`, `https` subject identifiers, access
requests and grants out of the core; see [Re-review of 3 December 2026](#re-review-of-3-december-2026)), of
30 November 2026
(`81768d3`, #307, #306, #277 and #299: JSON-LD in the LWS profile, `application/cid`, representations and
the LWS OAuth Profile; see [Re-review of 30 November 2026](#re-review-of-30-november-2026)), of 9 November 2026
(`db64f56`, #263: a create in a missing container is *Target Not Found*; see
[Re-review of 9 November 2026](#re-review-of-9-november-2026)), of 19 October 2026 (`9a08ff6`, #237:
RFC 9728 discovery, the LWS profile and moving resources, each of which needed code; see
[Re-review of 19 October 2026](#re-review-of-19-october-2026)), of 5 October 2026 (`ef02548`, #255) and
of 21 September 2026 (`3ddc642`, #233), whose changes the table
[What changed since the previous baseline](#what-changed-since-the-previous-baseline) lists.
**Previous baseline:** the drafts this server was built against between June and August 2026, which
predate most of the changes listed below. That revision of this document (2026-07-09) is in git
history.
**Related:** `README.md` (behaviour), `TODO.md` drafts band **D** (the work each baseline took),
`REVIEW.md` / `REVIEW-lws-server.md` (security and correctness findings).

## Short answer

`lws-server` implements the **LWS 1.0 drafts of 18 December 2026**: LWS Core and the LWS OAuth
Profile — including the OAuth 2.0 authorization baseline with RFC 9728 discovery and the realm a token is
for, the controlled-identifier
storage description (`application/cid`), whose services name the specification versions they implement,
JSON-LD in the LWS profile with each member's representations,
resource metadata as the core now organises it (linksets with read-only server links and links anchored
anywhere, sent whole as `Link` headers, and an auxiliary description resource per resource), moving
resources between containers and the notification data model —, LWS Access Requests and Grants
with the LWS ODRL Access Profile, the vocabulary, the Type Index and QUERY-based Type
Search services, the webhook notification suite, and the three current authentication suites. The
discontinued self-signed `did:key` suite is still accepted, deprecated. Where the server departs from
a draft it does so deliberately, and each departure is listed under
[Deliberate divergences](#deliberate-divergences) with its reason.

The drafts are not a Recommendation: several sections are still marked TBD or "needs to align" (and
protected resource metadata is marked at risk), the LWS JSON-LD context is not yet published at its
URL, and the Core Editor's Draft still carries editorial scaffolding. Conformance here is to the text as it stands at the baseline commit.

## Specification status

| Specification | Status at the baseline | Latest on w3.org/TR, 18 Dec 2026 | This server |
|---|---|---|---|
| [lws10-core](https://w3c.github.io/lws-protocol/lws10-core/) | Editor's Draft, 18 Dec 2026 | Working Draft **18 Dec 2026** — the baseline text (#317: Specification Versions, `conformsTo`; #325 on 15 December: a server conforms as the OAuth Profile's *resource server*; #323 on 14 December: the Metadata section) | Implemented; see below; the optional `ExposedMetadata` feature is not |
| [lws10-oauth](https://w3c.github.io/lws-protocol/lws10-oauth/) | Editor's draft (#299, 23 Nov 2026; #312, 3 Dec; #325, 15 Dec 2026: no dependency on core — `realm` in every challenge, the requested URL as the token request's `resource`, mapped to its realm) | not published (editor's draft only) | Implemented; see [Authentication](#authentication) and [Authorization](#authorization) |
| [lws10-access](https://w3c.github.io/lws-protocol/lws10-access/) | Editor's draft (#310, 3 Dec 2026; #324, 15 Dec 2026: examples in the new profile, `conformsTo` the profile's URL, an access profile MAY define its own context) | not published (editor's draft only) | Implemented; see [Access requests and grants](#access-requests-and-grants) |
| [lws10-odrl-profile](https://w3c.github.io/lws-protocol/lws10-odrl-profile/) | Editor's draft (#310, 3 Dec 2026; #324, 15 Dec 2026: a valid ODRL profile, `https://www.w3.org/TR/lws10-odrl-profile/`, with its own context) | not published (editor's draft only) | Implemented; the earlier `AccessPolicy` form still accepted (divergence 17) |
| [lws10-vocab](https://w3c.github.io/lws-protocol/lws10-vocab/) | Draft (18 Dec 2026, #317: `conformsTo` values are IRIs; 14 Dec 2026, #323: `ExposedMetadata`; 15 Dec 2026, #324: `AccessProfile`, `AccessPolicy` and the ODRL properties removed, `create` and `client` defined by the ODRL profile) | Group Note Draft 14 Jul 2026 (predates `StorageResource` and the move terms) | Terms used as defined; the context the Working Group builds from it is bundled (divergence 9) |
| [lws10-index](https://w3c.github.io/lws-protocol/lws10-index/) (was `lws10-searchindex`) | Draft, renamed 21 Sep 2026 | not published (editor's draft only) | Implemented, `QUERY` search |
| [lws10-notifications-webhook](https://w3c.github.io/lws-protocol/lws10-notifications-webhook/) | Draft (split from `lws10-notifications`, 24 Jul 2026; #317, 18 Dec 2026: its identifier, `https://www.w3.org/TR/lws10-notifications-webhook/`) | not published (editor's draft only) | Implemented |
| [lws10-authn-openid](https://w3c.github.io/lws-protocol/lws10-authn-openid/) | Draft | Working Draft **3 Dec 2026** (#315: the ID token's `aud` MUST include the client identifier) | Implemented, at the token endpoint and directly |
| [lws10-authn-saml](https://w3c.github.io/lws-protocol/lws10-authn-saml/) | Draft | Working Draft **16 Nov 2026** (wording and the example's XML only since 3 Aug) | Implemented when an IdP certificate is configured |
| [lws10-authn-ssi-cid](https://w3c.github.io/lws-protocol/lws10-authn-ssi-cid/) | Draft; DID subjects since 21 Sep 2026 | Working Draft **16 Nov 2026** (wording only since 21 Sep) | Implemented, with `did:key` and `did:web` subjects |
| [lws10-authn-ssi-did-key](https://w3c.github.io/lws-protocol/lws10-authn-ssi-did-key/) | **Discontinued** 18 Sep 2026 | Working Draft 3 Aug 2026; published as a **Discontinued Draft on 29 Sep 2026** | Credentials without a `kid` still accepted, deprecated; not advertised |

## Re-review of 18 December 2026

Re-checked on 2026-12-19 against `w3c/lws-protocol` `main` at `e72696c`, as it stood at the end of 18 December
2026 (nothing has been merged since): the core Working Draft W3C published that day
(`WD-lws10-core-20261218`) and the editor's drafts. One commit since `c7e94f0`, normative and needing code. The
authentication suites' Working Drafts are unchanged, and protected resource metadata is still at risk, so
`as_uri` stays in the challenge (`lws.oauth.legacy-challenge`).

#317 adds a section to the core's Discovery, **Specification Versions**:

| Requirement (lws10-core: Discovery, Notifications; lws10-notifications-webhook) | Before | Now |
|---|---|---|
| `conformsTo` is REQUIRED on the `StorageRoot` service and MUST contain `https://www.w3.org/TR/lws10-core/`, "identifying this version of this specification" | `StorageRoot` had none | **Code.** `"conformsTo": ["https://www.w3.org/TR/lws10-core/"]` |
| A `NotificationService` SHOULD list the URI of each notification suite it implements; the webhook suite defines its own, `https://www.w3.org/TR/lws10-notifications-webhook/` | None | **Code.** Listed |
| `conformsTo` is RECOMMENDED on every other service, "identifying the specifications that define it" | The two access services only | **Code.** `TypeIndexService` and `TypeSearchService` list `https://www.w3.org/TR/lws10-index/`, and the SPARQL service, when enabled, `https://www.w3.org/TR/sparql11-protocol/`. `lws10-index` defines no identifier yet; this is the one the core's rule gives it ("a specification published by the W3C is identified by the URI of its latest version"), from its short name, as for the webhook suite, which is not published on w3.org/TR either |
| The access services' `conformsTo` lists the access profiles supported at the endpoint (`lws10-access`, unchanged but for its example) | The ODRL profile's URL, then `lws#AccessProfile` for the earlier form | The same, but `lws#AccessProfile` **only while that form is accepted**: with `lws.access.accept-earlier-profile=false` a policy of that form is refused, and the services had still named it. `lws10-access` itself is not listed, as that specification gives the value another meaning |
| A service or capability that implements more than one version and has a `conformsTo` MUST list each | — | One version of each specification is implemented, but for the two forms of access policy, above |
| `conformsTo` is OPTIONAL on a capability; one without it follows the specification that defines its type, for the core's own the version on `StorageRoot` | None | None, unchanged: `MoveResource` is the core's. The type-only capabilities that name specifications by their editor's drafts' URLs are this server's own, older than `conformsTo`; they stay for the clients that read them, and others MUST ignore them |
| The vocabulary gives `conformsTo` an IRI range, so the JSON-LD context reads its values as IRIs; it read them as strings | The RDF renderings of the description already had IRIs, which the context contradicted | **The bundled context is the build of 18 December** (sha256 `03eb827b…`; nothing else in it changed), and a test compares the two readings (divergence 9) |
| Clients MUST process the values as URIs, and ignore URIs and types they do not recognize | — | Not applicable: this server reads no storage description |

The description's `ETag` is a digest of its content, so clients that cached it fetch the new one once.

744 unit and integration tests, 0 failures, 1 skipped (`mvn -B test`; 740 on 15 December). Run against the code
of 15 December (`87aca07`), six tests fail: the four new ones of `StorageDescriptionServiceTest` (the core's URI
on `StorageRoot`, one or more URIs on every service, the earlier access profile named only while it is accepted,
and the same IRIs through the JSON-LD context as in the RDF rendering), the context's digest in
`JsonLdContextPolicyTest`, and `storageDescriptionIsACidDocumentAtTheStorageUri` over HTTP. With the new service
and the old context, the comparison of IRIs and the digest still fail.

**Touchstone** was not run. Its master follows the drafts of 15 December (its D-0130), with no test for #317 yet.

**Open upstream pull requests** that would change what a storage server does (listed on 19 December; #305,
access tokens for services on the same origin, was closed after #325 made it moot):

| PR | Proposes | This server today |
|---|---|---|
| #338 | Terminology for Storage Resources and related concepts | Read: wording only, nothing to change |
| #260 | The index services' types in the LWS JSON-LD context | Would take a new copy of the context. Until then the context reads `TypeIndexService` and `TypeSearchService` as relative IRIs; the RDF renderings have the LWS terms |
| #284 | An HTTP Streaming notification suite | Not implemented |
| #113 | Auxiliary resources and a manifest | Not implemented; #323 defines the description resource instead |
| #96 | A Web-based controlled identifier profile for identifying agents | Not reviewed |

## Re-review of 15 December 2026

Re-checked on 2026-12-15 against `w3c/lws-protocol` `main` at `c7e94f0`, as it stood at the end of 15 December
2026: the core Working Draft W3C published that day (`WD-lws10-core-20261215`, which differs from the
14 December one only by #325's word in the core: a server conforms as the OAuth Profile's *resource server*),
and the editor's drafts. Two commits since `dee55cc`, both normative and both needing code. Protected resource
metadata is still at risk, so `as_uri` stays in the challenge (`lws.oauth.legacy-challenge`).

| Commit | Change | Effect here |
|---|---|---|
| #325 | The LWS OAuth Profile without its dependency on core. A conforming challenge MUST carry `realm` (RFC 9110 §11.5), "an absolute URI that identifies the protection space to which the requested resource belongs", to whose URI an access token is audience-restricted, beside `resource_metadata`; the `401` need no longer link to the storage. The token request's `resource` (RFC 8707) is "the requested URI that produced the 401", which the authorization server MUST map to its realm for `aud`, refusing with `invalid_target` one that belongs to no realm it issues tokens for; a client checks that `aud` includes the realm. A storage server is a *resource server* | **Code.** Every challenge carries `realm`, the storage URI, first; it had been sent only with the legacy parameters, which are now `as_uri` alone. The token endpoint maps any `resource` inside the storage — the storage URI itself, as clients of the earlier drafts send it, or any URL beneath it, compared in RFC 3986 normal form — to the realm, and refuses others, and a URL with a fragment, with `invalid_target`; it had accepted the storage URI only. `aud` was already exactly the storage URI. The storage link stays on every `401` and every read, as core's Discovery still requires |
| #324 | The LWS ODRL Access Profile as a valid ODRL profile, `https://www.w3.org/TR/lws10-odrl-profile/`. Each `access` item is an ODRL `Request` (in a request) or `Agreement` (in a grant) with a `uid`, `profile` (REQUIRED) and `permission`s of `action`, `assignee`, `assigner` (REQUIRED in a grant), `target` and `constraint`. A target is the URI of a single Storage Resource — a container's "does not apply to the resources contained within it" — or an `AssetCollection` of a container and everything beneath it, narrowed by `format` and `type` refinements, which moved out of the constraints (`client`, `purpose`, `dateTime` remain). A `create` target must be a container; through a collection, the created resource must satisfy its refinements, evaluated on "the content and metadata supplied in the request that creates it". Right operands: a string, `{"id"}` for a URI, `{"@value", "type"}` otherwise. Documents MUST include the new context `https://www.w3.org/ns/lws/odrl/v1` beside `lws/v1`; the services SHOULD list the profile in `conformsTo`. The vocabulary drops `AccessProfile` and `AccessPolicy` | **Code.** `OdrlAccessProfile` validates and enforces the new form; see [Access requests and grants](#access-requests-and-grants). Anything the profile does not define (a `prohibition`, a `duty`, a policy-level `target`) is refused rather than stored and silently not enforced, a grant's `assigner` must be its issuer, and the server mints each policy's `uid`. Refinements read a resource's `Link: rel="type"` types, not its content's `rdf:type`s; a create is judged by the resource the write will store, a replacement by what it puts in place. The earlier form is still accepted, and enforced as before (divergence 17); divergence 8 is retired, the profile now requiring a target. Both contexts are bundled: `lws/v1` the Working Group's build of 15 December (sha256 `5a7ca607…`), `lws/odrl/v1` the profile's `context.jsonld` (sha256 `23807036…`) |

**One fix the review of #324 found beyond the profile.** In owner mode, the default, a resource belongs to the
agent that creates it, and an owner may read, replace, delete and control what it owns. A grantee creating
through a `create` grant therefore became the owner of what it created — with the earlier form's container
grants as with the new single and refined targets, which it would have undone entirely: create a container
directly within the granted one, then anything beneath it; create a JPEG in a JPEG-only collection, then replace
it with anything. **Fixed**: a resource created through a grant alone belongs to its container's owner
(`Authorizer.allowsUnaided`). A grantee keeps exactly what its grants give it.

**A design review came first**, as for #323: twelve findings on #324, one fatal (the ownership above). REVIEW.md's
"Design review of #324 (2026-12-15)" lists them and what was done with each. One is recorded and not fixed: a
read grant on a single container lets an anonymous client tell, by `401` against `404`, a member it may not read
from one that is not there — the same class as the Web Access Control limitation recorded under *What the oracle
fix does NOT close*.

740 unit and integration tests, 0 failures, 1 skipped (`mvn -B test`; 729 on 14 December). Each new or
changed assertion fails against the code of 14 December (`29dbb59`, run with the new tests), 21 in all: the
nine of the new `OdrlAccessProfileTest` (validation, single and refined targets, create and modify through
refinements, constraints, visibility, and what a grantee creates belonging to the container's owner — the last
two of which also fail with only the ownership fix taken out), `theRequestedUrlIsMappedToItsRealm`,
`aClientFollowsTheChallengeToAToken` and the challenge tests of `LwsAuthorizationTest`,
`ProtectedResourceMetadataTest`, `ProtectedResourceMetadataServletTest` and `AuthenticationFilterTest`, and the
`conformsTo` check in `AccessGrantsTest`. `AccessGrantsTest`'s other tests, all of the earlier form, pass
unchanged.

**Touchstone** was not run: its master predates both changes. Its access tests use the earlier form, which is
still accepted, and its authorization tests look for the storage link, which is still sent.

## Re-review of 14 December 2026

Re-checked on 2026-12-15 against `w3c/lws-protocol` `main` at `dee55cc`, as it stood on 14 December 2026:
the text of the core Working Draft W3C published that day (`WD-lws10-core-20261214`, the editor's draft at
that commit), and the editor's drafts. Two commits since `c301ba4`: #327 adds an implementation report and
no normative text; #323 is below. The OpenID Connect, SAML and self-signed CID suites' Working Drafts are
those of 3 December, 16 November and 16 November. Protected resource metadata is still at risk, so
`as_uri`/`realm` stay in the challenge (`lws.oauth.legacy-challenge`).

#323 moved the core's "Resource metadata" text out of Operations into a new **Metadata** section and
changed what it requires:

| Requirement (lws10-core: Metadata, Read Resource, Create Resource, Discovery) | Before | Now |
|---|---|---|
| Every container and data resource has an **auxiliary description resource**, "created at the same time as the primary resource itself, and ... only deleted when the primary resource is deleted", available as `text/turtle` (MAY by negotiation); it MAY be conflated with an RDF data resource | None | **Code.** `<resource>.desc` (`DescriptionService`): RDF in a server-owned graph per resource; Turtle by default and the other RDF serializations by negotiation, each with its own `ETag` from a tag stored per version; replaced by `PUT` of any RDF media type and patched with SPARQL Update, conditionally (divergences 2 and 3); `DELETE` and `POST` `405`; read and written by whoever may read and write the resource, masked the same way; erased with the resource, carried unchanged by a move ("unaffected by the move"), `301` from its previous address. Never conflated with the resource. `.desc` is reserved |
| Read-only server-managed links: exactly one `linkset`, `describedby` (the description resource) and `https://www.w3.org/ns/lws#storage` (the storage description) in every linkset, anchored at the resource; "Any attempt by a client to modify them is an error and MUST be rejected as such by the server" | `linkset` and the storage link rendered, `describedby` an ordinary user link; server-managed links in a write silently dropped | **Code.** All three rendered; a write that states one otherwise than it is, or removes one (a merge patch `null`, a JSON Patch `remove`, a document left without it), is `409`. A `PUT` that leaves them out keeps them, and a document stated as it was read is accepted back |
| "Server implementations MAY consider as server-managed more relation types" | — | `acl`, a container's `first`/`prev`/`next`/`last`, `pim:storage` and `solid:storageDescription`, which a client's links would contradict once they are sent as headers beside the server's: `409` in any context object, ignored in a write's `Link` headers (where they are the server's own, echoed back) |
| `type`: the structural target, plus client-managed ones the server MAY restrict; `up`: exactly one (none for the root), changed only as Moving Resources says | As now | Unchanged: declared types after the structural one, nothing LWS or LDP declarable; changing `up` moves the resource |
| User-defined links "MAY be freely added or removed by clients ..., including links with anchors different from the primary resource"; every link context object has an explicit `anchor` | One context object: another anchor was `422` (merge and JSON Patch) or ignored (`PUT`, which took the first object whatever its anchor) | **Code.** Links of other anchors are stored, rendered after the resource's own context object, and written by every form (`PUT`, merge patch in document form, JSON Patch on `/linkset/n`, `set-linkset` headers). Anchors are compared in RFC 3986 normal form, so another spelling of the resource's IRI is the resource. Another anchor cannot be given `up` or a read-only link (`409`) |
| "The content of the linkset resource is a set of web links [RFC8288], with a relation type, a target, a context (or anchor), and optional target attributes" | Literal values (`"title": "x"`) accepted, an extension for the old "core metadata" (`title`, `creator`) the section no longer has | **Code.** A relation's value must be an RFC 9264 array of link targets, its type a registered name or an absolute URI, each target attribute a string or an array of strings and `{value, language}` objects (`422` otherwise). Targets are stored resolved, so a move cannot re-target a relative one. A literal stored before is kept, shown and accepted back unchanged, never sent as a header (divergence 15) |
| Read: "All responses MUST include all the links described in the associated linkset resource, as HTTP `Link` headers", the `anchor` MAY be left out for the resource itself; Prefer `PreferLinkRelations` MAY include or omit relations; atomic with the resource's state | Server-managed links and declared types, the types read in a transaction of their own | **Code.** Every link: declared types, user-defined links with their attributes (RFC 8288, RFC 8187 for non-ASCII), links of other anchors with `anchor=`, all read in the resource's own read transaction; `describedby` on every response that carries `linkset`. `Prefer` now filters a resource read's headers too, never `linkset`, `up`, `type` or the storage link, which the draft requires "In all cases" (divergence 7). A linkset whose links would not fit in a response is refused when it is written (divergence 16) |
| Create: "the server initializes system metadata for the new resource, including its linkset resource, description resource, and potentially additional auxiliary resources" | Linkset only | Both from creation (a description never written is the empty graph). A `POST`'s `Link` headers become initial metadata with their anchors and attributes; server-managed relations are ignored ("MUST NOT be overridden by client-provided links"); the rest are checked before the resource is created |
| Containment: containers contain containers and data resources; "No orphans" applies to those; auxiliary resources' lifetime is bound to another | As now | `.meta`, `.desc` and `.acl` are never members of a container |
| Capability `ExposedMetadata` (`properties`, a set of IRIs) MUST be described by a storage that exposes description properties in container representations, which then MAY carry them | — | **Not implemented** (optional): no capability, and listings carry no description properties |
| The vocabulary's `lws:ExposedMetadata` and `lws:properties` | — | The bundled context is now the Working Group's build of 14 December (sha256 `440c26e5…`, divergence 9), which scopes `properties` inside `ExposedMetadata` as `xsd:boolean` — the vocabulary's range, though the core makes the value a set of IRIs (unused here) |
| Dropped with the old section: linksets MUST advertise `GET`/`PATCH` in `Allow` and JSON Patch in `Accept-Patch`, carry an `ETag`, answer an unsupported `PUT` `405`, and preserve links a client may not modify | Satisfied | Still so; nothing relied on their being required |

**Also changed while doing this.** `Prefer: set-linkset` and a `POST`'s `Link` headers are parsed as RFC 8288
(several relation types, anchors, target attributes, RFC 8187 values) instead of by a regular expression that
kept only `<target>; rel=`, and are checked before the content is written, so a request whose linkset write
would be refused no longer leaves its content written alone. Both launchers size Jetty's response header
buffer from the new bound (at least 16 KiB); docs/deployment.md gives nginx `proxy_buffer_size 16k`. At
startup the server names resources still called `*.desc` (each keeps its address and shadows a description
until deleted) and counts linksets holding `describedby` or `acl` links clients set before they became the
server's (hidden now, dropped at the next write).

**A design review came first.** The design went to an adversarial reviewer before the linkset code was
written, as this project does: twelve findings, one fatal — header injection through stored attribute names
and values, now closed by an emitter that writes only token names, quoted and escaped values and ASCII URIs,
on every read, so stored data cannot inject either. REVIEW.md's "Design review of #323 (2026-12-15)" lists
them and what was done with each.

**Upstream inconsistencies** in the draft of 14 December, none of which changes what the server does:
- Update Resource's example still `PUT`s a linkset whose `describedby` names a schema; that link is read-only
  now and names the description, so the example's request is refused here (`409`).
- lws10-index's example searches on `describedby`; that relation is server-managed now, and the server never
  indexes those, so the search finds nothing (which the example allows: "not an error").
- The vocabulary's range for `lws:properties` is `xsd:boolean`; the core says a set of IRIs.
- The list of read-only links spells the relation `decribedBy`; RFC 8288's registered `describedby` is meant.

729 unit and integration tests, 0 failures, 1 skipped (`mvn -B test`; 701 on 3 December). Each new or
changed assertion fails against the code of 3 December (`6a3b2fe`, run with the new tests):
`theLinksetHasItsReadOnlyLinksAndRefusesEveryChangeToThem`, `everyLinkOfTheLinksetIsALinkHeaderOfItsResource`,
`everyResourceHasADescriptionResource`, `aLinksetHoldsLinksNotLiterals`,
`aLinksetIsBoundedByWhatItsResourcesHeadersCanCarry`, `linkHeadersOnPostBecomeInitialMetadata`,
`preferSetLinksetCombinedWrite` and `linksetMergePatchInTheDocumentFormItWasReadIn` in the operations
conformance tests (open, owner and unmasked-owner postures); the description's move in `MoveResourceTest`;
and two of `StoredLinksetDepthTest`'s three, rewritten because a linkset no longer holds the nested values
they grew it with (the third, a round trip, is a guard). `WebLinksTest` is new.

**Touchstone** was not run for this re-review. Its master (D-0129, 7 December) predates the drafts of
14 December, so it tests none of the new rules, and its `describedby` type-search tests
(`type-search-relation-*`), which give a resource a client-chosen `describedby`, cannot pass against a server
that, as the core now requires, refuses one.

**Merged after the baseline.** #325 and #324 (15 December); see
[Re-review of 15 December 2026](#re-review-of-15-december-2026).

**Open upstream pull requests** that would change what a storage server does (listed on 15 December):

| PR | Proposes | This server today |
|---|---|---|
| #338 | Terminology for Storage Resources and related concepts | Not reviewed |
| #324 | The access profile as a valid ODRL profile (entry types, the profile IRI, container targets, a context of its own) | Would need code, as recorded on 7 December |
| #317 | Advertise the specification versions a server supports with `conformsTo` | Merged 18 December; see [Re-review of 18 December 2026](#re-review-of-18-december-2026) |
| #305 | Access tokens for storage services on the same origin | Tokens are for this storage only (divergence 10) |
| #260 | The index services' types in the LWS JSON-LD context | Would take a new copy of the context |
| #284 | An HTTP Streaming notification suite | Not implemented |
| #113 | Auxiliary resources and a manifest | Not implemented; #323 defines the description resource instead |
| #96 | A Web-based controlled identifier profile for identifying agents | Not reviewed |

## Re-review of 3 December 2026

Re-checked on 2026-12-07 against `w3c/lws-protocol` `main` at `c301ba4`, as it stood on 3 December 2026
(nothing has been merged since): the text of the core and OpenID Connect suite Working Drafts W3C published
that day (`WD-lws10-core-20261203`, `WD-lws10-authn-openid-20261203`), the SAML and self-signed CID suites'
Working Drafts of 16 November, and the editor's drafts of the LWS OAuth Profile, the two access
specifications new that day, the vocabulary, the index services and the webhook suite; of the editor's
drafts that existed on 30 November, only the OAuth Profile changed. Protected resource metadata is still at
risk, so `as_uri`/`realm` stay in the challenge (`lws.oauth.legacy-challenge`).

| Commit | Change | Effect here |
|---|---|---|
| #315 | The OpenID Connect suite: "The `aud` claim MUST include the client identifier and any additional target audience such as an authorization server", where it said SHOULD (after OpenID Connect Core 1.0, 3.1.3.7). The client identifier is `azp`, which the suite already required | **Code.** `LwsOpenIdValidator` refuses an ID token without `azp`, or whose `aud` does not include it, before anything is fetched and whatever this storage's audience policy accepts. The token endpoint and direct presentation share the validator. Before, `aud` was checked only against the audiences this storage accepts, so a token naming this storage but not its own client was a credential, and direct presentation took a token without `azp` (the token endpoint already refused one: an access token needs a client). `lws.audience.require=false` no longer admits an ID token without `aud`, which cannot include its client; it still does so for the self-signed suites. lws-authn enforces the same rule (its R-56) |
| #312 | The LWS OAuth Profile: `subject_identifier_types_supported` lists scheme names (`"https"`, where the text suggested `"https:"`); "An authorization server MUST support the `https` subject identifier type", and the member, when present, MUST include `"https"` | Already so: the metadata lists `"https"`, `"did:key"` and `"did:web"`, and the OpenID Connect suite, always on at the token endpoint, takes `https` subjects. Divergence 11, which followed the example's `"https"` over the prose's `"https:"`, is retired: the prose now says the same |
| #310 | Core's Access Requests and Grants section, its three terms (access grant, access profile, access request) and its security and privacy considerations move into two new editor's drafts: **LWS Access Requests and Grants** (`lws10-access`: discovery, the documents and their JSON-LD, the endpoints, notifications) and the **LWS ODRL Access Profile** (`lws10-odrl-profile`: type, actions, assignee, targets, constraints). The requirements move word for word; only the endpoints' rule changes words, to "MUST conform to the rules defined in [LWS10-CORE]" | One code change: the storage description's type-only capability for the access services named the core anchor #310 removed (`lws10-core/#access-requests-and-grants`), and now names `https://w3c.github.io/lws-protocol/lws10-access/`. The ODRL profile is advertised as its text says, `conformsTo` `https://www.w3.org/ns/lws#AccessProfile` on the `AccessGrantService`, as before. [Access requests and grants](#access-requests-and-grants) cites the two documents |

**How #310 was checked.** The RFC 2119 sentences of the removed section (`lws10-core/lws-access-requests.html`
at `81768d3`) and of the two new documents were extracted and compared: 49 against 51, the same but for each
document's conformance sentence and the endpoints' reference to core. Every `<code>` token and URL of the
old section is in the new ones; only section ids differ (the new documents' boilerplate, and
`access-profile`, now the profile's own document).

Comments that cited core's Authorization section, which moved to the LWS OAuth Profile on 23 November, now cite
the profile; the commit of 30 November (`593003c`) said they did, but its diff had changed none of them.

701 unit and integration tests, 0 failures (`mvn -B test`; 698 on 30 November). Each changed assertion
fails against the previous code: `rejectsAnAudienceThatLeavesOutItsClient`, `rejectsATokenWithoutAzp` and
`refusesTokenWithNoAudienceEvenWhenAudienceIsNotRequired` in `LwsOpenIdValidatorTest`, the `lws10-access`
capability in `StorageDescriptionServiceTest`, and the `416` below.

**Touchstone.** Touchstone master `f236958` (D-0127 and D-0128: the specifications of 3 December, 262
server tests, the access tests in a module of their own) ran on this machine against this branch, built
from a clean clone into the `lws-server` target image, behind the router with alice's `did:key` as owner,
as `run-all.sh` sets it up (`--project lws-srv1203 --no-build lws-server`). Run `3a7915ea`, at `5e7735e`
before the fix below: **234 passed, 2 failed (both SHOULD), 26 inapplicable**, conformant. The new MUST,
`authz-metadata-subject-identifier-types-include-https`, passes. Both failures are tests Touchstone added on
1 December (D-0121, D-0122), after the 30 November run, and neither depends on this re-review:

- `core/moving#move-preserves-identifier` asks every storage that moves data resources to keep the moved
  resource's identifier. This one gives it a new identifier and answers `301` from the old one, as its
  capability says (divergence 13), which the SHOULD allows.
- `core/data_resources#error-problem-details-416`: an unsatisfiable range was answered `416` with the
  resource's own `Content-Type` and no body, where every other error is RFC 9457 problem details, as the
  core's status table asks. **Fixed**: the `416` carries problem details. `byteRangeRequestsAreSupported`
  asserts it in the open, owner and unmasked-owner postures, and fails in all three without the fix.

Run `39ff04ee`, at `e116443` with the fix, set up the same way: **235 passed, 1 failed (SHOULD,
`move-preserves-identifier`), 26 inapplicable**, conformant. The 26 inapplicable tests, the same in both
runs, depend on configuration or on optional behaviour: each member lists one representation (2);
a grant on a container reaches its members (3); a refused read is masked as `404`, and a container asked
for as an image gets its listing, so no `403` or `406` to check (2); `PUT` without a condition is `428`
(divergence 3, 2); a linkset is served only as `application/linkset+json`, and takes `PUT` (2); moves do not
preserve identifiers, include containers, and are advertised (3); no harness-issued tokens (4) and no SAML
trust (3) are declared; pages hold four items (1); deliveries are not batched (1); and a type search names
no `Content-Location`, takes no SPARQL and adds no `modified` to its items (3).

**Open upstream pull requests** that would change what a storage server does (not part of the
specifications as of 3 December; listed on 7 December):

| PR | Proposes | This server today |
|---|---|---|
| #325 | The LWS OAuth Profile without its dependency on core: the `WWW-Authenticate` `realm` parameter, not the `rel="…lws#storage"` link, identifies the access token's audience; a client asks with `resource={requested URL}`, which the authorization server maps to a realm, and checks that `aud` includes it | The challenge carries `realm`, the storage URI, after `resource_metadata` while `lws.oauth.legacy-challenge` is on, and tokens are for the storage URI (divergence 10); the storage link would no longer be what a client asks for |
| #324 | The access profile as a valid ODRL profile: each entry an ODRL `Request` or `Agreement`; the profile identified by `https://www.w3.org/TR/lws10-odrl-profile/`; `assigner` on every permission of an Agreement; a container `target` covering only the container unless it is an `AssetCollection`; a JSON-LD context of its own, `https://www.w3.org/ns/lws/odrl/v1` | Would need code: the profile IRI in `conformsTo`, the entry types, container targets (a container `value` covers everything beneath it today), and a new bundled context |
| #323 | A "Metadata" section that reorganises the core's text on resource metadata | Merged 14 December; see [Re-review of 14 December 2026](#re-review-of-14-december-2026) |
| #317 (draft) | Advertise the specification versions a server supports with `conformsTo` | Only `AccessGrantService` names a profile in `conformsTo` |
| #305 | Access tokens for storage services on the same origin | Tokens are for this storage only (divergence 10) |
| #260 | The index services' types in the LWS JSON-LD context | Would take a new copy of the context |
| #284 (draft) | An HTTP Streaming notification suite | Not implemented |
| #113 | Auxiliary resources and a manifest | Not implemented |
| #96 | A Web-based controlled identifier profile for identifying agents (`ident-cid-web`) | Not reviewed; subject documents are read as CID documents, JSON first |

## Re-review of 30 November 2026

Re-checked on 2026-12-01 against `w3c/lws-protocol` `main` at `81768d3`, as it stood on 30 November 2026:
the text of the core Working Draft W3C published on 23 November (`WD-lws10-core-20261123`), the
authentication suites' Working Drafts of 16 November (wording, and terms taken from the new LWS OAuth
Profile), and the editor's drafts of the LWS OAuth Profile, the vocabulary, the index services and the
webhook suite. Nothing was published on 30 November itself. Protected resource metadata is still at risk,
so `as_uri`/`realm` stay in the challenge (`lws.oauth.legacy-challenge`).

| Commit | Change | Effect here |
|---|---|---|
| #307 | JSON-LD in the LWS profile, `application/ld+json; profile="https://www.w3.org/ns/lws/v1"`, replaces `application/lws+json` wherever the drafts named it: container representations (the one media type a server MUST honour on a container), subscription requests and responses, webhook deliveries, the access request and grant services, and the index services' default `ContainerPage`. A server MUST include the profile parameter in `Content-Type` | **Code.** `RdfFormats.LWS_JSONLD` is the canonical container variant: `application/ld+json` with or without the profile, a wildcard or no `Accept` gets the JSON-LD page with the profile in `Content-Type` (it had echoed the profile only when asked). Subscriptions, access entries, search results and deliveries are sent in it; `Accept-Post` names it first. A client that ranks `application/lws+json` strictly highest still gets the same body under that name, and the services still accept `application/lws+json` and `application/json` bodies (divergence 14). The search index answers `406` only when none of the JSON family is acceptable |
| #306 | The storage description is `application/cid` (CID 1.0's media type) instead of `application/lws+cid` | **Code.** `StorageDescriptionResponder` answers `application/cid`, and `application/lws+cid` only to a client that ranks it strictly highest; `ld+json`, `json` and RDF as before |
| #277 | A data resource's contained resource description MUST include `representations`, a list of representation descriptions with `format` (MUST) and `size` (SHOULD); it MUST describe the representation in the media type the resource was last created or replaced with, and MAY describe others the server can produce by content negotiation. The vocabulary adds `lws:Representation` and `lws:representations`, and the context scopes `format` and `size` inside `representations` | **Code.** A data resource member carries `"representations": [{"format", "size"}]`, the one representation the server keeps, and no longer a `format` and `size` of its own; members of the access services describe their JSON-LD. The RDF of a page has the representation as a blank node, through the new bundled context (divergence 9). RDF sources could list their other serialisations; they do not yet |
| #299 | Core's Authentication and Authorization sections move, with their numbering, into a new **LWS OAuth Profile** (`lws10-oauth`). Core gains "a storage server MUST conform to the LWS OAuth Profile" and allows additional authorization mechanisms | No behaviour change: [Authentication](#authentication) and [Authorization](#authorization) now cite the profile; direct credential presentation (divergence 4) is such an additional mechanism |
| #301 | The token-validation example names `invalid_token` alone | Already what a refused token gets |
| #293 | Editorial | None |
| #316, #319 | Tooling (example checks, dependencies) | None |

The bundled LWS context is the Working Group's build of 30 November (sha256 `e9cbd524…`, divergence 9):
`JsonLdContextPolicyTest` pins it, and `ContainerProfileTest` checks that every RDF representation of a
container is isomorphic to its JSON-LD, now with a representation per data resource. 698 unit and
integration tests, 0 failures (`mvn -B test`).

**Touchstone.** Touchstone master `aeeff3c` (D-0115: the same specifications, 221 tests, the LWS OAuth
Profile catalogued on its own) ran on this machine against this branch's jar, the storage on loopback with
alice's `did:key` as owner, as `run-all.sh` sets up its `lws-server` target. Run `dedd2da9`: **207 passed,
0 failed, 14 inapplicable**, conformant. The 14 inapplicable tests depend on configuration, as on
9 November: linkset `PUT` is supported; moves do not preserve identifiers and include containers; the
target declares no harness-issued tokens and no SAML trust; bob's read of a container reaches its members;
pages hold four items; and a type search names no `Content-Location`. The same definitions against
master's jar (`97e8ace`, the 9 November baseline), set up the same way: run `4f0d7f59`, **117 passed,
11 failed (9 MUST), 93 inapplicable**. The failures are this re-review's changes: the storage description's
media type (three tests), the members' representations (`getContainer-containmentIntegrity`,
`contained-resource-format`, the new `contained-resource-format-after-replace`, and the SHOULD on `size`),
the Turtle in the profile (no representation in it), an access grant's `Content-Type`, and the move test
and the MAY on filtered listings that depend on the description. Of the inapplicable tests, 79 more than
here are so because their preconditions read services and capabilities from a description the old jar
does not serve as `application/cid`.
(A first run with the server's data on the Windows drive, `/mnt/e`, timed out on 44 tests and is not
counted.)

**Open upstream pull requests** that would change what a storage server does (not part of the
specifications as of 30 November):

| PR | Proposes | This server today |
|---|---|---|
| #317 | Advertise the specification versions a server supports with `conformsTo` | Only `AccessGrantService` names a profile in `conformsTo` |
| #315 | The OpenID suite's ID token `aud` MUST include the client ID | Not reviewed |
| #312 | Requirements on `https` agent identifiers | Not reviewed |
| #310 | Access requests and grants extracted from the core into a specification of their own | Would move the requirements under [Access requests and grants](#access-requests-and-grants) |
| #305 | Access tokens for storage services on the same origin | Tokens are for this storage only (divergence 10) |
| #260 | The index services' types in the LWS JSON-LD context | Would take a new copy of the context |
| #284 | An HTTP Streaming notification suite (draft) | Not implemented |
| #113 | Auxiliary resources and a manifest | Not implemented |

## Re-review of 9 November 2026

Re-checked on 2026-11-09 against `w3c/lws-protocol` `main` at `db64f56`, the text of the core and SAML
Working Drafts W3C published that day (`WD-lws10-core-20261109`); the core Working Draft of 23 October
carried #263 alone. The OpenID and SSI-CID suites are still the Working Drafts of 15 October, and the
vocabulary, index and webhook drafts did not change. Protected resource metadata is still marked at
risk, so `as_uri`/`realm` stay in the challenge (`lws.oauth.legacy-challenge`).

| Commit | Change | Effect here |
|---|---|---|
| #263 (23 Oct) | A create in a container that does not exist is no longer "MUST return a 404 error status unless another status code is more appropriate". The create operation reports the **Target Not Found** outcome (now a defined term), and an example shows its `404`. The status table gains `401` Unknown Requester (`WWW-Authenticate` says how to authenticate), `403` Not Permitted and `404` Target Not Found, each with optional RFC 9457 details. A server that does not want to reveal whether a resource exists to a client not permitted to access it MAY answer `404` for `403`. A note says a create adds a resource to one existing container, so several levels of containers take one create each | **One fix.** For the storage's owner, `POST` and `PUT` into a missing container already answered `404` with RFC 9457 details and created nothing on the way, but only because masking (below) hid a `403`. The servlet refuses a write before reading its body; the owner authorizer allows nothing on an IRI with no stored resource; and the refusal it raised was the forbidden one. So in open mode, where nothing needs authentication, every create in a missing container was `401`, and with `lws.mask-forbidden-as-not-found=false` the owner was told `403`. The pre-body check now refuses a write into a container that is not there as absent, as the service does, so the answer is `404` wherever the client may know; an anonymous client of a closed storage is still `401`, as for any resource it may not read. The rest held: errors are RFC 9457 problem details, a `401` carries the challenges and the storage link, and a client without Read is told `404` for `403` (`lws.mask-forbidden-as-not-found`, default on since the August remediation), which the new MAY covers. New test `createInAMissingContainerIsTargetNotFound` (the core's example and the note), run in the open, owner and new unmasked-owner (`OperationsConformanceUnmaskedOwnerTest`) postures; without the fix it fails in two of them, `401` and `403` |
| #281 (9 Nov) | Section references made dynamic; the IANA registrations cite the core's Authorization section instead of "Section 5 of LWS-Auth" | None |
| #298 (9 Nov) | The SAML example's closing `</ds:Signature>` | None |
| #300, #302 | The preview's TODO link, CI actions | None |

**Touchstone.** Touchstone master `14f315e` (D-0111, the same editions: 219 tests, the two
create-in-missing-container tests retired with the keyword) ran against this server's master
`aef56f2`, before the fix, on vulcan's `docker-lws-server` target the same day. Run `41876d7c`: 204
passed, 0 failed, 15 inapplicable, conformant, test for test as under the 19 October definitions.
`status-404-instead-of-403` (MAY) and `error-rfc9457-problem-details` (SHOULD) pass. Touchstone
plays the owner with masking on, so it could not see the fault above. The 15 inapplicable tests
depend on configuration: linkset `PUT` is supported; moves do not preserve identifiers and include
containers; the target declares no harness-issued tokens and no SAML trust; bob's read of a
container reaches its members; pages hold four items; a type search names no `Content-Location`;
and bob's subscriptions from earlier runs fill two pages.

**The LWS test suite.** `lws-contrib/lws-test-suite` was reset on 19 October. At `7a2ba98` it is one
manifest, `lws10/manifest.ttl`, of 39 declarative HTTP tests for a storage that needs no
authentication (contributed with LWS.net), and it has no runner. It was run in open mode with a
small interpreter of its vocabulary. Before the fix, 37 passed and 2 failed:
`createInMissingContainerReturnsNotFound` (`401`, the fault above) and
`deleteReturns999IntentionallyFailing`, which asserts status 999 on purpose. After the fix, 38
passed and only the deliberate failure remained.

**The bundled context's bytes.** A checkout with `core.autocrlf=true` (Windows git) had rewritten
`contexts/lws-v1.jsonld` with CRLF line endings. A jar built from such a tree carries a file that is
not the Working Group's build (sha256 `193f5cb4…` for `b2dda589…`, divergence 9), and
`JsonLdContextPolicyTest` fails. `.gitattributes` now leaves the bundled contexts' line endings alone.

**Open upstream pull requests** that would change what a storage server does (not part of the
specifications as of 9 November):

| PR | Proposes | This server today |
|---|---|---|
| #299 | The core's OAuth sections extracted into a separate, required `lws10-oauth` profile | Would move the requirements cited under [Authorization](#authorization); not yet reviewed for behaviour changes |
| #277 | Media type and size per representation in container listings | One `format` and one `size` per item |
| #260 | The index services' types in the LWS JSON-LD context | The bundled context is the Working Group's build of `vocabulary.yml` (divergence 9); would take a new copy |
| #301 | `invalid_token` in the token-validation example | Already what a refused token gets |
| #284 | An HTTP Streaming notification suite (draft) | Not implemented |
| #113 | Auxiliary resources and a manifest | Not implemented |

## Re-review of 19 October 2026

Re-checked on 2026-10-19 against `w3c/lws-protocol` `main` at `9a08ff6`, the text of the core Working
Draft W3C published that day (`WD-lws10-core-20261019`), and the authentication suites' Working Drafts
of 15 October. Touchstone run `3c0421aa` (Touchstone's D-0100 baseline, the same day) found the three
normative changes before any code moved: 13 MUST failures, every one of them one of these.

| Commit | Change | Effect here |
|---|---|---|
| #256 (RFC 9728) | A `401`'s conforming challenge MUST carry `resource_metadata`, the URL of the **protected resource metadata** of the requested resource (RFC 9728), and the response MUST link to the storage (`rel="…lws#storage"`, a SHOULD before). The metadata MUST name at least one authorization server (`authorization_servers`), and its `resource` is the URL requested. `as_uri` and `realm` are gone. The token request's `resource` MUST be the storage the `Link` names, the token's `aud` MUST include it, and a storage now checks that `aud` *includes* its URI (it was "exactly one value"). Clients check that the metadata URL and the storage root are on the origin they asked and that `resource` is the URL they asked | Every challenge (`Bearer`, `DPoP`, `SAML2`, a DPoP nonce challenge and every refused token) carries `resource_metadata` first. The new endpoint `/.well-known/oauth-protected-resource<path>` answers for any path, stored or not, without authentication: `resource` the URL requested character for character, `authorization_servers` the embedded issuer then `lws.oauth.trusted-issuers`, plus `bearer_methods_supported` and the DPoP members RFC 9728 defines. `as_uri` and `realm` still follow `resource_metadata` for clients of the earlier drafts (the draft allows other parameters) unless `lws.oauth.legacy-challenge=false`. An access token whose `aud` includes the storage among other values is accepted; the embedded server still issues exactly one. Token exchange already required the storage URI as `resource` |
| #253 | Only `application/lws+json` MUST be honoured on a container; `ld+json` and `json` are no longer its equivalents. The URI `https://www.w3.org/ns/lws/v1` identifies the **LWS profile**: a client names it in the `profile` parameter of an RDF media type, and the server then MUST answer RDF isomorphic to the `lws+json` representation of the same container state and page, naming the profile in `Content-Type`, or not select that type | A container's RDF is now the `lws+json` document of the same page read as JSON-LD, so it is isomorphic by construction, and paginated, tagged and conditional exactly as the JSON is. It was the whole membership, unpaginated, with statements the JSON does not make (`lws:storage`, the container's `dcterms:modified`) and without the members' format, size and modified time, so Touchstone's `container-lws-profile-*` tests failed. Turtle, N-Triples, RDF/XML, TriG and (new, for containers) N-Quads; `ld+json` with the profile gets the `lws+json` body. The profile is echoed in `Content-Type` when asked for; a range naming another profile matches nothing. The subscription list and the access request and grant endpoints negotiate the same way; the type index and type search are not containers and never claim the profile. `ld+json` and `json` are still served. The context is bundled (divergence 9) |
| #237 | A client **moves** a resource by changing the `up` link in its linkset with JSON Patch. A storage that allows it MUST describe a `MoveResource` capability (`appliesTo`, default data resources only; `preservesIdentifier`), and one that does not MUST refuse the change. The destination must be an existing container; a move is atomic, needs delete on the resource (recursively for a container) and create in the destination, refuses cycles, and keeps content and user metadata. A storage that does not preserve the identifier answers `200` with the updated linkset and `Content-Location`, and SHOULD answer the previous identifiers with `301`. A move is announced as one `Move` activity with `origin` and `target` | Implemented; see [Moving resources](#moving-resources). Identifiers here are derived from the containment hierarchy, so the capability says `preservesIdentifier: false` (divergence 13) and applies to data resources and containers by default (`lws.move.applies-to`, divergence 12). An `up` change used to be dropped as a server-managed link and answered `204` with nothing moved, which Touchstone's `move-refused-without-capability` caught |
| #264, #275, #269, #270, #271, #273 | Wording, examples and the SAML example's XML | None |
| #265, #268, #274 | Vocabulary: specification links, URI terminology, the move terms and `AccessRequest` | The move terms are used as defined |

## Re-review of 5 October 2026

Re-checked on 2026-10-05 against `w3c/lws-protocol` `main` at `ef02548`, the text of the core Working
Draft W3C published that day (`WD-lws10-core-20261005`). The other Working Drafts on w3.org/TR, and
`lws-contrib/lws-test-suite` (still `b8cb134`), had not changed.

| Commit | Change | Effect here |
|---|---|---|
| #255 (5 Oct) | Servers MUST support and advertise **JSON Patch** (RFC 6902, `application/json-patch+json`) as the baseline patch format, for `PATCH` on resources and on linksets, replacing JSON Merge Patch and its citation of RFC 7386 (which RFC 7396 obsoletes). The storage description example lists JSON Patch first; merge patch stays an optional alternative | JSON Patch was already accepted and advertised, on JSON resources and linksets. On a linkset, though, it was applied to the relation map the links are stored as, so a patch of the document a `GET` returns (`/linkset/0/license`) answered `409`; Touchstone run `4d7187f2` found it (`linkset-patch-json-patch`, and the `describedby` type-search tests). Such a patch is now applied to the document, its result checked as a linkset document for the resource (`422` otherwise); a patch addressing the relations directly still applies to the map. `Accept-Patch` and `PatchSupport` list JSON Patch first. Refused on RDF resources, as merge patch is (divergence 2) |

## Re-review of 28 September 2026

Re-checked on 2026-09-30 against `w3c/lws-protocol` `main` at `9b03b32` (28 September 2026), the
Working Drafts then on w3.org/TR, and the W3C namespace documents.

**Nothing normative changed.** Four commits landed after the baseline, and none touches a
specification's normative text:

| Commit | Change | Effect here |
|---|---|---|
| #251, #252 (23 Sep) | The discontinued `did:key` suite's Discontinued Draft snapshot, dated 29 September: styling, and a note saying the SSI-CID suite subsumes it | None; divergence 5 stands |
| #213 (25 Sep) | The README links the [LWS 1.0 test suite](https://github.com/lws-contrib/lws-test-suite) | None; see below |
| #248 (28 Sep) | Wiki notes on the HTTP `QUERY` method (RFC 10008) | None; Type Search already uses `QUERY` |

The Working Drafts of Core and the SSI-CID suite published on 21 September were built from `2b130c2`
and `3ddc642`. Nothing under `lws10-core/` differs between those two commits, so what is published is
the baseline text. The LWS JSON-LD context (`https://www.w3.org/ns/lws/v1`) still answers `404`, so
divergence 9 stands.

**The test suite cannot be used to check conformance yet.** `lws-contrib/lws-test-suite` is at
`b8cb134` (20 September). As committed, several of its manifests have broken references and cannot
be loaded. Its tests also encode the pre-core drafts: a `storageDescription` link, the description as
`lws+json`, `200` from `DELETE`, and the `id_token` type for `did:key`. A server that follows the
Working Draft fails those tests. Once the suite follows the Working Draft, running it here is the
next conformance check.

**Open upstream pull requests.** These are not part of the specifications as of 28 September.
They are listed here because each would change what a storage server does:

| PR | Proposes | This server today |
|---|---|---|
| #255 | JSON Patch (RFC 6902) replaces JSON Merge Patch as the baseline `PATCH` format, for resources and linksets | **Merged 5 October**; see [Re-review of 5 October 2026](#re-review-of-5-october-2026). The answer recorded here, that linksets already took it, held only for patches written against the stored relations |
| #253 | The LWS container shape is required only for `application/lws+json`, no longer for plain `ld+json`/`json` | **Merged 19 October**, with the LWS profile; see [Re-review of 19 October 2026](#re-review-of-19-october-2026) |
| #241 | Create into a missing container: `404` explicitly, with no intermediate containers | Already the case |
| #237 | Moving a resource by `PATCH`ing its `up` link | **Merged 19 October**; implemented, see [Moving resources](#moving-resources) |
| #162 | WebSocket and Server-Sent Events notification channels | Not implemented |

## What changed since the previous baseline

Each spec change after the server's first commit (14 June 2026) that bears on a storage server, and
what the server does about it now.

| Spec change | What it requires | Now |
|---|---|---|
| Authorization (Dec 2025, #45; clarified 18 Jun, #169) | OAuth 2.0 baseline: a storage server validates access tokens from a trusted authorization server; a `401` carries `as_uri` and `realm`; the AS publishes metadata at `/.well-known/lws-configuration` and supports token exchange | **Implemented** — it predates the server but had not been: an embedded authorization server (token exchange, RFC 9068 tokens, metadata, JWKS), access-token validation for it and for trusted external servers, and the challenge. Direct credential presentation kept as an additional mechanism |
| #179 (20 Jul) — `QUERY` replaces `GET`/`POST` search | Type Search is an HTTP `QUERY` (RFC 10008) with an `application/lws-query+json` body; `Accept-Query`; `400`/`415`/`406`/`422`/`404` | **Implemented**; the old `GET`/`POST` forms removed |
| #185 (24 Jul) — notification data model in core | `Notification` envelope with `storage` and `activity`; array `type`s; `target`/`origin`; `application/lws+json` requests, responses and deliveries | **Implemented** |
| #183 (27 Jul) — storage description as a CID document | `application/lws+cid`; `@context` `[cid/v1, lws/v1]`; `id` the storage URI; a mandatory `StorageRoot` service; `rel="…lws#storage"` on every `GET`/`HEAD`; the storage URI answers with the description | **Implemented** — the storage URI is the root container's (see divergence 1) |
| #190 (3 Aug) — conneg consolidated into the media type section | `lws+json`, `ld+json`, `json` equivalent for containers, `Content-Type` echoed, `Vary: Accept` | Already so |
| #187, #203, #199, #218 (3–21 Aug) — context, ACL references, access-request terms | Editorial / terminology | No behaviour change |
| #221 (10 Aug) — `subject_token_types_supported` | AS metadata member | **Implemented** |
| #224 (21 Aug) — `Slug` no longer mentioned | The identity hint is abstract | `Slug` still honoured as the hint |
| #219 (21 Aug) — Activity Streams terms replaced | `mediaType` → `format` (container items and the access-profile operand); `totalItems`/`items` LWS terms; `dcterms:modified` | **Implemented**; the `mediaType` operand still read in stored grants |
| #228 (14 Sep) — ETag requirements | `ETag` on `GET`/`HEAD` of resources and linksets (RFC 9110) | Already so |
| #229 (18 Sep) — did:key suite discontinued | The SSI-CID suite subsumes it | did:key subjects validated by SSI-CID; kid-less did:key credentials accepted, deprecated; capability dropped |
| #234 (21 Sep) — `lws:StorageResource` | The class, and the access-target matcher that matches any Storage Resource | **Implemented** — target matchers are now enforced (they were ignored) |
| #244 (21 Sep) — CID context in the webhook snippet | The signing key is a `verificationMethod` of the storage description, referenced from `authentication`; `keyid` is its id | **Implemented** |
| #249 (21 Sep) — `lws10-index` | Rename | Capability URL updated |
| #227 (21 Sep) — `subject_identifier_types_supported` | AS metadata member | **Implemented**: `https`, `did:key`, `did:web` |
| #233 (21 Sep) — SSI-CID supports DID URIs | DID documents are CID documents | **Implemented** for `did:key` (local) and `did:web` (HTTPS) |
| #255 (5 Oct) — JSON Patch the baseline | `application/json-patch+json` on resources and linksets, advertised first | **Implemented**; on a linkset it addresses the document a `GET` returns |
| #256 (19 Oct) — RFC 9728 for discovery | `resource_metadata` in place of `as_uri`/`realm`; protected resource metadata naming the authorization servers; the token's `resource` and `aud` are the storage the `401` links to; `aud` *includes* the storage | **Implemented**; `as_uri`/`realm` still sent too unless `lws.oauth.legacy-challenge=false` |
| #253 (19 Oct) — the LWS profile | Only `lws+json` required on containers; RDF in the profile isomorphic to it, the profile in `Content-Type` | **Implemented**; container RDF derived from the `lws+json` page |
| #237 (19 Oct) — moving resources | `MoveResource`; an `up` change moves the resource or is refused; atomic, authorized as delete + create; `Move` activity | **Implemented**, `preservesIdentifier: false` |
| #263 (23 Oct) — Target Not Found | A create in a missing container is the *Target Not Found* outcome, `404`; the status table's `401`/`403`/`404`; `404` MAY stand for `403` | **Fixed**: the pre-body check had answered it `401` in open mode and `403` to an unmasked owner |
| #307 (23 Nov) — JSON-LD in the LWS profile | `application/ld+json; profile="https://www.w3.org/ns/lws/v1"` replaces `application/lws+json` for containers, subscriptions, deliveries, access endpoints and the index services; the profile parameter in `Content-Type` | **Implemented**; `application/lws+json` still answered to a client that prefers it (divergence 14) |
| #306 (23 Nov) — `application/cid` | CID 1.0's media type for the storage description, replacing `application/lws+cid` | **Implemented**; `application/lws+cid` still answered when a client prefers it |
| #277 (23 Nov) — representations | A data resource's description lists `representations`, each with `format` (MUST) and `size` (SHOULD), including the one in the media type last created or replaced with | **Implemented**: the one stored representation, as a blank node in RDF |
| #299 (23 Nov) — the LWS OAuth Profile | Core's Authentication and Authorization sections move, with their numbering, into `lws10-oauth`, which a server MUST conform to; additional authorization mechanisms MAY be supported | No behaviour change: the requirements under [Authentication](#authentication) and [Authorization](#authorization) are the profile's now |
| #310 (3 Dec) — access requests and grants leave the core | Core's Access Requests and Grants become `lws10-access` and `lws10-odrl-profile`, word for word | **Implemented** as before; the storage description's capability for the access services names `lws10-access` instead of the removed core anchor |
| #315 (3 Dec) — the client in an ID token's `aud` | The OpenID suite: `aud` MUST include the client identifier (`azp`), where it SHOULD | **Implemented**: an ID token without `azp`, or whose `aud` leaves it out, is refused, at the token endpoint and directly |
| #312 (3 Dec) — `https` subject identifiers | An authorization server MUST support the `https` subject identifier type; `subject_identifier_types_supported` lists scheme names and, when present, MUST include `"https"` | **Implemented** already: `["https", "did:key", "did:web"]`; divergence 11 retired |
| #323 (14 Dec) — Metadata | An auxiliary description resource per resource (`text/turtle`); read-only `linkset`, `describedby` and storage links whose modification MUST be refused; user-defined links with any anchor; every linkset link a `Link` header of its resource; optional `ExposedMetadata` | **Implemented**, but for the optional `ExposedMetadata`; see [Re-review of 14 December 2026](#re-review-of-14-december-2026) |
| #325 (15 Dec) — the OAuth Profile without core | `realm` in every challenge, the token's audience; the token request's `resource` the URL requested, mapped by the AS to its realm (`invalid_target` otherwise); a client checks `aud` includes the realm | **Implemented**; see [Re-review of 15 December 2026](#re-review-of-15-december-2026) |
| #324 (15 Dec) — the access profile as an ODRL profile | Policies as ODRL `Request`/`Agreement` with `permission`s; single-resource targets and refined asset collections; the profile's URL in `profile` and `conformsTo`; a context of its own | **Implemented**; the earlier form still accepted (divergence 17); divergence 8 retired |
| #317 (18 Dec) — specification versions | Services name the versions of the specifications they implement in `conformsTo`: REQUIRED on `StorageRoot`, with `https://www.w3.org/TR/lws10-core/`; RECOMMENDED elsewhere; the webhook suite's identifier; `conformsTo` values IRIs in the context | **Implemented** on every service; see [Re-review of 18 December 2026](#re-review-of-18-december-2026) |

## LWS Core

The requirements under Authentication and Authorization are the LWS OAuth Profile's (`lws10-oauth`) since
#299 (core Working Draft of 23 November 2026); core requires a server to conform to the profile, and allows
additional authorization mechanisms (divergence 4 is one).

### Authentication

- **Credential data model.** Every suite yields a subject, issuer and client; a credential must be
  signed (`alg: none` is refused everywhere) and, for the JWT suites, audience-bound
  (`lws.audience`, and at the token endpoint the authorization server itself).
- **Token type identifiers.** `urn:ietf:params:oauth:token-type:id_token` (OpenID),
  `…:jwt` (self-signed CID), `…:saml2` (SAML), as the token endpoint's `subject_token_type`.

### Authorization

| Requirement | Implementation |
|---|---|
| `401` with a conforming challenge: `realm` (RFC 9110 §11.5), the protection space's absolute URI and the token's audience (MUST since #325), and `resource_metadata` (RFC 9728 §5.1), the metadata URL of the resource requested | `Bearer realm="<storage URI>", resource_metadata="<origin>/.well-known/oauth-protected-resource<base path><path>[?query]"` (and `DPoP`, with its `algs`, and `SAML2` when SAML is configured); then `as_uri` for clients of earlier drafts unless `lws.oauth.legacy-challenge=false`; `error` when a token was refused |
| `Link rel="…lws#storage"` on a `401` (MUST from #256 until #325 removed the OAuth Profile's dependency on core) | Still sent: core's Discovery has every read link to its storage, and clients of earlier drafts take the `resource` from it |
| Protected resource metadata (RFC 9728) with `resource` and at least one `authorization_servers` entry | `/.well-known/oauth-protected-resource<path>`, the same document for every path, no authentication: `resource` the URL requested, `authorization_servers` the embedded issuer then the trusted ones, `bearer_methods_supported`, `dpop_signing_alg_values_supported`, `dpop_bound_access_tokens_required`. `404`, and no `resource_metadata`, on a storage that names no authorization server (configuration warns) |
| AS metadata at `/.well-known/lws-configuration` (RFC 8414) | Embedded AS; `subject_token_types_supported`, `subject_identifier_types_supported` |
| Token endpoint supports token exchange; `resource` required (RFC 8707): the URL that produced the `401`, which the AS maps to its realm, refusing one in no realm it serves with `invalid_target` (#325; the storage the `401` linked to before); `subject_token` validated | `<system-prefix>/token`; a `resource` inside the storage (the storage URI or any URL beneath it, in RFC 3986 normal form) gets a token for the realm, the storage URI; any other, or one with a fragment, is `invalid_target` |
| Access token per RFC 9068 with `sub`, `iss`, `client_id`, `aud` (including the realm URI; the storage before #325), `exp` (≤ 300 s recommended), `iat`, `jti` | `ES256`, `typ: at+jwt`, `aud` exactly the storage URI, 300 s by default, never longer than the credential; DPoP binding (`cnf.jkt`) on request |
| Error responses per RFC 6749 §5.2 | JSON `error`/`error_description`, `Cache-Control: no-store` |
| Storage validates signature (keys from `jwks_uri`, cached, rotation), issuer, audience (includes the storage URI; "exactly one value" before #256), `exp`/`nbf`/`iat` | `AccessTokenValidator`; external issuers via their `/.well-known/lws-configuration` |
| Presentation with `Authorization: Bearer` (RFC 6750) | Yes, and `DPoP` (RFC 9449) |

### Discovery

| Requirement | Implementation |
|---|---|
| Storage description is a CID document: `id` the storage URI, `type` `Storage`, `service` with a `StorageRoot`, optional `capability` | Yes |
| `conformsTo` on `StorageRoot` with `https://www.w3.org/TR/lws10-core/` (MUST); on other services, the specifications that define them (SHOULD); every version implemented (#317) | On every service: the core's, the webhook suite's, `https://www.w3.org/TR/lws10-index/`, the access profiles', and SPARQL 1.1 Protocol's when that endpoint is on |
| `application/cid` (#306; `application/lws+cid` before); `@context` starting `cid/v1`, `lws/v1` | Yes; `application/lws+cid` when a client prefers it, `ld+json`, `json` and RDF by negotiation |
| Every `GET`/`HEAD` of a Storage Resource links `rel="…lws#storage"` to the storage | Resources, linksets, ACLs, the subscription and access containers |
| Requests for the storage URI return the description | Yes — `/`, unless a container representation is asked for (divergence 1) |
| A storage that lets clients change the `up` link describes a `MoveResource` capability (`appliesTo`, `preservesIdentifier`) | `{"type": "MoveResource", "appliesTo": [<lws.move.applies-to>], "preservesIdentifier": false}`, in every rendering; none when moving is off |
| A storage that exposes description properties in container representations describes an `ExposedMetadata` capability with its `properties` (#323) | Not applicable: none are exposed, and none is described |

### Containers, operations and metadata

| Requirement | Implementation |
|---|---|
| Container representation: `id`, `type`, `totalItems`, `items`; items with `id`, `type`, `modified`, and for a data resource `representations` (MUST, #277), each with `format` (MUST) and `size` (SHOULD), describing the representation in the media type last created or replaced with | Yes: one representation, the stored one, with its `format` and `size`; item `type` also names declared types |
| JSON-LD in the LWS profile, `application/ld+json; profile="https://www.w3.org/ns/lws/v1"`, honoured; the profile parameter in `Content-Type`; `Vary: Accept` | Yes, for `application/ld+json` with or without the profile and for wildcards; `application/lws+json` and `json` still served with the same body to a client that prefers them (divergence 14) |
| LWS profile in RDF: an RDF media type with `profile="https://www.w3.org/ns/lws/v1"` is answered RDF isomorphic to the JSON-LD of the same state and page, with the profile in `Content-Type` | Yes: Turtle, N-Triples, RDF/XML, TriG and N-Quads, derived from the JSON-LD page with the bundled context (a representation is a blank node); a range naming another profile matches nothing |
| Pagination: `first` MUST, `next` when more, opaque links, `200` | Yes (`?page=N`) |
| Create with `POST`; `Link: <…lws#Container>; rel="type"` for a container; `201` + `Location`; `up`, `linkset` (with `type`), `type` links | Yes |
| A create in a container that does not exist reports *Target Not Found*, `404` (#263); a create adds one resource to one existing container | Yes, for `POST` and `PUT`, with RFC 9457 details; nothing is created on the way (before 9 November only with masking on; see the re-review) |
| Status table: `401` Unknown Requester (`WWW-Authenticate`), `403` Not Permitted, `404` Target Not Found, optional RFC 9457 details; `404` MAY stand for `403` to hide a resource | Yes; every error is `application/problem+json`. An authenticated client without Read is told `404` (`lws.mask-forbidden-as-not-found`, default `true`); an anonymous one `401` |
| Read: range requests, `ETag`, `Link`s, `HEAD` | Yes |
| Update: `PUT`/`PATCH`; JSON Patch MUST be supported (#255; JSON Merge Patch before it) | JSON resources and linksets: yes, and merge patch as well. RDF resources: refused (divergence 2) |
| `Prefer: set-linkset` | Yes |
| Delete: `204`; non-empty container `409` unless `Depth: infinity` | Yes, atomically with its linkset and ACL |
| Linkset per container and data resource, created and deleted with it, `application/linkset+json`, every link context object with an explicit `anchor` (#323) | Yes; also advertises `GET`/`PATCH`/`PUT`, JSON Patch first, and `412`s a failed precondition; a JSON Patch addresses the document a `GET` returns (`PUT` and merge patch as well) |
| Read-only `linkset`, `describedby`, storage links: exactly one each, anchored at the resource; an attempt to modify one MUST be rejected (#323) | Yes: `409` for a change or a removal in any write form; stating them as they are, or leaving them out of a `PUT`, is accepted. `acl`, a container's pagination links and the Solid storage relations are server-managed too |
| `type`: structural target plus client-managed ones; `up`: exactly one, none for the root | Yes; declared types are restricted to IRIs outside the LWS namespace and the LDP interaction models |
| User-defined links, "including links with anchors different from the primary resource" (#323) | Yes, in every write form; RFC 9264 target arrays only (`422` otherwise; legacy literals kept, divergence 15) |
| All the linkset's links as `Link` headers on `GET`/`HEAD`, `anchor` omissible for the resource itself, atomic with the resource (#323) | Yes, read in the resource's own transaction; bounded at write time (divergence 16) |
| `PreferLinkRelations` to include or omit relations (now in Read Resource) | `Prefer: include="…"`/`omit="…"` on a linkset read and on a resource read, never dropping `linkset`, `up`, `type` or the storage link (divergence 7) |
| Auxiliary description resource per container and data resource, created and deleted with it, `text/turtle` (#323) | Yes: `<resource>.desc`, any RDF serialization by negotiation, `PUT`/SPARQL Update `PATCH` (conditional), no `DELETE`; see [Re-review of 14 December 2026](#re-review-of-14-december-2026) |
| Exposed description properties in container representations, with an `ExposedMetadata` capability (#323, optional) | Not implemented |
| An `up` change without `MoveResource` is refused (4xx) | Yes: `409` when moving is off, or for a type `lws.move.applies-to` leaves out |

### Moving resources

| Requirement | Implementation |
|---|---|
| A move is a partial update of the linkset replacing the `up` target; JSON Patch MUST be supported; conditional SHOULD (`428` MAY) | JSON Patch on the document (`/linkset/0/up/0/href`), merge patch and `PUT` of the linkset too; `If-Match` required (divergence 3). The requested `up` is read from what the write leaves, hrefs resolved against the linkset URL; the same container is no move (`204`) |
| Destination an existing container; no `up` left refused; another storage MAY be refused | `409` for no `up`, two `up` targets, the root, a data resource, another storage; an absent destination is refused as a create there would be (`404`, or `401`/`403` per authorization) |
| Atomic: removed from the old container's `items`, added to the new one's; both ETags change | One transaction with the `If-Match` compare and the rest of the write; both containers touched |
| Content, user metadata and non-modifiable links preserved; auxiliary resources stay bound | The registry entry, an RDF source's content graph, the linkset metadata, the description and the ACL of the resource and every descendant move with it; ACL IRIs naming a moved resource or its ACL are rewritten to follow it. Content, links and descriptions are "unaffected by the move": their triples and targets keep their IRIs |
| No cycles: a container cannot move into itself or a descendant | `409`, with the draft's problem title |
| Authorization: delete on the resource (recursive for a container, the whole subtree, never partially) and create in the destination | Yes, plus the write permission every linkset write needs; warmed before the transaction, decided inside it |
| Identifier: SHOULD be preserved; if not, `200` with the updated linkset (`anchor` the new identifier) and `Content-Location` of the new linkset; previous identifiers SHOULD answer `301` with the same access control | Not preserved (divergence 13): `<destination><name>`, another name if that one is taken. `200`, `application/linkset+json`, `Content-Location`, `ETag`. `GET`/`HEAD` of a previous identifier, or of its `.meta` or `.acl`, answers `301` to the new one for a caller who may read it, and what it answered before to anyone else |
| Moving containers: `Container` in `appliesTo`; descendants move with it; refused otherwise | Yes, by default; `lws.move.applies-to=DataResource` refuses container moves with `409` |
| A single `Move` activity, `origin` and `target` | One per move; subscribers who may read the new location get `Move`, those who could read only the old one a `Delete` of the old IRI, nobody else anything |

### Notifications (core data model)

| Requirement | Implementation |
|---|---|
| `NotificationService` with `serviceEndpoint` and `subscriptionType`; `conformsTo` listing its suites (SHOULD, #317) | Yes; `https://www.w3.org/TR/lws10-notifications-webhook/` |
| Envelope: `type` `Notification`, `storage`, `activity` | Yes, `@context` `[lws/v1, activitystreams]` |
| Activity: `id`, `type` (array), `object` (`id`, `type` array), `published` (RFC 3339); `target` on `Create`, `origin` on `Delete`, both on `Move`; `actor` optional | Yes; `actor` omitted unless `lws.notifications.include-actor` (the privacy SHOULD) |
| `Move` supported by a storage that moves resources | Yes; `object` is the resource after the move |
| Subscription request in JSON-LD in the LWS profile with `type` and `topic` | Yes; `application/lws+json` and `application/json` bodies accepted too |
| Response in JSON-LD in the LWS profile with `type` and `subscription` | Yes (`201`, `Location`, `expires`) |
| Authorization at subscription and at delivery time; revocation stops delivery | Yes, including for deletes (decided before the delete) |

## Access requests and grants

The requirements are LWS Access Requests and Grants' (`lws10-access`) and, for the policy, the LWS ODRL
Access Profile's (`lws10-odrl-profile`) since #310 (3 December 2026); before that they were a section of the
core. Since #324 (15 December 2026) the profile is a valid ODRL profile.

| Requirement | Implementation |
|---|---|
| `AccessRequestService` / `AccessGrantService` SHOULD list the profile in `conformsTo` (`https://www.w3.org/TR/lws10-odrl-profile/` since #324; `lws#AccessProfile` before) | Both: the profile's URL first, then `lws#AccessProfile` for the earlier form while it is accepted (divergence 17); the storage description also lists `lws10-access` among the specifications it implements |
| Endpoints are LWS containers: `GET`, `POST` (`Location`), `DELETE` | Yes; listings are paginated container representations of data resources |
| `type`, `storage` (URI), `inbox`, `access`; `@context` including `lws/v1` and, for the ODRL profile, `lws/odrl/v1` | Yes; `storage` must be this storage; both contexts supplied when `@context` is missing, `400` when it lacks one; both bundled |
| Policy: an ODRL `Request` (in a request) or `Agreement` (in a grant), `uid`, `profile` the profile's URL (REQUIRED), `permission`s | Yes; the server mints the `uid` (`<id>#policy`); a `profile` naming another profile too is refused, as ODRL has a processor stop on a profile it does not recognise; members the profile does not define (`prohibition`, `obligation`, `duty`, `conflict`, policy-level `assignee`/`target`/`action`, …) are refused rather than stored and not enforced |
| Permission: `action` (`read`, `modify`, `create`, `delete`), `assignee` URI (or `foaf:Agent`), `assigner` URI (REQUIRED in a grant), `target`s, `constraint`s | Yes; in a grant the `assigner` must be the issuing agent, whose authority is the one the grant carries |
| Target: a URI, one Storage Resource ("When the resource is a container, the permission does not apply to the resources contained within it"); an `AssetCollection` of a container and all its members; a `create` target a container | Yes, matched exactly against stored IRIs (no normalization, which would let `/c/%7Eu` stand for `/c/~u`); a collection by prefix of its `source`, which must end in `/`; targets inside this storage only |
| Refinements `format` (media type) and `type` (the URLs of `Link: rel="type"` headers), evaluated per member, the container included; for `create`, against the request's content and metadata | Yes; `type` from the structural and declared types, not content `rdf:type`s; a create judged by the resource the write will store (resolved type, stored media type, declared types), and a replacement through `modify` by what it puts in place; a refined collection does not allow a create with no such description (a move) |
| Constraints `client`, `purpose`, `dateTime`; all must hold; right operands a string, `{"id"}` or `{"@value", "type"}` | Yes, fail-closed; `format`/`type` as constraints refused (they are refinements); operators `eq`, `neq`, `lt`, `gt`, `lteq`, `gteq`, `isAnyOf`, `isAllOf`, `isNoneOf` where they apply |
| Notifications on request and grant creation, in the notification data model | Yes |
| Privacy: hide a client-constrained grant from other clients | Yes, per permission: shown through a client that some permission naming the assignee allows |
| The earlier form (an `AccessPolicy` with a target matcher `StorageResource`/`DataResource`/`Container` and container values covering their subtrees; `format`/`type` constraints) | Still accepted and enforced as before (divergence 17); `mediaType` read as `format` in stored grants |
| (not in the specifications) Ownership of what a grantee creates | A resource created through a grant alone belongs to its container's owner, so owner-based authorization cannot give the grantee more than its grant |

## Vocabulary

The server writes the terms the vocabulary defines, as it defines them: `representations` is
`lws:representations` (#277), and a representation's `format` is `dcterms:format` and `size` `schema:size`,
`modified` `dcterms:modified`, `inbox` `ldp:inbox`, `expires` `schema:expires`,
`items`/`totalItems` in the LWS namespace, and the storage description's `service`,
`serviceEndpoint`, `verificationMethod`, `authentication` and `controller` in the CID context's
namespaces in its RDF rendering. The move terms of 19 October are used as defined: a `MoveResource`
capability with `appliesTo` (strings) and `preservesIdentifier` (`xsd:boolean` in RDF), and the
Activity Streams `Move` activity. `ExposedMetadata` and `properties` (14 December) are not used: no
description properties are exposed. The vocabulary types `properties` as `xsd:boolean`, which the core's
"a set of IRIs" contradicts; the bundled context follows the vocabulary. Since #324 the vocabulary no
longer defines `AccessProfile`, `AccessPolicy` or the ODRL properties, which the ODRL profile's own context
maps; `lws:create` and `lws:client` remain, defined by that profile, and are what the server reads
`create` and `client` as.

## Type Index and Type Search (lws10-index)

| Requirement | Implementation |
|---|---|
| `TypeIndexService` / `TypeSearchService` advertised | Yes, with `conformsTo` `https://www.w3.org/TR/lws10-index/` |
| Type index: `GET`, paginated `TypeIndex` of the client's visible types | Yes |
| Type search: `QUERY` with `application/lws-query+json`; `Content-Type` required (`400`); other formats `415` with `Accept-Query`; `OPTIONS` with `Allow` and `Accept-Query` | Yes |
| Filter: `@`-members ignored; `type` optional; CNF; empty group `400`; empty value no constraint; duplicates ignored; relation keys; absolute-IRI values (`400`) | Yes; `{}` matches everything visible |
| Over-complex filter `422`, never narrowed | Yes (32 groups / 256 values) |
| `406` when `Accept` excludes the result formats; `Vary: Accept` | Yes |
| `ContainerPage` items with `id` and `type` | Yes |
| Stale page link `404`/`410` | `404` |
| Types from `Link` headers, server state and content, treated identically | Yes |
| Indexed relations not enumerated; unindexed ≡ unmatched; structural relations never indexed | Yes |
| Authorization filtering live; counts over the filtered view; not shared-cacheable | Yes; `Cache-Control: private, no-store`, `Vary: Authorization` |

## Webhook notification suite

| Requirement | Implementation |
|---|---|
| `WebhookSubscription` with `inbox` and `expires` | Yes |
| Subscription management: `GET` lists as an LWS container (paging SHOULD); `GET`/`DELETE` a subscription | Yes |
| Delivery body in JSON-LD in the LWS profile (`application/ld+json; profile="https://www.w3.org/ns/lws/v1"`) | Yes, signed with that `content-type` |
| RFC 9421 signature over `@method @scheme @authority @path content-type content-digest`, `created` and `keyid` | Yes |
| Signing key in the storage description as a `verificationMethod` referenced from `authentication`; `keyid` its id | Yes: `<storage URI>#<thumbprint>`, `JsonWebKey` |

## Authentication suites

| Suite | Implementation |
|---|---|
| **OpenID Connect** | ID token, not `none`; `sub`/`iss`/`azp`, and an `aud` that includes `azp` (#315, Working Draft of 3 December 2026); subject document read as a CID document (JSON first — the suite's own example is plain JSON — or RDF) whose own `service` names `iss` as `lws#OpenIdProvider`; OIDC discovery for the key |
| **SAML 2.0** | Out-of-band trust; one assertion, one enveloped signature bound to it; `NameID`/`Issuer`/`Recipient`/`Audience` |
| **Self-signed CID** | `sub` = `iss` = `client_id`; `exp` and `iat` required; `kid` selects a method of the `authentication` relationship (CID 1.0 §3.3): controlled by the subject, in its document, `JsonWebKey` (no private members) or `Multikey`, not revoked or expired. Subjects: HTTPS, `did:key` (local), `did:web` (HTTPS) |
| **did:key** (discontinued) | Credentials without a `kid` still accepted, deprecated |

## Deliberate divergences

| # | Divergence | Why |
|---|---|---|
| 1 | **The storage URI is the root container's URI** | lws10-core allows it ("Storage MAY function as a root container"), and the alternatives are worse: the storage URI is the audience of every access token and the target of every storage link, a URI no resource starts with would sit outside the hierarchy it names, and moving the root would move every resource. `/` therefore answers with the description unless a container representation is requested. A generic `Accept: application/json` gets the listing, since the core makes `json` a container type; a webhook receiver should ask for `application/cid`. The storage description, served unauthenticated, carries only the storage link, not the root container's linkset links: those are sent with the root's listing, to whoever may read it |
| 2 | **JSON Patch and merge patch are refused on RDF resources (`415`)**, description resources included | lws10-core: a server "MUST minimally support JSON Patch" (JSON Merge Patch before #255). Applying either through the JSON-LD form of a graph is unsound: merge patch destroyed multi-subject graphs (finding H21), and the JSON-LD shape is no stable pointer target. SPARQL Update is the RDF patch format. Both JSON formats work on JSON resources and linksets |
| 3 | **Replacing or patching requires `If-Match` (`428` otherwise)** — resources, linksets and descriptions | Stricter than the SHOULD; it is what makes lost updates impossible rather than unlikely |
| 4 | **Authentication credentials are accepted directly by default** | An additional mechanism lws10-core permits, and how every existing client of this server authenticates. `lws.oauth.accept-authentication-credentials=false` turns it off |
| 5 | **kid-less did:key credentials are accepted** | The discontinued suite's credentials; the SSI-CID suite requires a `kid`. Deprecated, not advertised |
| 6 | **`JsonWebKey2020` and `Ed25519VerificationKey2020` read as `JsonWebKey` and `Multikey`** | Same key material in the same members, and common in existing DID documents |
| 7 | **`PreferLinkRelations` wire syntax** | The core names the preference but not its syntax; `Prefer: include="…"` / `omit="…"` is this server's, on linkset reads and (since #323 moved the sentence into Read Resource) on resource reads, where it never drops `linkset`, `up`, `type` or the storage link |
| 8 | *Retired 15 December 2026.* **An access-grant `target` is required** | The profile made it OPTIONAL, and a grant without one would have authorized nothing or everything, so it was refused. Since #324 the profile makes `target` REQUIRED on every permission, so nothing departs any more |
| 9 | **The LWS JSON-LD context is bundled, never fetched** | `https://www.w3.org/ns/lws/v1` still answers `404` (its digest is a TODO in the core). The server carries the context the Working Group's CI builds from `lws10-vocab/vocabulary.yml` (`contexts/lws-v1.jsonld`, the build published at `w3c.github.io/lws-protocol/lws10-vocab/vocabulary.context.jsonld` on 18 December 2026, after `e72696c`, unmodified, sha256 `03eb827b…`; it reads `conformsTo` values as IRIs since #317, scopes `format` and `size` inside `representations`, and `properties` inside `ExposedMetadata`, and no longer defines `AccessPolicy` since #324; Touchstone bundles the build of 15 December); container RDF in the LWS profile is derived through it. The storage description's RDF rendering is still this server's own mapping. The CID v1 context is bundled too, and since #324 the ODRL profile's `https://www.w3.org/ns/lws/odrl/v1` (also `404`; the profile's `context.jsonld` as published with the editor's draft, sha256 `23807036…`, the profile's own advice being to bundle it) |
| 10 | **The authorization server is minimal** | Token exchange only, public clients, one key, tokens for this storage only; the core leaves the rest to OAuth |
| 11 | *Retired 3 December 2026.* **`subject_identifier_types_supported` lists `"https"`** | The prose said values start with a scheme such as `"https:"`, while the example and the default said `"https"`, and the example was followed. Since #312 the LWS OAuth Profile's prose says `"https"` too, and requires it, so nothing departs any more |
| 12 | **Moving is on by default, for containers too** | The core says servers SHOULD describe `MoveResource` only where their deployment requires it and restrict `appliesTo` to what they need. This server's deployments exist to exercise the protocol, so `lws.move.applies-to` defaults to `DataResource,Container`; set it to `DataResource` or `none` where moves are not wanted |
| 13 | **A moved resource gets a new identifier (`preservesIdentifier: false`)** | Servers SHOULD preserve it. Here a resource's path is its container's path plus its name, and paths drive WAC inheritance, the type index and every IRI the server mints, so a resource whose IRI no longer said where it is would be governed by the wrong ACLs. The capability says so, the `200` reports the new identifier, and the old one answers `301` |
| 14 | **The media types of the earlier drafts are still answered** | A client that ranks `application/lws+json` (or `application/lws+cid`) strictly above JSON-LD (or `application/cid`) gets the same document under that name, and the services accept `application/lws+json` bodies, so clients written for the drafts before 23 November 2026 keep working (lws-client among them, until it moves). Nothing changes for a client of the current drafts: `application/ld+json`, a wildcard or no `Accept` gets JSON-LD in the LWS profile, and the storage description is `application/cid` |
| 15 | **A literal-valued linkset relation stored before 14 December 2026 is kept** | Earlier versions accepted `"title": "x"` and the like, for the core's old "core metadata"; RFC 9264 has relation values be arrays of link targets, and the draft now calls a linkset "a set of web links". New ones are refused (`422`), but one already stored is shown and accepted back unchanged — never sent as a header, as it is no link — so that no stored metadata is lost and no document the server hands out is refused when written back. A client removes it with `null` or a JSON Patch `remove` |
| 16 | **A linkset's links are bounded by what a response's headers can carry** | Every link is a `Link` header of its resource since #323, and a header section has a size, Jetty's and every proxy's. A write whose declared types and user-defined links would take more than `lws.linkset.max-link-header-bytes` (2 KiB) of header lines is refused (`400`), so that no `GET` ever fails to send what the draft says it MUST; a linkset stored before the bound and over it is sent as far as the bound, with a warning |
| 17 | **Access policies of the form before #324 are still accepted and enforced** | Until 15 December 2026 a policy was an `AccessPolicy` with its action, assignee, target (a `StorageResource`, `DataResource` or `Container` matcher with values, a container value covering its subtree) and constraints (`format` and `type` among them) at its top level. Grants of that form already stored keep their meaning, and clients written against the earlier drafts — Touchstone's access tests, lws-client — may still submit it unless `lws.access.accept-earlier-profile=false`. The access services list `lws#AccessProfile` in `conformsTo` after the profile's URL for it, while it is accepted |

## Open items

- **`ExposedMetadata`** (#323, optional): container listings carry no properties from members'
  descriptions, so no capability is described.
- **Touchstone** has followed the drafts of 14 and 15 December since its D-0130; it has not been run against
  this server since then, and has no test for #317 yet.
- **A grant on a single container** lets an anonymous client tell a member it may not read (`401`) from one
  that is not there (`404`), as Web Access Control already can (*What the oracle fix does NOT close*).

- **OpenID EdDSA ID tokens** cannot be verified, and the algorithm allow-list is seeded from the
  token's own header (a `TODO.md` low-tail item, not a spec change).
- **DID methods** other than `did:key` and `did:web` are refused by name; no universal resolver is
  consulted.
- The access notification section is marked "needs to align" (issue 103), in `lws10-access` since
  3 December 2026 as in the core before; the server delivers the core notification data model there.
- **After a move**, access grants whose targets name a previous identifier, and subscriptions whose
  topics do, are left as they are: they name identifiers, and the core notes that a move can change
  who may access a resource. The RDF content of a moved RDF source is not rebased, so triples about
  its old IRI (`<#it>` parsed against it) keep that IRI.
- **Protected resource metadata is at risk** in the LWS OAuth Profile ("the Working Group is actively
  seeking implementer feedback"); `as_uri` stays in the challenge, after `realm` and `resource_metadata`,
  until that settles (`lws.oauth.legacy-challenge`).
