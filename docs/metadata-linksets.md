---
title: Metadata & Linksets
nav_order: 6
---

# Metadata & Linksets
{: .no_toc }

1. TOC
{:toc}

Every container and data resource has two **auxiliary resources** that hold its metadata
(lws10-core, *Metadata*, reorganised in the Working Draft of 14 December 2026, w3c/lws-protocol#323):

- its **linkset resource** at `<resource>.meta` ([RFC 9264](https://www.rfc-editor.org/rfc/rfc9264),
  `application/linkset+json`), discoverable via `rel="linkset"`: the resource's **links**, which are
  also its `Link` headers;
- its **description resource** at `<resource>.desc` (`text/turtle` by default), discoverable via
  `rel="describedby"`: arbitrary **RDF** a client attaches to the resource.

Both exist exactly as long as the resource does: created with it, deleted with it, carried with it by
a move. (A container's are `<container>/.meta` and `<container>/.desc`.)

## The linkset

Every link context object names its `anchor`. The first is the resource's own; links a client made
about other anchors follow it.

```json
{
  "linkset": [
    {
      "anchor": "https://storage.example/alice/personalinfo.json",
      "type":        [ { "href": "https://www.w3.org/ns/lws#DataResource" },
                       { "href": "https://schema.org/Person" } ],
      "up":          [ { "href": "https://storage.example/alice/" } ],
      "linkset":     [ { "href": "https://storage.example/alice/personalinfo.json.meta" } ],
      "describedby": [ { "href": "https://storage.example/alice/personalinfo.json.desc" } ],
      "https://www.w3.org/ns/lws#storage": [ { "href": "https://storage.example/" } ],
      "license":     [ { "href": "https://creativecommons.org/licenses/by/4.0/", "title": "CC BY 4.0" } ]
    },
    {
      "anchor": "https://storage.example/alice/personalinfo.json#address",
      "related": [ { "href": "https://maps.example/new-london" } ]
    }
  ]
}
```

Links fall into three kinds, by relation type:

- **Read-only server-managed** — `linkset` (itself), `describedby` (the description resource) and
  `https://www.w3.org/ns/lws#storage` (the storage description): exactly one each, anchored at the
  resource. *Any attempt by a client to modify them is an error*: a write that changes one, or removes
  one — a merge patch `null`, a JSON Patch `remove` — is refused with `409`. Stating one exactly as it
  is (a client writing back what it read) is no attempt, and a `PUT` that leaves them out keeps them.
  The server manages a few more the same way, because it sends them on the resource's responses and a
  client's would contradict them: `acl` (WAC), a container's `first`/`prev`/`next`/`last`, and the
  Solid `pim:storage` and `solid:storageDescription`. They are never in the linkset, and stating them
  is `409` — except in `Link` headers of a write, where the server's own headers echoed back are
  ignored.
- **Modifiable server-managed** — `type`: the server always gives the structural type
  (`lws:Container` / `lws:DataResource`) first, and a client may *add* its own, e.g. declare that a
  document is a `schema:Person`, which is how a binary resource gets a type at all. Nothing in the LWS
  namespace and none of the LDP interaction models may be declared; those are silently left out.
  Declared types appear as `Link: rel="type"`, in container listings, and are what
  [Type Search](search-type-index.md) matches. And `up`: changing it
  [moves the resource](#moving-a-resource); the storage root has none.
- **User-defined** — any other relation, about the resource or about any other anchor. Its value is
  an RFC 9264 array of link targets: an `href` plus optional target attributes (`title`, `title*`,
  `type`, `hreflang`, `media`, extension attributes). Anything else is `422`: a relation type that is
  neither a registered name nor an absolute URI, a target without an `href`, and a **literal value**
  such as `"title": "My document"`, which earlier versions of this server accepted. A linkset is now "a
  set of web links", each of them also a `Link` header, and arbitrary metadata belongs in the
  [description resource](#the-description-resource). A literal stored before then is still shown and
  accepted back unchanged, but is never sent as a header. Targets are stored resolved against the
  linkset's URL, so a relative `href` keeps naming what it named when the resource moves.

An anchor is resolved against the linkset's URL and compared in its RFC 3986 normal form, so an
anchor spelled `HTTPS://Storage.Example:443/alice/personalinfo.json` *is* the resource.

## Links as headers

A `GET` or `HEAD` of a resource sends every link of its linkset as a `Link` header — *"All responses
MUST include all the links described in the associated linkset resource"* — the server-managed ones,
the declared types, and the user-defined ones with their attributes; a link about another anchor
carries `anchor="..."`:

```http
Link: <https://storage.example/alice/personalinfo.json.meta>; rel="linkset"; type="application/linkset+json"
Link: <https://storage.example/alice/personalinfo.json.desc>; rel="describedby"; type="text/turtle"
Link: <https://creativecommons.org/licenses/by/4.0/>; rel="license"; title="CC BY 4.0"
Link: <https://maps.example/new-london>; rel="related"; anchor="https://storage.example/alice/personalinfo.json#address"
```

So that every response can carry them, a linkset may add at most
`lws.linkset.max-link-header-bytes` (2 KiB by default) of `Link` header lines; a write that would
exceed it is refused with `400`. A proxy in front of the server needs room for that (nginx:
`proxy_buffer_size 16k`; see [Deployment](deployment.md)).

## The description resource

`<resource>.desc` holds RDF about the resource: a title, a creator, keywords, anything. It is read
and written by whoever may read and write the resource, exactly as the linkset is.

```bash
# read it (Turtle unless another RDF serialization is negotiated) and its ETag
curl -si http://localhost:8080/notes/list.txt.desc
# replace it -- conditionally, like every write of something that exists
curl -i -X PUT http://localhost:8080/notes/list.txt.desc -H 'Content-Type: text/turtle' \
     -H 'If-Match: "<etag>"' \
     --data '<list.txt> <http://purl.org/dc/terms/title> "Shopping list" .'
# or patch it
curl -i -X PATCH http://localhost:8080/notes/list.txt.desc -H 'Content-Type: application/sparql-update' \
     -H 'If-Match: "<etag>"' \
     --data 'INSERT DATA { <http://localhost:8080/notes/list.txt> <http://purl.org/dc/terms/creator> "Alice" }'
```

- `GET`/`HEAD` in Turtle, JSON-LD, N-Triples, RDF/XML or TriG, each with its own `ETag`; the response
  links `rel="describes"` to the resource. A description never written is an empty graph.
- `PUT` takes any RDF media type (`415` otherwise; JSON-LD with the same remote-context policy as any
  RDF write); relative IRIs resolve against the description's own URL, so `<list.txt>` is the resource.
  `PATCH` takes SPARQL Update (an update naming a graph, `LOAD` or `SERVICE` is refused). Both need
  `If-Match` (`428` without, `412` stale).
- `DELETE` and `POST` are `405`: a description *is only deleted when the primary resource is
  deleted*. A move carries it to the resource's new IRI unchanged — triples about the old IRI keep it,
  as a moved RDF source's content does — and its old address answers `301` like the resource's.
- It is never the resource itself, though the draft allows an RDF resource to be its own description:
  a client writing a description must never be able to replace content by doing so.
- Optional in the draft and **not implemented**: exposing description properties in container
  listings (the `ExposedMetadata` capability). No such capability is advertised.
- `.desc` is a reserved suffix: no new resource may be named `*.desc`. One stored before it was
  reserved keeps its address (and the server warns at startup), but hides the description of the
  resource its name extends until it is deleted.

## Updating the linkset

The linkset is updated with `application/json-patch+json`
([RFC 6902](https://www.rfc-editor.org/rfc/rfc6902)), the patch format lws10-core requires since
w3c/lws-protocol#255, or `application/merge-patch+json`
([RFC 7396](https://www.rfc-editor.org/rfc/rfc7396)), or replaced wholesale with `PUT` of an
`application/linkset+json` document. `Accept-Patch` lists JSON Patch first. Every write is checked as
[above](#the-linkset): read-only links stated only as they are, user-defined relations that are links.

A JSON Patch addresses the document a `GET` returns: `/linkset/0` is the resource's own link context
object, so `[{"op": "add", "path": "/linkset/0/license", "value": [{"href": "…"}]}]` adds a license
and `remove` takes it away; `[{"op": "add", "path": "/linkset/-", "value": {"anchor": "…#part",
"related": [{"href": "…"}]}}]` adds links about another anchor. What the patch leaves must still be a
linkset document whose every link context object names its anchor (otherwise `422`); since the patched
document had every read-only link, one it no longer has was removed (`409`). A patch whose pointers
address the relations directly (`/license`) is applied to the resource's own relations instead, as it
always was. These writes are **conditional**: a missing `If-Match` is refused with `428`, a stale one
with `412`. A JSON Patch whose `test` operation fails or whose JSON Pointer is unresolvable yields
`409`.

A merge patch may be written in either of two shapes: the resource's relation map
(`{"license": [{"href": "…"}]}`), or the `application/linkset+json` document a `GET` returns
(`{"linkset": [{"anchor": "…/doc", "license": [{"href": "…"}]}]}`), so a client can patch back what it
read. In the document form each entry's relations merge into its anchor's links one at a time: a
relation left out is left alone and `null` removes one (a context left with nothing is dropped). A
`PUT` replaces the resource's own user-defined links with those the document gives it, and the other
anchors' with theirs; a context object without an `anchor` is the resource's own.

```bash
# add a user-defined relation (conditional)
ETAG=$(curl -sI http://localhost:8080/doc.meta | grep -i '^etag' | tr -d '\r' | cut -d' ' -f2)
curl -X PATCH -H 'Content-Type: application/merge-patch+json' -H "If-Match: $ETAG" \
     --data '{"license":[{"href":"https://creativecommons.org/licenses/by/4.0/"}]}' \
     http://localhost:8080/doc.meta
```

## Prefer (RFC 7240)

Two [RFC 7240](https://www.rfc-editor.org/rfc/rfc7240) preferences tune metadata writes and reads:

- **`Prefer: set-linkset`** on a resource `PUT`/`PATCH` applies that request's `Link` headers to the
  resource's linkset in the *same* request — a replacement on `PUT`, a partial update on `PATCH` —
  anchors and target attributes included, and echoes `Preference-Applied: set-linkset`. The headers are
  parsed (RFC 8288) and checked before the content is written, so a malformed header (`400`), a
  read-only link stated otherwise than it is (`409`) or an `up` naming another container (`409`; move
  through the linkset itself) refuses the whole request. It is off unless the header is sent, so
  ordinary writes never touch metadata.

  ```bash
  curl -X PUT -H 'Content-Type: text/turtle' \
       -H 'Prefer: set-linkset' \
       -H 'Link: <https://shapes.example/S>; rel="profile"; title="Shape"' \
       --data '<#it> <http://schema.org/name> "x" .' http://localhost:8080/doc
  ```

- **`Prefer: include="…"` / `omit="…"`** returns only — or drops — the listed relations, and echoes
  `Preference-Applied`. On a linkset read it filters the document (the `anchor`s are always kept); on a
  resource read it filters the `Link` headers, except `linkset`, `up`, `type` and the storage link, which
  lws10-core requires *in all cases*, and a container page's pagination links. This is the server's
  RFC 7240 encoding of the LWS *PreferLinkRelations* preference, whose wire syntax the spec leaves
  open.

  ```bash
  curl -H 'Prefer: include="up license"' http://localhost:8080/doc.meta
  curl -I -H 'Prefer: omit="license"' http://localhost:8080/doc
  ```

## Moving a resource

The drafts of 19 October 2026 let a client move a resource to another container by changing the `up`
link in its linkset. The storage description says whether that is allowed, and for what, with a
`MoveResource` capability:

```json
{ "type": "MoveResource", "appliesTo": ["DataResource", "Container"], "preservesIdentifier": false }
```

`appliesTo` is `lws.move.applies-to` (both by default; `DataResource` alone, or `none`, which removes
the capability and refuses every `up` change with `409`). `preservesIdentifier` is `false` because
this server's paths follow the containment hierarchy: the moved resource becomes
`<destination><its name>`, or another free name if that one is taken.

```bash
# read the linkset and its ETag, then replace the up link's target (conditionally, as every linkset write)
curl -si http://localhost:8080/notes/list.txt.meta
curl -i -X PATCH http://localhost:8080/notes/list.txt.meta \
     -H 'Content-Type: application/json-patch+json' -H 'If-Match: "<etag>"' \
     --data '[{"op":"test","path":"/linkset/0/up/0/href","value":"http://localhost:8080/notes/"},
              {"op":"replace","path":"/linkset/0/up/0/href","value":"http://localhost:8080/archive/"}]'
```

A move answers `200 OK` with the updated linkset (its `anchor` the new IRI), its new `ETag`, and
`Content-Location` naming the new linkset. A merge patch or a `PUT` of the linkset whose `up` names
another container moves the resource too; a `PUT` that leaves `up` out keeps it, and an `up` that names
the container the resource is already in is no move at all (`204`, as any linkset write).

- **What moves.** The resource and, for a container, everything in it — content, linkset metadata,
  description and ACL — in one transaction with the rest of the write. Both containers' `items` and
  `ETag`s change. IRIs in a moved ACL that name a moved resource or its ACL are rewritten to follow it;
  content, links and descriptions are "unaffected by the move" (RDF keeps its IRIs).
- **Who may.** The agent needs delete permission on the resource (for a container, on everything it
  holds, as a recursive `DELETE` would) and create permission in the destination, besides the write
  permission any linkset write needs. A move is never partly applied.
- **What is refused** (`409`): no `up` left, two `up` targets, an `up` on the storage root, a
  destination that is a data resource or belongs to another storage, a container into itself or one
  of its descendants, a resource type `lws.move.applies-to` leaves out. A destination that does not
  exist is refused as a create there would be. A malformed `up` is `422`.
- **The old IRI.** `GET`/`HEAD` of the previous IRI — or of its `.meta`, `.desc` or `.acl` — answers
  `301 Moved Permanently` to the new one, for a client that may read the resource there; anyone else
  gets exactly what they got before, so the redirect reveals nothing. A resource created later at the
  old IRI takes its place.
- **Notifications.** One `Move` activity (`origin` the container left, `target` the one joined) for
  subscribers who may read the resource where it went; a `Delete` of the old IRI for those who could
  read it only where it was. See [Notifications](notifications.md).
- **Not followed.** Access grants and subscriptions that name the old IRI are left as they are.

## PATCH formats at a glance

| Target | `application/sparql-update` | `application/merge-patch+json` | `application/json-patch+json` |
|---|:--:|:--:|:--:|
| RDF resource | ✓ | — | — |
| JSON (non-RDF) resource | — | ✓ | ✓ |
| Linkset (`.meta`) | — | ✓ | ✓ |
| Description (`.desc`) | ✓ | — | — |

JSON Merge Patch is not accepted on RDF resources — it is not defined over RDF — so SPARQL Update is
the RDF patch format (an update that names a graph is refused with `400`: a resource is a single
graph). The storage description's `PatchSupport` capability lists these pairs per `format`. N3 Patch
(`text/n3`) is intentionally not implemented — the spec does not require it.
