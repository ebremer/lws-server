package com.ebremer.lws.server.core;

import java.io.StringReader;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BiFunction;
import java.util.function.UnaryOperator;
import jakarta.json.Json;
import jakarta.json.JsonArray;
import jakarta.json.JsonArrayBuilder;
import jakarta.json.JsonException;
import jakarta.json.JsonObject;
import jakarta.json.JsonObjectBuilder;
import jakarta.json.JsonReader;
import jakarta.json.JsonString;
import jakarta.json.JsonStructure;
import jakarta.json.JsonValue;
import org.apache.jena.query.ParameterizedSparqlString;
import org.apache.jena.rdfconnection.RDFConnection;
import com.ebremer.lws.server.LwsConfiguration;
import com.ebremer.lws.server.rdf.RdfStore;
import com.ebremer.lws.server.vocab.LDP;
import com.ebremer.lws.server.vocab.LWS;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Manages each resource's <em>linkset resource</em>, per lws10-core (Metadata) and
 * <a href="https://www.rfc-editor.org/rfc/rfc9264">RFC 9264</a>. The linkset is served as
 * {@code application/linkset+json}; every link context object in it names its {@code anchor}, and its
 * links are also its resource's {@code Link} headers ({@link #headerLinks}). Since the core Working
 * Draft of 14 December 2026 (w3c/lws-protocol#323) it holds three kinds of link, told apart by relation
 * type:
 * <ul>
 *   <li><strong>read-only server-managed</strong> links — {@code linkset} (itself), {@code describedby}
 *       (the resource's auxiliary description resource, {@link DescriptionService}) and
 *       {@code https://www.w3.org/ns/lws#storage} (the storage description) — exactly one each,
 *       anchored at the resource. "Any attempt by a client to modify them is an error and MUST be
 *       rejected as such by the server", so a write that changes or removes one is {@code 409}. The
 *       draft lets a server manage more relation types; this one also keeps {@code acl} (the WAC link
 *       it sends itself) and, on a container, the pagination relations, which a client's own links
 *       would otherwise contradict now that they are sent as headers beside the server's;</li>
 *   <li><strong>modifiable server-managed</strong> links — {@code type}, whose structural target
 *       ({@code lws:Container} or {@code lws:DataResource}) the server always gives and to which a
 *       client may add its own, and {@code up}, whose change moves the resource (below);</li>
 *   <li><strong>user-defined</strong> links — any other relation, which "MAY be freely added or removed
 *       by clients ..., including links with anchors different from the primary resource".</li>
 * </ul>
 *
 * <p>The user-defined part is stored as two JSON literals in a dedicated graph: the resource's own
 * relations, keyed by relation, as they always were (so {@link #declaredTypes} and the readers built
 * on it are unchanged), and, since links may now be anchored elsewhere, the link context objects of
 * any other anchors. A relation's value is an RFC 9264 array of link target objects ({@code href}
 * plus target attributes such as {@code title}). This server used to accept a JSON string or array
 * as a relation's value too, for literal-valued metadata such as a title; the draft now has a place
 * for that — the description resource — and defines the linkset's content as "a set of web links",
 * each of which is now also a {@code Link} header, which a literal cannot be. So a new literal is
 * refused ({@code 422}); one already stored is kept, shown in the document and accepted back
 * unchanged, but never sent as a header. Writes are full replacement (PUT of a linkset document),
 * JSON Patch (RFC 6902, the format lws10-core requires), JSON Merge Patch (RFC 7396), and — via
 * {@code Prefer: set-linkset} on a resource write — the request's {@code Link} headers. All of it is
 * removed when its resource is deleted.
 *
 * <p><b>The {@code up} link</b> is server-managed, but it is also how a client moves a resource to
 * another container (lws10-core, Moving Resources): every write of the linkset resource itself — a
 * JSON Patch of the document, a JSON Merge Patch in either form, a PUT — works out which {@code up}
 * the client asked for. The one it already has leaves the resource where it is; another one is a move,
 * carried out by {@link ResourceService} in the same transaction as the rest of the write.
 *
 * @author Erich Bremer
 */
public final class LinksetService implements ResourceCleanup, ResourceRelocation {

    private static final Logger log = LoggerFactory.getLogger(LinksetService.class);

    /** Named graph holding user-defined metadata, as JSON literals per resource. */
    public static final String META_GRAPH = "urn:x-lws:linkset";
    /** The resource's own user-defined relations: one JSON object, keyed by relation. */
    private static final String USER_META = "urn:x-lws:userMetadata";
    /** The link context objects of anchors other than the resource: one JSON array. */
    private static final String USER_CONTEXTS = "urn:x-lws:userContexts";

    /** The storage relation's pre-lws10-core name: never rendered, refused like the read-only ones. */
    private static final String LEGACY_STORAGE = LWS.NS + "storageDescription";

    /**
     * The read-only server-managed relations of lws10-core 8.1.1, in the order they are rendered: each
     * has exactly one link in every linkset, anchored at the resource, and no client may change it.
     */
    private static final List<String> READ_ONLY = List.of("linkset", "describedby", LWS.REL_STORAGE);

    /**
     * Relations this server sends on a resource's own responses and keeps out of the linkset: the WAC
     * {@code acl} link always, and on a container the pagination links. A client's link with one of
     * these relation types would be sent beside the server's and contradict it — a second
     * {@code rel="acl"} naming some other document, a {@code rel="next"} leading a paging client
     * elsewhere — so it is refused as a read-only one is (the draft: "Server implementations MAY
     * consider as server-managed more relation types"). So are the storage relations of the Solid
     * ecosystem ({@code pim:storage}, {@code solid:storageDescription}): this server sends neither,
     * and a client's would name some other storage — or authorization server — to clients that look
     * for them. Refused whatever their anchor: a link "anchored elsewhere" at an IRI equivalent to the
     * resource's would be read as the resource's own by a consumer that normalizes it.
     */
    private static final Set<String> RESERVED = Set.of("acl",
            "http://www.w3.org/ns/pim/space#storage", "http://www.w3.org/ns/solid/terms#storageDescription");
    private static final Set<String> RESERVED_ON_CONTAINERS = Set.of("first", "prev", "next", "last");

    /**
     * Relations that only the resource itself has, exactly once: the read-only ones and {@code up}
     * ("there MUST be exactly one link with this relation type in every linkset resource"). A link
     * context object for another anchor may not use them.
     */
    private static final Set<String> PRIMARY_ONLY =
            Set.of("up", "linkset", "describedby", LWS.REL_STORAGE, LEGACY_STORAGE);

    /**
     * Every relation the server manages wholly: never stored as a user-defined link, never rendered
     * from what is stored, never indexed. {@code anchor} is the context object's own member, not a
     * relation, and is here so that no relation map can hold one.
     */
    private static final Set<String> SERVER_MANAGED = Set.of("anchor", "up", "linkset", "describedby",
            LWS.REL_STORAGE, LEGACY_STORAGE, "acl", "http://www.w3.org/ns/pim/space#storage",
            "http://www.w3.org/ns/solid/terms#storageDescription");

    /**
     * The one relation a client may <em>add</em> to without being able to override it.
     *
     * <p>{@code type} used to be flatly server-managed, which closed off the searchindex spec's
     * preferred way of declaring what a resource is: a client had no way at all to say that its
     * document is a {@code schema:Person}, and for a binary resource — which has no content graph to
     * assert it in — no way existed anywhere. lws10-core now says the same: the structural target is
     * the server's, and "It MAY have additional targets, managed by clients, but server
     * implementations MAY restrict the use of other target URIs". So both are emitted, the server's
     * first.
     *
     * <p>What a client may declare is bounded by {@link #declarableType}: nothing in the LWS
     * namespace and none of the LDP interaction models. That is the whole security argument. A type
     * is descriptive metadata the client already controls for its own resource, gated by the same
     * write permission as the content — with one exception, the types this server assigns and
     * consults itself, which a client asserting would be spoofing rather than describing.
     */
    private static final Set<String> SERVER_AUGMENTED = Set.of("type");

    /**
     * The interaction models, which name what a resource <em>is to this server</em> rather than what
     * it is about. A client declaring one would be claiming to be a container.
     */
    private static final Set<String> INTERACTION_MODELS = Set.of(
            LDP.RESOURCE, LDP.CONTAINER, LDP.BASIC_CONTAINER, LDP.RDF_SOURCE, LDP.NON_RDF_SOURCE);

    /**
     * Whether a client may declare {@code iri} as one of its resource's types.
     *
     * <p>The LWS namespace is refused wholesale rather than by a hand-written list of terms. A list
     * would have to contain {@code lws:Container} and {@code lws:DataResource} — and also
     * {@code lws:Storage}, {@code lws:StorageDescription}, {@code lws:AccessGrant},
     * {@code lws:TypeIndexService} and every term minted after it was written. A denylist over a
     * namespace somebody else extends is a denylist that goes stale; refusing the namespace does not.
     */
    static boolean declarableType(String iri) {
        return iri != null && SearchIndexService.isAbsoluteUri(iri)
                && !iri.startsWith(LWS.NS) && !INTERACTION_MODELS.contains(iri);
    }

    /** {@link #declarableType}, for the HTTP layer: whether a {@code Link: rel="type"} declares a type. */
    public static boolean isDeclarableType(String iri) {
        return declarableType(iri);
    }

    /**
     * Whether {@code relation} names one of {@code relations}.
     *
     * <p>Case-insensitively, because RFC 8288 §3.3 says a registered relation type is compared
     * case-insensitively — so {@code Anchor} and {@code UP} are the same relation as {@code anchor}
     * and {@code up}. Matching exactly let a client store an {@code Anchor} of its own choosing,
     * which the renderer then emitted alongside the server's real {@code anchor}: one document
     * asserting two different subjects, with the client's copy indistinguishable from the server's
     * to any consumer that lower-cases relation names, as a conforming one must.
     */
    private static boolean isServerRelation(Set<String> relations, String relation) {
        return named(relations, relation) != null;
    }

    /** The member of {@code relations} that {@code relation} names, compared case-insensitively. */
    private static String named(java.util.Collection<String> relations, String relation) {
        for (String managed : relations) {
            if (managed.equalsIgnoreCase(relation)) {
                return managed;
            }
        }
        return null;
    }

    /** Whether the server manages {@code relation} for {@code meta}, wholly or as a reserved one. */
    private static boolean managedFor(LwsResource meta, String relation) {
        return isServerRelation(SERVER_MANAGED, relation)
                || (meta.isContainer() && isServerRelation(RESERVED_ON_CONTAINERS, relation));
    }

    /**
     * The stored user-defined relations with everything the server manages removed: what a write
     * starts from. A relation that a client could set before the server took it over — a
     * {@code describedby} before 14 December 2026 — is dropped here, silently, rather than refused:
     * it was not this write that sent it.
     */
    private static JsonObject storable(LwsResource meta, JsonObject relations) {
        JsonObjectBuilder kept = Json.createObjectBuilder();
        for (Map.Entry<String, JsonValue> entry : relations.entrySet()) {
            if (managedFor(meta, entry.getKey())) {
                continue;
            }
            if (isServerRelation(SERVER_AUGMENTED, entry.getKey())) {
                JsonArray allowed = declarableTargets(entry.getValue());
                if (!allowed.isEmpty()) {
                    kept.add(entry.getKey(), allowed);
                }
                continue;
            }
            kept.add(entry.getKey(), entry.getValue());
        }
        return kept.build();
    }

    /** The {@code href} targets of a link-target array that a client may declare as a type. */
    private static JsonArray declarableTargets(JsonValue value) {
        JsonArrayBuilder out = Json.createArrayBuilder();
        if (value.getValueType() != JsonValue.ValueType.ARRAY) {
            return out.build();
        }
        for (JsonValue target : value.asJsonArray()) {
            if (target.getValueType() != JsonValue.ValueType.OBJECT) {
                continue;
            }
            String href = target.asJsonObject().getString("href", null);
            if (declarableType(href)) {
                out.add(Json.createObjectBuilder().add("href", href));
            }
        }
        return out.build();
    }

    /** The types a client has declared for a resource, read straight from its stored metadata. */
    public Set<String> declaredTypes(RDFConnection conn, String iri) {
        return typesOf(readStored(conn, iri).primary());
    }

    /** The types a client has declared for a resource, in a read of their own. */
    public Set<String> declaredTypes(String iri) {
        return rdf.read(conn -> declaredTypes(conn, iri));
    }

    /**
     * The declared types of several resources in one read — a container page's members — keyed by
     * IRI; a resource that declares none is absent.
     */
    public Map<String, Set<String>> declaredTypes(java.util.Collection<String> iris) {
        if (iris.isEmpty()) {
            return Map.of();
        }
        return rdf.read(conn -> {
            Map<String, Set<String>> out = new java.util.HashMap<>();
            for (String iri : iris) {
                Set<String> types = declaredTypes(conn, iri);
                if (!types.isEmpty()) {
                    out.put(iri, types);
                }
            }
            return out;
        });
    }

    /**
     * The targets every resource declares for one link relation, keyed by resource IRI: what the
     * Type Search Service matches a relation key against (lws10-index). A registered relation name
     * is compared case-insensitively, as RFC 8288 §2.1.1 requires; an extension relation is a URI
     * and is compared exactly. The server-managed relations are never answered, whatever the key —
     * lws10-index forbids indexing structural and protocol relations. Only links anchored at the
     * resource itself count: a link about some other anchor says nothing about the resource.
     */
    public Map<String, Set<String>> declaredRelationTargets(RDFConnection conn, String relation) {
        Map<String, Set<String>> out = new java.util.HashMap<>();
        if (relation == null || relation.isBlank() || isServerRelation(SERVER_MANAGED, relation)
                || isServerRelation(SERVER_AUGMENTED, relation)) {
            return out;
        }
        boolean registered = !relation.contains(":");
        ParameterizedSparqlString q = new ParameterizedSparqlString();
        q.setCommandText("SELECT ?s ?json WHERE { GRAPH ?g { ?s ?p ?json } }");
        q.setIri("g", META_GRAPH);
        q.setIri("p", USER_META);
        conn.querySelect(q.asQuery(), row -> {
            Set<String> targets = relationTargetsOf(row.getLiteral("json").getString(), relation, registered);
            if (!targets.isEmpty()) {
                out.put(row.getResource("s").getURI(), targets);
            }
        });
        return out;
    }

    private static Set<String> relationTargetsOf(String json, String relation, boolean registered) {
        Set<String> out = new java.util.LinkedHashSet<>();
        try {
            JsonLimits.requireBoundedNesting(json, JsonLimits.MAX_NESTING_DEPTH);
            try (JsonReader reader = Json.createReader(new StringReader(json))) {
                for (Map.Entry<String, JsonValue> entry : reader.readObject().entrySet()) {
                    boolean same = registered ? entry.getKey().equalsIgnoreCase(relation)
                            : entry.getKey().equals(relation);
                    if (!same || entry.getValue().getValueType() != JsonValue.ValueType.ARRAY) {
                        continue;
                    }
                    for (JsonValue target : entry.getValue().asJsonArray()) {
                        if (target.getValueType() == JsonValue.ValueType.OBJECT) {
                            String href = target.asJsonObject().getString("href", null);
                            if (href != null) {
                                out.add(href);
                            }
                        }
                    }
                }
            }
        } catch (RuntimeException | StackOverflowError e) {
            return Set.of();
        }
        return out;
    }

    /** Every resource that has declared types, for the search index's one-time build. */
    public Map<String, Set<String>> allDeclaredTypes(RDFConnection conn) {
        ParameterizedSparqlString q = new ParameterizedSparqlString();
        q.setCommandText("SELECT ?s ?json WHERE { GRAPH ?g { ?s ?p ?json } }");
        q.setIri("g", META_GRAPH);
        q.setIri("p", USER_META);
        Map<String, Set<String>> out = new java.util.HashMap<>();
        conn.querySelect(q.asQuery(), row -> {
            Set<String> types = typesOf(parseObjectOrEmpty(row.getLiteral("json").getString(),
                    row.getResource("s").getURI()));
            if (!types.isEmpty()) {
                out.put(row.getResource("s").getURI(), types);
            }
        });
        return out;
    }

    /** The declarable {@code type} targets of a stored relation map. */
    private static Set<String> typesOf(JsonObject relations) {
        Set<String> out = new java.util.LinkedHashSet<>();
        JsonValue types = relations.get("type");
        if (types != null && types.getValueType() == JsonValue.ValueType.ARRAY) {
            for (JsonValue target : types.asJsonArray()) {
                if (target.getValueType() == JsonValue.ValueType.OBJECT) {
                    String href = target.asJsonObject().getString("href", null);
                    if (declarableType(href)) {
                        out.add(href);
                    }
                }
            }
        }
        return out;
    }

    /**
     * Say, once at startup, how many stored linksets hold a link with a relation type a client could
     * set before the core draft of 14 December 2026 made it the server's: {@code describedby} above
     * all, which pointed wherever a client said and now names the resource's description. Such a
     * link is no longer shown, sent or indexed, and the next write of that linkset drops it; nothing
     * is changed here. A count rather than a list: the IRIs are the operator's to look up.
     */
    public void warnAboutLegacyRelations() {
        try {
            long count = rdf.read(conn -> {
                ParameterizedSparqlString q = new ParameterizedSparqlString();
                q.setCommandText("SELECT (COUNT(?s) AS ?n) WHERE { GRAPH ?g { ?s ?p ?json } "
                        + "FILTER(REGEX(STR(?json), ?pattern, \"i\")) }");
                q.setIri("g", META_GRAPH);
                q.setIri("p", USER_META);
                q.setLiteral("pattern", "\"(describedby|acl|http://www\\.w3\\.org/ns/pim/space#storage"
                        + "|http://www\\.w3\\.org/ns/solid/terms#storageDescription)\"\\s*:");
                long[] n = new long[1];
                conn.querySelect(q.asQuery(), row -> n[0] = row.getLiteral("n").getLong());
                return n[0];
            });
            if (count > 0) {
                log.info("{} stored linkset(s) hold describedby or acl links that clients set before lws10-core "
                        + "of 14 December 2026 made these relations the server's; they are no longer shown "
                        + "and are dropped at the linkset's next write. A description belongs in the "
                        + "resource's description resource (<resource>{}) now.", count, Iris.DESCRIPTION_SUFFIX);
            }
        } catch (RuntimeException e) {
            log.debug("Could not count linksets with relations the server now manages: {}", e.toString());
        }
    }

    /**
     * Told after every metadata write, so a derived index over declared types can be refreshed.
     * Set by the wiring; never null after construction.
     */
    private volatile java.util.function.Consumer<String> metadataListener = iri -> { };

    /** Register the listener told when a resource's user-managed metadata changes. */
    public void setMetadataListener(java.util.function.Consumer<String> listener) {
        this.metadataListener = listener == null ? iri -> { } : listener;
    }

    private final RdfStore rdf;
    private final ResourceService resources;
    private final LwsConfiguration config;

    public LinksetService(RdfStore rdf, ResourceService resources, LwsConfiguration config) {
        this.rdf = rdf;
        this.resources = resources;
        this.config = config;
    }

    /**
     * A serialized linkset and its entity-tag. {@code movedTo} is the resource's new IRI when the
     * write that produced this linkset moved the resource to another container, else {@code null};
     * the linkset then describes the resource under that IRI, and is itself at its linkset address.
     */
    public record Linkset(String json, String etag, String movedTo) {

        public Linkset(String json, String etag) {
            this(json, etag, null);
        }

        /** Whether the write that produced this linkset moved its resource. */
        public boolean moved() {
            return movedTo != null;
        }
    }

    /**
     * What is stored for one resource: its own user-defined relations, keyed by relation, and the
     * link context objects ({@code anchor} plus relations) of every other anchor.
     */
    private record Stored(JsonObject primary, JsonArray others) {
    }

    /**
     * What a write of the linkset asks for: the resource's own relations (not yet checked), the
     * link context objects of other anchors ({@code null} to leave the stored ones alone), what it
     * says about the {@code up} link — the hrefs of the targets it leaves, as written; an empty list
     * if it removes the link; {@code null} if it does not mention it — and whether it is a whole
     * document, in which a read-only link left out has been removed rather than not mentioned.
     */
    private record Proposal(JsonObject primary, JsonArray others, List<String> up, boolean wholeDocument) {

        static Proposal of(JsonObject primary) {
            return new Proposal(primary, null, null, false);
        }
    }

    /**
     * The full linkset (server-managed + user-defined) for an existing resource.
     *
     * <p>Read in a single transaction. The resource metadata and the user-managed links are both
     * ingredients of the entity-tag this hands out, and reading them separately could produce a tag
     * for a state that never existed &mdash; a tag no conditional write could then ever match.
     */
    public Linkset get(String targetPath) {
        return rdf.read(conn -> {
            LwsResource meta = resources.stat(conn, targetPath)
                    .orElseThrow(() -> LwsException.notFound(targetPath));
            return render(meta, readStored(conn, meta.iri()));
        });
    }

    /**
     * The links a {@code GET} or {@code HEAD} of the resource sends as {@code Link} headers besides
     * the server-managed ones {@code HttpSupport.setResourceHeaders} sends: its declared types, its
     * user-defined links and the links of other anchors, with targets resolved. lws10-core: "All
     * responses MUST include all the links described in the associated linkset resource, as HTTP
     * {@code Link} headers". Read on the caller's connection, so a resource read and its links are
     * one state ("Servers MUST ensure atomicity between the resource state and its metadata during
     * reads"); {@link ResourceService#read} calls it inside its own transaction.
     */
    public List<WebLink> headerLinks(RDFConnection conn, LwsResource meta) {
        return headerLinks(meta, readStored(conn, meta.iri()));
    }

    /** What {@link #headerLinks(RDFConnection, LwsResource)} sends, for a known stored state. */
    private static List<WebLink> headerLinks(LwsResource meta, Stored stored) {
        List<WebLink> out = new ArrayList<>();
        URI base = URI.create(Iris.linkset(meta.iri()));
        for (String type : typesOf(stored.primary())) {
            out.add(WebLink.of("type", type));
        }
        for (Map.Entry<String, JsonValue> entry : stored.primary().entrySet()) {
            if (!managedFor(meta, entry.getKey()) && !isServerRelation(SERVER_AUGMENTED, entry.getKey())) {
                addTargets(out, null, entry.getKey(), entry.getValue(), base);
            }
        }
        for (JsonValue v : stored.others()) {
            if (!(v instanceof JsonObject context) || !(context.get("anchor") instanceof JsonString a)) {
                continue;
            }
            for (Map.Entry<String, JsonValue> entry : context.entrySet()) {
                String rel = entry.getKey();
                if (rel.equalsIgnoreCase("anchor") || isServerRelation(PRIMARY_ONLY, rel)) {
                    continue;
                }
                if (isServerRelation(SERVER_AUGMENTED, rel)) {
                    for (JsonValue t : declarableTargets(entry.getValue())) {
                        out.add(new WebLink(a.getString(), "type", t.asJsonObject().getString("href"), null));
                    }
                    continue;
                }
                addTargets(out, a.getString(), rel, entry.getValue(), base);
            }
        }
        return out;
    }

    /**
     * One link per target of a stored relation, its {@code href} resolved against the linkset's
     * own URL as RFC 9264 has it. A value that is not a target array — a literal stored before this
     * server refused them — and a relation type that cannot be sent are no links, and are skipped.
     */
    private static void addTargets(List<WebLink> out, String anchor, String rel, JsonValue value, URI base) {
        if (value.getValueType() != JsonValue.ValueType.ARRAY || !WebLinks.isRelationType(rel)) {
            return;
        }
        for (JsonValue t : value.asJsonArray()) {
            if (!(t instanceof JsonObject target) || !(target.get("href") instanceof JsonString href)
                    || !WebLinks.isUriReference(href.getString())) {
                continue;
            }
            JsonObjectBuilder attributes = Json.createObjectBuilder(target);
            attributes.remove("href");
            try {
                out.add(new WebLink(anchor, rel, WebLinks.resolve(base, new URI(href.getString())),
                        attributes.build()));
            } catch (URISyntaxException e) {
                // unreachable: isUriReference parsed it
            }
        }
    }

    /**
     * What {@code links} cost as {@code Link} header lines of a response about {@code contextIri},
     * counted as {@link WebLinks#headerCost}; a link that cannot be sent costs nothing, as it is not.
     */
    public static long headerCost(List<WebLink> links, String contextIri) {
        long cost = 0;
        for (WebLink link : links) {
            String value = WebLinks.format(link, contextIri);
            if (value != null) {
                cost += WebLinks.headerCost(value);
            }
        }
        return cost;
    }

    /** Replace the user-managed links from a full {@code application/linkset+json} document. */
    public Linkset put(String targetPath, byte[] body) {
        return put(targetPath, body, IfMatch.NONE);
    }

    /** Replace the user-managed links, honouring the client {@code If-Match} precondition. */
    public Linkset put(String targetPath, byte[] body, IfMatch ifMatch) {
        return put(targetPath, body, ifMatch, null);
    }

    /**
     * Replace the linkset on behalf of {@code principal}, who must be authorized for a move if the
     * document asks for one.
     *
     * <p>Every link context object counts: those anchored at the resource are its own links, the
     * rest are links about their anchors, which replace whatever other anchors were stored. An
     * object with no {@code anchor} is taken to be the resource's own, as a PUT here always took the
     * document's first object, whatever its anchor. A server-managed link the document leaves out is
     * kept — it is not the client's to send — and one it states must be the server's own, or the
     * write is refused. A document that leaves {@code up} out keeps it; one that states it asks for
     * that container, as any other write of the linkset does.
     */
    public Linkset put(String targetPath, byte[] body, IfMatch ifMatch, LwsPrincipal principal) {
        JsonArray contexts = contextsOf(parseObject(body));
        return update(targetPath, ifMatch, principal, mentionsUp(contexts), (meta, current) -> {
            Split split = split(contexts, meta, false);
            return new Proposal(split.primary(), split.others(), upOf(split.primary()), false);
        });
    }

    /** Apply a JSON Merge Patch (RFC 7396) to the user-managed links. */
    public Linkset patch(String targetPath, byte[] body) {
        return patch(targetPath, body, IfMatch.NONE);
    }

    /**
     * Apply a JSON Merge Patch, honouring the client {@code If-Match} precondition.
     *
     * <p>The patch may be the relation map the resource's own links are stored as
     * ({@code {"license": [...]}}) or the RFC 9264 document a GET returns
     * ({@code {"linkset": [{"anchor": ..., "license": [...]}]}}). A merge patch is defined over the
     * target's own representation (RFC 7396), so a client that edits what it read must be understood.
     * In the document form each entry's relations merge into the links of its anchor one at a time,
     * exactly as the map's do -- a relation left out is left alone, {@code null} removes one -- rather
     * than the array replacing the whole linkset, which no client means; an entry for another anchor
     * adds to, changes or removes that anchor's links. A server-managed relation may be stated only
     * as it is.
     */
    public Linkset patch(String targetPath, byte[] body, IfMatch ifMatch) {
        return patch(targetPath, body, ifMatch, null);
    }

    /**
     * {@link #patch(String, byte[], IfMatch)} on behalf of {@code principal}. In either form an
     * {@code up} member asks for that container — {@code null} asks for none, which is refused — and
     * one left out leaves the resource where it is.
     */
    public Linkset patch(String targetPath, byte[] body, IfMatch ifMatch, LwsPrincipal principal) {
        JsonValue patch;
        try {
            patch = JsonMergePatch.read(body);
        } catch (RuntimeException e) {
            throw LwsException.badRequest("Invalid JSON merge patch: " + e.getMessage());
        }
        JsonArray document = linksetDocument(patch);
        if (document != null) {
            return update(targetPath, ifMatch, principal, true, (meta, current) -> {
                Split split = split(document, meta, true);
                // What the patch says, not what it leaves: a null removes, and a read-only link the
                // merge removed would be absent from the result, and pass for one not mentioned.
                checkReadOnly(meta, split.primary(), false);
                JsonObject primary = asObject(JsonMergePatch.apply(current.primary(), split.primary()));
                return new Proposal(primary, mergedOthers(current.others(), split.others()),
                        upOf(split.primary()), false);
            });
        }
        List<String> up = patch.getValueType() == JsonValue.ValueType.OBJECT
                ? upOf(patch.asJsonObject()) : null;
        return update(targetPath, ifMatch, principal, up != null, (meta, current) -> {
            if (patch.getValueType() == JsonValue.ValueType.OBJECT) {
                checkReadOnly(meta, patch.asJsonObject(), false);
            }
            return new Proposal(asObject(JsonMergePatch.apply(current.primary(), patch)), null, up, false);
        });
    }

    /**
     * The {@code linkset} array if {@code patch} is an RFC 9264 linkset document -- an object whose
     * only member is a non-empty {@code linkset} array of context objects that each name an
     * {@code anchor} -- else {@code null}, for a patch to apply to the relation map as it is.
     */
    private static JsonArray linksetDocument(JsonValue patch) {
        if (patch.getValueType() != JsonValue.ValueType.OBJECT) {
            return null;
        }
        JsonObject o = patch.asJsonObject();
        if (o.size() != 1 || !o.containsKey("linkset")
                || o.get("linkset").getValueType() != JsonValue.ValueType.ARRAY
                || o.getJsonArray("linkset").isEmpty()) {
            return null;
        }
        for (JsonValue entry : o.getJsonArray("linkset")) {
            if (entry.getValueType() != JsonValue.ValueType.OBJECT
                    || entry.asJsonObject().get("anchor") == null
                    || entry.asJsonObject().get("anchor").getValueType() != JsonValue.ValueType.STRING) {
                return null;
            }
        }
        return o.getJsonArray("linkset");
    }

    /**
     * {@code stored} with each of {@code patches}' contexts merged (RFC 7396) into the stored context
     * for the same anchor, or added as a new one; a context left with no relations is dropped.
     */
    private static JsonArray mergedOthers(JsonArray stored, JsonArray patches) {
        Map<String, JsonObject> byAnchor = new LinkedHashMap<>();
        for (JsonValue v : stored) {
            if (v instanceof JsonObject context && context.get("anchor") instanceof JsonString a) {
                byAnchor.put(a.getString(), context);
            }
        }
        for (JsonValue v : patches) {
            JsonObject patch = v.asJsonObject();
            String anchor = patch.getString("anchor");
            JsonObjectBuilder relations = Json.createObjectBuilder(patch);
            relations.remove("anchor");
            JsonObject base = byAnchor.getOrDefault(anchor, JsonValue.EMPTY_JSON_OBJECT);
            JsonObjectBuilder baseRelations = Json.createObjectBuilder(base);
            baseRelations.remove("anchor");
            JsonObject merged = asObject(JsonMergePatch.apply(baseRelations.build(), relations.build()));
            if (merged.isEmpty()) {
                byAnchor.remove(anchor);
            } else {
                byAnchor.put(anchor, Json.createObjectBuilder().add("anchor", anchor).addAll(
                        Json.createObjectBuilder(merged)).build());
            }
        }
        JsonArrayBuilder out = Json.createArrayBuilder();
        byAnchor.values().forEach(out::add);
        return out.build();
    }

    /** Apply a JSON Patch (RFC 6902) to the user-managed links. */
    public Linkset jsonPatch(String targetPath, byte[] body) {
        return jsonPatch(targetPath, body, IfMatch.NONE);
    }

    /**
     * Apply a JSON Patch, honouring the client {@code If-Match} precondition.
     *
     * <p>JSON Patch is the format lws10-core requires on a linkset (w3c/lws-protocol#255), and like
     * any patch it applies to the target's representation (RFC 5789 section 2): the RFC 9264
     * document a GET returns. So {@code /linkset/0/license} names the resource's own link context
     * object, as a client that read the linkset expects, and {@code /linkset/1} the next anchor's.
     *
     * <p>A patch whose every pointer addresses {@code /linkset} (or the whole document) is applied
     * to the document; what it leaves must still be a linkset document whose every link context
     * object names an anchor, else 422. Its links become the resource's and the other anchors', and
     * since the patched document had every read-only link, one the result lacks was removed, which is
     * refused. A patch that addresses the relations directly ({@code /license}) is still applied to
     * the resource's own relation map, as before: the two cannot be confused, because
     * {@code linkset} is a server-managed relation the map never holds. The merge patch accepts both
     * forms the same way.
     */
    public Linkset jsonPatch(String targetPath, byte[] body, IfMatch ifMatch) {
        return jsonPatch(targetPath, body, ifMatch, null);
    }

    /**
     * {@link #jsonPatch(String, byte[], IfMatch)} on behalf of {@code principal}.
     *
     * <p>A patch of the document is how lws10-core has a client move a resource: it replaces
     * {@code /linkset/0/up/0/href}, usually after a {@code test} of the anchor or of the current
     * target. Whatever {@code up} the patched document leaves is what the client asked for — the
     * one it had, another container, or none, which is refused. The relation map never holds
     * {@code up}, so a patch addressed to it that makes one appear is refused with a pointer to the
     * document form, rather than dropped.
     */
    public Linkset jsonPatch(String targetPath, byte[] body, IfMatch ifMatch, LwsPrincipal principal) {
        JsonArray patch = JsonPatch.read(body);
        if (addressesDocument(patch)) {
            return update(targetPath, ifMatch, principal, true, (meta, current) ->
                    documentProposal(JsonPatch.apply(document(meta, current), patch), meta));
        }
        return update(targetPath, ifMatch, principal, false, (meta, current) -> {
            JsonObject patched = asObject(JsonPatch.apply(current.primary(), patch));
            if (patched.keySet().stream().anyMatch("up"::equalsIgnoreCase)) {
                throw LwsException.conflict("The up link is managed by the server and is not among the "
                        + "relations this patch addresses; to move the resource, patch its linkset "
                        + "document, e.g. replace /linkset/0/up/0/href");
            }
            return Proposal.of(patched);
        });
    }

    /**
     * Whether a JSON Patch addresses the linkset document rather than the relation map: every
     * operation's {@code path}, and {@code from} where it has one, is the whole document or lies
     * under {@code /linkset}. A malformed operation answers false, and is refused when it is applied.
     */
    private static boolean addressesDocument(JsonArray patch) {
        if (patch.isEmpty()) {
            return false;
        }
        for (JsonValue v : patch) {
            if (v.getValueType() != JsonValue.ValueType.OBJECT) {
                return false;
            }
            for (String member : List.of("path", "from")) {
                JsonValue pointer = v.asJsonObject().get(member);
                if (pointer == null && member.equals("from")) {
                    continue;
                }
                if (pointer == null || pointer.getValueType() != JsonValue.ValueType.STRING) {
                    return false;
                }
                String p = ((JsonString) pointer).getString();
                if (!p.isEmpty() && !p.equals("/linkset") && !p.startsWith("/linkset/")) {
                    return false;
                }
            }
        }
        return true;
    }

    /**
     * What a whole linkset document, as a JSON Patch leaves it, asks for: an object whose sole member
     * is {@code linkset}, an array of link context objects that each name an {@code anchor}
     * (RFC 9264 section 4.2), else 422. The {@code up} it leaves is read before anything else: a
     * document without one removes it, because the document a client patched had one.
     */
    private static Proposal documentProposal(JsonStructure document, LwsResource meta) {
        if (document.getValueType() != JsonValue.ValueType.OBJECT || document.asJsonObject().size() != 1
                || !(document.asJsonObject().get("linkset") instanceof JsonArray contexts)) {
            throw new LwsException(422, "A JSON Patch must leave a linkset document: an object whose "
                    + "sole member is linkset, an array of link context objects (RFC 9264 section 4.2.1)");
        }
        Split split = split(contexts, meta, true);
        List<String> up = upOf(split.primary());
        return new Proposal(split.primary(), split.others(), up == null ? List.of() : up, true);
    }

    /** A linkset document's link context objects divided by anchor: the resource's own, and the rest. */
    private record Split(JsonObject primary, JsonArray others) {
    }

    /**
     * Divide link context objects by anchor. An anchor is resolved against the linkset's own URL
     * (RFC 9264 allows a relative one) and put in its RFC 3986 normal form ({@link WebLinks#canonical});
     * one naming the resource contributes to its own relations, any other to that anchor's context
     * object. A relation spread over several context objects with the same anchor is one relation.
     * With {@code anchorRequired} false, an object without {@code anchor} is the resource's own.
     */
    private static Split split(JsonArray contexts, LwsResource meta, boolean anchorRequired) {
        URI base = URI.create(Iris.linkset(meta.iri()));
        Map<String, JsonValue> primary = new LinkedHashMap<>();
        Map<String, Map<String, JsonValue>> others = new LinkedHashMap<>();
        for (JsonValue v : contexts) {
            if (!(v instanceof JsonObject context)) {
                throw new LwsException(422, "Each member of linkset must be a link context object "
                        + "(RFC 9264 section 4.2.1)");
            }
            JsonValue a = context.get("anchor");
            String anchor;
            if (a == null && !anchorRequired) {
                anchor = meta.iri();
            } else if (a instanceof JsonString s && WebLinks.isUriReference(s.getString())) {
                try {
                    anchor = WebLinks.canonical(WebLinks.resolve(base, new URI(s.getString())));
                } catch (URISyntaxException e) {
                    throw new LwsException(422, "An anchor must be a URI reference");
                }
            } else {
                throw new LwsException(422, "Every link context object must name its anchor, a URI "
                        + "reference (RFC 9264 section 4.2.2)");
            }
            Map<String, JsonValue> into = WebLinks.sameIri(anchor, meta.iri()) ? primary
                    : others.computeIfAbsent(anchor, k -> new LinkedHashMap<>());
            context.forEach((rel, value) -> {
                if (!"anchor".equals(rel)) {
                    into.merge(rel, value, LinksetService::joined);
                }
            });
        }
        JsonObjectBuilder own = Json.createObjectBuilder();
        primary.forEach(own::add);
        JsonArrayBuilder rest = Json.createArrayBuilder();
        others.forEach((anchor, relations) -> {
            JsonObjectBuilder context = Json.createObjectBuilder().add("anchor", anchor);
            relations.forEach(context::add);
            rest.add(context);
        });
        return new Split(own.build(), rest.build());
    }

    /** Whether any link context object states an {@code up} link: whether a write may move. */
    private static boolean mentionsUp(JsonArray contexts) {
        for (JsonValue v : contexts) {
            if (v instanceof JsonObject context
                    && context.keySet().stream().anyMatch("up"::equalsIgnoreCase)) {
                return true;
            }
        }
        return false;
    }

    /**
     * The {@code up} link a set of relations states, as the hrefs of its targets: {@code null} if no
     * member names the relation, an empty list if those that do are {@code null} or empty — a
     * removal. Relation names compare case-insensitively (RFC 8288 section 2.1.1), as everywhere
     * else here. A value that is not an array of link target objects with an {@code href} is not a
     * link at all (RFC 9264 section 4.2.2), and is refused rather than read as a removal.
     */
    private static List<String> upOf(JsonObject relations) {
        List<String> hrefs = null;
        for (Map.Entry<String, JsonValue> entry : relations.entrySet()) {
            if (!entry.getKey().equalsIgnoreCase("up")) {
                continue;
            }
            if (hrefs == null) {
                hrefs = new ArrayList<>();
            }
            JsonValue value = entry.getValue();
            if (value.getValueType() == JsonValue.ValueType.NULL) {
                continue;
            }
            if (value.getValueType() != JsonValue.ValueType.ARRAY) {
                throw new LwsException(422, "The up link must be an array of link target objects "
                        + "(RFC 9264 section 4.2.2)");
            }
            for (JsonValue target : value.asJsonArray()) {
                if (target.getValueType() != JsonValue.ValueType.OBJECT
                        || !(target.asJsonObject().get("href") instanceof JsonString href)) {
                    throw new LwsException(422, "Each target of the up link must be an object with an "
                            + "href (RFC 9264 section 4.2.2)");
                }
                hrefs.add(href.getString());
            }
        }
        return hrefs;
    }

    /**
     * The container a write moves its resource into, or {@code null} if it leaves the resource
     * where it is; refuses an {@code up} no resource here can have.
     *
     * <p>Every resource but the storage root is in exactly one container (lws10-core, Logical
     * Resource Organization), so a non-root resource must be left with exactly one {@code up}
     * target and the root with none: anything else is {@code 409}. The target's {@code href} is
     * resolved against the linkset resource's own URL first, as RFC 9264 allows a relative
     * reference, so {@code ../archive/} and the absolute IRI name the same container. The container
     * the resource is already in is not a move, and the write goes on as it always did; any other
     * is handed to {@link ResourceService#move}, which decides whether it may happen.
     */
    private static String destinationOf(LwsResource meta, List<String> up) {
        if (up == null) {
            return null;
        }
        if (meta.parentIri() == null) {
            if (up.isEmpty()) {
                return null;
            }
            throw LwsException.conflict("The storage root is in no container, so it has no up link "
                    + "and cannot be given one");
        }
        if (up.isEmpty()) {
            throw LwsException.conflict("Every resource but the storage root is in a container, so a "
                    + "write may not leave it without an up link");
        }
        if (up.size() > 1) {
            throw LwsException.conflict("A resource is in exactly one container, so its up link has "
                    + "exactly one target, not " + up.size());
        }
        String destination = resolve(Iris.linkset(meta.iri()), up.get(0));
        return WebLinks.sameIri(destination, meta.parentIri()) ? null : destination;
    }

    /** Resolve an {@code href} against the IRI of the linkset it appears in (RFC 3986 section 5). */
    private static String resolve(String linksetIri, String href) {
        try {
            return WebLinks.resolve(new URI(linksetIri), new URI(href));
        } catch (URISyntaxException e) {
            throw new LwsException(422, "The up link's href is not a URI reference: " + href);
        }
    }

    /** Two context objects' values for one relation: arrays joined without repeats, else the later. */
    private static JsonValue joined(JsonValue first, JsonValue second) {
        if (first.getValueType() != JsonValue.ValueType.ARRAY
                || second.getValueType() != JsonValue.ValueType.ARRAY) {
            return second;
        }
        JsonArrayBuilder out = Json.createArrayBuilder(first.asJsonArray());
        for (JsonValue v : second.asJsonArray()) {
            if (!first.asJsonArray().contains(v)) {
                out.add(v);
            }
        }
        return out.build();
    }

    // ----- Link headers in (Prefer: set-linkset, a POST's initial metadata) -----

    /**
     * Replace the linkset from a resource write's {@code Link} headers ({@code Prefer: set-linkset}
     * on {@code PUT}): the resource's own user-defined links become those the headers carry for it,
     * and the other anchors' those the headers carry for them. Read-only links may be stated only as
     * they are, and an {@code up} only naming the container the resource is in: moving is a write of
     * the linkset resource itself.
     */
    public Linkset replaceFromLinks(String targetPath, List<WebLink> links) {
        return update(targetPath, IfMatch.NONE, current -> {
            Split split = fromLinks(links, current.meta());
            return new Proposal(split.primary(), split.others(), null, false);
        });
    }

    /**
     * Merge a resource write's {@code Link} headers into its linkset ({@code Prefer: set-linkset} on
     * {@code PATCH}, and a {@code POST}'s initial metadata): each relation the headers carry for an
     * anchor replaces that relation for that anchor; everything else is left as it is.
     */
    public Linkset mergeFromLinks(String targetPath, List<WebLink> links) {
        return update(targetPath, IfMatch.NONE, current -> {
            Split split = fromLinks(links, current.meta());
            JsonObjectBuilder primary = Json.createObjectBuilder(current.stored().primary());
            split.primary().forEach(primary::add); // each relation provided replaces that relation
            Map<String, JsonObject> byAnchor = new LinkedHashMap<>();
            for (JsonValue v : current.stored().others()) {
                if (v instanceof JsonObject context && context.get("anchor") instanceof JsonString a) {
                    byAnchor.put(a.getString(), context);
                }
            }
            for (JsonValue v : split.others()) {
                JsonObject context = v.asJsonObject();
                String anchor = context.getString("anchor");
                JsonObjectBuilder merged = Json.createObjectBuilder(
                        byAnchor.getOrDefault(anchor, JsonValue.EMPTY_JSON_OBJECT));
                context.forEach(merged::add);
                byAnchor.put(anchor, merged.build());
            }
            JsonArrayBuilder others = Json.createArrayBuilder();
            byAnchor.values().forEach(others::add);
            return new Proposal(primary.build(), others.build(), null, false);
        });
    }

    /**
     * A {@code POST}'s {@code Link} headers less those it may not set: its initial metadata "MUST NOT
     * override" what the server manages (lws10-core, Create Resource), so a server-managed relation
     * there — {@code up}, the read-only links, those the server sends itself — is dropped rather than
     * refused, whatever its anchor.
     */
    public static List<WebLink> creatable(List<WebLink> links, boolean container) {
        List<WebLink> out = new ArrayList<>();
        for (WebLink link : links) {
            boolean managed = isServerRelation(SERVER_MANAGED, link.rel())
                    || (container && isServerRelation(RESERVED_ON_CONTAINERS, link.rel()));
            if (!managed) {
                out.add(link);
            }
        }
        return out;
    }

    /**
     * Refuse, before anything is written, {@code Link} headers that a {@code Prefer: set-linkset}
     * write could not apply: so the content write that precedes the linkset write does not succeed
     * alone. The same rules as {@link #fromLinks} and the write's own check, which runs again under
     * the writer lock; this only moves the refusal ahead of the content.
     */
    public void requireApplicable(String targetPath, List<WebLink> links) {
        String iri = Iris.toIri(config.baseUri(), targetPath);
        String parent = Iris.isRoot(targetPath) ? null : Iris.toIri(config.baseUri(), Iris.parentPath(targetPath));
        LwsResource probe = new LwsResource(iri,
                Iris.isContainerPath(targetPath) ? ResourceType.CONTAINER : ResourceType.NON_RDF_SOURCE,
                parent, null, null, null, null, -1, null, null, null);
        Split split = fromLinks(links, probe);
        Stored asked = checked(probe, new Stored(JsonValue.EMPTY_JSON_OBJECT, JsonValue.EMPTY_JSON_ARRAY),
                new Proposal(split.primary(), split.others(), null, false));
        long budget = config.linksetMaxLinkHeaderBytes();
        if (headerCost(headerLinks(probe, asked), iri) > budget) {
            throw LwsException.badRequest("These links would take more than the " + budget
                    + " bytes of Link headers a resource here may carry (lws.linkset.max-link-header-bytes)");
        }
    }

    /**
     * Link headers as link context objects: those about the resource (no {@code anchor}, or one
     * naming it) as its relations, the rest by anchor. An {@code up} may only restate the container
     * the resource is in, since a header write is no way to move it. The links this server sends on
     * a resource's responses and keeps out of its linkset ({@code acl}, a container's pagination
     * links) are dropped rather than refused: a client that read the resource and writes back the
     * headers it was given is echoing the server, not contradicting it.
     */
    private static Split fromLinks(List<WebLink> links, LwsResource meta) {
        Map<String, JsonArrayBuilder> primary = new LinkedHashMap<>();
        Map<String, Map<String, JsonArrayBuilder>> others = new LinkedHashMap<>();
        for (WebLink link : links) {
            boolean own = link.anchor() == null || WebLinks.sameIri(link.anchor(), meta.iri());
            if (isServerRelation(RESERVED, link.rel())
                    || (meta.isContainer() && isServerRelation(RESERVED_ON_CONTAINERS, link.rel()))) {
                continue;
            }
            if (own && link.rel().equalsIgnoreCase("up")) {
                if (!WebLinks.sameIri(link.href(), meta.parentIri())) {
                    throw LwsException.conflict("A Link header cannot move a resource: change the up link "
                            + "in its linkset resource instead");
                }
                continue;
            }
            if (link.rel().equalsIgnoreCase("type") && !declarableType(link.href())) {
                continue; // the structural and interaction-model types are the server's, not declared ones
            }
            JsonObjectBuilder target = Json.createObjectBuilder().add("href", link.href());
            link.attributes().forEach(target::add);
            Map<String, JsonArrayBuilder> into = own ? primary
                    : others.computeIfAbsent(WebLinks.canonical(link.anchor()), k -> new LinkedHashMap<>());
            into.computeIfAbsent(link.rel(), k -> Json.createArrayBuilder()).add(target);
        }
        JsonObjectBuilder own = Json.createObjectBuilder();
        primary.forEach(own::add);
        JsonArrayBuilder rest = Json.createArrayBuilder();
        others.forEach((anchor, relations) -> {
            JsonObjectBuilder context = Json.createObjectBuilder().add("anchor", anchor);
            relations.forEach(context::add);
            rest.add(context);
        });
        return new Split(own.build(), rest.build());
    }

    /**
     * Return the linkset JSON keeping only the {@code include} relations, or dropping the {@code omit}
     * relations, in every link context object; the structural {@code anchor} is always kept, the
     * resource's own context object is always there, and another anchor's is dropped once it has no
     * relation left. Implements the LWS PreferLinkRelations read preference; pass {@code include}
     * when non-null, otherwise {@code omit}. Relation names compare case-insensitively.
     */
    public static String filterRelations(String linksetJson, Set<String> include, Set<String> omit) {
        JsonObject doc;
        try (JsonReader r = Json.createReader(new StringReader(linksetJson))) {
            doc = r.readObject();
        } catch (RuntimeException | StackOverflowError e) {
            // Defence in depth: the argument is a document this server has just rendered from a
            // bounded object, so this is unreachable once update() holds. It must not fall back to
            // returning the document unfiltered — that would hand back exactly the relations the
            // client asked to omit.
            throw new LwsException(500, "Linkset could not be filtered");
        }
        JsonArrayBuilder contexts = Json.createArrayBuilder();
        boolean first = true;
        for (JsonValue v : doc.getJsonArray("linkset")) {
            JsonObjectBuilder filtered = Json.createObjectBuilder();
            int kept = 0;
            for (Map.Entry<String, JsonValue> entry : v.asJsonObject().entrySet()) {
                String rel = entry.getKey();
                if (rel.equals("anchor")) {
                    filtered.add(rel, entry.getValue());
                } else if (include != null ? named(include, rel) != null : named(omit, rel) == null) {
                    filtered.add(rel, entry.getValue());
                    kept++;
                }
            }
            if (first || kept > 0) {
                contexts.add(filtered);
            }
            first = false;
        }
        return Json.createObjectBuilder().add("linkset", contexts).build().toString();
    }

    /**
     * Deleting a resource removes its linkset metadata (lws10-core metadata lifecycle) &mdash; in
     * the transaction that deletes the resource, rather than a later one of its own. See
     * {@link ResourceCleanup}.
     */
    @Override
    public void onDelete(RDFConnection conn, String iri) {
        deleteStored(conn, iri);
    }

    /**
     * A moved resource keeps its user-defined metadata (lws10-core, Moving Resources: "the content of
     * the moved resource and its user-defined metadata are unaffected by the move"), so each moved
     * resource's rows are re-keyed to its new IRI, in the move's own transaction, and nothing in them
     * is rewritten. Its own relations hold no IRI of the resource's own — the anchor and the
     * server-managed links are rendered from the registry on every read — and their targets were
     * stored absolute, so they name what they named. A link context object anchored at the very IRI
     * the resource now has is about the resource itself from now on, and joins its own relations
     * ({@link #folded}), so that one anchor is never two context objects.
     */
    @Override
    public void onMove(RDFConnection conn, Map<String, String> moved) {
        moved.forEach((from, to) -> {
            Stored stored = readStored(conn, from);
            deleteStored(conn, to);
            deleteStored(conn, from);
            Stored relocated = folded(to, stored);
            store(conn, to, relocated.primary(), relocated.others());
        });
    }

    /**
     * {@code stored} for a resource at {@code iri}: any other anchor's context object whose anchor
     * is {@code iri} merged into the resource's own relations.
     */
    private static Stored folded(String iri, Stored stored) {
        Map<String, JsonValue> primary = new LinkedHashMap<>(stored.primary());
        JsonArrayBuilder others = Json.createArrayBuilder();
        boolean changed = false;
        for (JsonValue v : stored.others()) {
            if (v instanceof JsonObject context && context.get("anchor") instanceof JsonString a
                    && WebLinks.sameIri(a.getString(), iri)) {
                context.forEach((rel, value) -> {
                    if (!rel.equals("anchor")) {
                        primary.merge(rel, value, LinksetService::joined);
                    }
                });
                changed = true;
            } else {
                others.add(v);
            }
        }
        if (!changed) {
            return stored;
        }
        JsonObjectBuilder own = Json.createObjectBuilder();
        primary.forEach(own::add);
        return new Stored(own.build(), others.build());
    }

    // ----- internals -----

    /** The state a mutation reads: the resource, and what is stored for it with nothing server-managed in it. */
    private record Current(LwsResource meta, Stored stored) {
    }

    /**
     * Read the user-managed links, apply {@code mutation} to them and store the result &mdash; the
     * whole read-modify-write in one transaction, with the precondition compared inside it.
     *
     * <p>It used to span three: {@code enforceLinksetPrecondition} read the current tag in one, the
     * patch read the stored links in a second, and the write opened a third. Two clients holding
     * the same valid tag therefore both passed and both wrote, and the last one won (finding M18).
     *
     * <p>The mutation is a pure, CPU-bound function of the stored links, which is what makes it safe
     * to run with the writer lock held: the store admits one writer for the whole storage, so
     * anything that <em>blocks</em> in here stalls every other write (finding H16). Parsing the
     * client's patch and bounding its nesting are already done by the time this is called; applying
     * it can still fail on a bad JSON Pointer, which simply aborts the transaction.
     */
    private Linkset update(String targetPath, IfMatch ifMatch, java.util.function.Function<Current, Proposal> mutation) {
        return update(targetPath, ifMatch, null, false,
                (meta, current) -> mutation.apply(new Current(meta, current)));
    }

    /**
     * {@link #update(String, IfMatch, java.util.function.Function)} for a write that needs the
     * resource itself and may state an {@code up} link: one that names another container moves the
     * resource, inside this same transaction, authorized as {@code principal}. {@code mayMove} says
     * whether the write can state one at all, and so whether a move has to be prepared for before
     * the transaction opens.
     *
     * <p>The mutation sees the stored links with everything the server manages taken out
     * ({@link #storable}), so a server-managed relation in its result was sent by this write, and
     * {@link #checked} holds it to the rules: read-only links stated only as they are, user-defined
     * links that are links, and the lot within its bounds.
     */
    private Linkset update(String targetPath, IfMatch ifMatch, LwsPrincipal principal, boolean mayMove,
            BiFunction<LwsResource, Stored, Proposal> mutation) {
        ResourceService.MovePreparation prepared = mayMove
                ? prepareMove(targetPath, principal, mutation) : ResourceService.MovePreparation.NONE;
        // Told after the transaction commits, not inside it: the listener maintains a derived index
        // and must not see a write that then rolls back. The same goes for a move's event.
        String[] changed = new String[1];
        ResourceEvent[] moveEvent = new ResourceEvent[1];
        Linkset result = rdf.write(conn -> {
            LwsResource meta = resources.stat(conn, targetPath)
                    .orElseThrow(() -> LwsException.notFound(targetPath));
            Stored stored = readStored(conn, meta.iri());
            if (!ifMatch.matches(render(meta, stored).etag())) {
                throw LwsException.preconditionFailed("Precondition Failed");
            }
            Proposal proposal = mutation.apply(meta, new Stored(storable(meta, stored.primary()), stored.others()));
            // Checked HERE, not at each caller: this is the single point every write passes through,
            // and a rule that depends on five callers each remembering is a rule one new caller
            // removes.
            Stored user = checked(meta, stored, proposal);
            // Finding N5. The request-body guard bounds one request and does not compose: a patch
            // that is itself shallow is applied to what is already stored and deepens it, so
            // repeating it grows the stored linkset without limit while every individual request
            // stays comfortably inside the bound — until nothing can parse what is stored, the
            // owner included. And a JSON Patch `copy` from "" doubles the document per request
            // while adding only one level, so depth alone is not enough; the size goes with it.
            //
            // Checked on the tree, and BEFORE the toString() below rather than on its bytes: that
            // toString() is the JSON provider's own recursive generator, so producing bytes to
            // hand to the byte-oriented guard would overflow the stack on exactly the documents
            // worth refusing. Before the DELETE too — the transaction would roll that back, but a
            // refusal that has already issued a DELETE has spent it under the writer lock.
            //
            // MAX_NESTING_DEPTH - 2, not MAX_NESTING_DEPTH: build() wraps these in the linkset array
            // and its member object, so a relation map at the full depth would render a document two
            // levels past what parseObject accepts on the way back in — the server would hand out a
            // linkset it then refuses to be given.
            JsonLimits.requireBounded(user.primary(), JsonLimits.MAX_NESTING_DEPTH - 2,
                    config.linksetMaxBytes(), "Stored linkset metadata would be");
            JsonLimits.requireBounded(user.others(), JsonLimits.MAX_NESTING_DEPTH - 2,
                    config.linksetMaxBytes(), "Stored linkset metadata would be");
            long size = JsonLimits.utf8Length(user.primary().toString())
                    + (user.others().isEmpty() ? 0 : JsonLimits.utf8Length(user.others().toString()));
            if (size > config.linksetMaxBytes()) {
                throw LwsException.badRequest("Stored linkset metadata would be larger than "
                        + config.linksetMaxBytes() + " bytes");
            }
            // Every link is also a Link header of the resource, and a response's header section has
            // a size (Jetty's buffer, and every proxy's): a linkset that would not fit is refused
            // here, so no GET can fail to send what the draft says it MUST.
            long budget = config.linksetMaxLinkHeaderBytes();
            if (headerCost(headerLinks(meta, user), meta.iri()) > budget) {
                throw LwsException.badRequest("The linkset's links would take more than the " + budget
                        + " bytes of Link headers a resource here may carry "
                        + "(lws.linkset.max-link-header-bytes)");
            }
            // The up link it asked for, after the user-managed links are known to be storable: a
            // move is carried out here, in this transaction, so the precondition compared above,
            // the move and the links written below commit together or not at all.
            String destination = destinationOf(meta, proposal.up());
            LwsResource subject = meta;
            if (destination != null) {
                ResourceService.Moved moved = resources.move(conn, principal, meta, destination, prepared);
                subject = moved.resource();
                moveEvent[0] = moved.event();
                // The move re-keyed what was stored under the old IRI; what this write asked for
                // replaces it at the new one, where a link anchored at that IRI is the resource's own.
                user = folded(subject.iri(), user);
            }
            store(conn, subject.iri(), user.primary(), user.others());
            Linkset rendered = render(subject, user);
            changed[0] = subject.iri();
            return destination == null ? rendered
                    : new Linkset(rendered.json(), rendered.etag(), subject.iri());
        });
        if (moveEvent[0] != null) {
            resources.announce(moveEvent[0]);
        }
        if (changed[0] != null) {
            metadataListener.accept(changed[0]);
        }
        return result;
    }

    /**
     * Hold a write's proposal to lws10-core's rules, returning what to store.
     *
     * <ul>
     *   <li>A read-only link (8.1.1) stated in the resource's own context object must be the server's
     *       own, exactly one target whose {@code href} resolves to it; a whole document that leaves
     *       one out has removed it. Either way the write is "an attempt by a client to modify" it,
     *       and is refused ({@code 409}). So is any {@code acl} link, any pagination link of a
     *       container, and the storage relation's old name.</li>
     *   <li>{@code type} keeps only what a client may declare; {@code up} has been read already.</li>
     *   <li>Every other relation must be a relation type this server can send, holding an RFC 9264
     *       array of link targets ({@code 422}), unless it is exactly as stored — a literal-valued
     *       relation from before literals were refused is kept as it is, never sent as a header.</li>
     *   <li>Another anchor's context object may not hold the resource's own relations
     *       ({@code up} and the read-only ones, {@code 409}), and its links are held to the same
     *       rules; one left with nothing is dropped.</li>
     * </ul>
     */
    private Stored checked(LwsResource meta, Stored stored, Proposal proposal) {
        checkReadOnly(meta, proposal.primary(), proposal.wholeDocument());
        JsonObjectBuilder primary = Json.createObjectBuilder();
        for (Map.Entry<String, JsonValue> entry : proposal.primary().entrySet()) {
            String rel = entry.getKey();
            if (managedFor(meta, rel)) {
                continue; // read-only ones checked above; up read by the caller; anchor is no relation
            }
            if (isServerRelation(SERVER_AUGMENTED, rel)) {
                JsonArray allowed = declarableTargets(entry.getValue());
                if (!allowed.isEmpty()) {
                    primary.add(rel, allowed);
                }
                continue;
            }
            primary.add(rel, requireLinks(rel, entry.getValue(), stored.primary().get(rel),
                    Iris.linkset(meta.iri())));
        }
        JsonArray others = proposal.others() == null ? stored.others()
                : checkOthers(meta, proposal.others(), stored.others());
        return new Stored(primary.build(), others);
    }

    /** The read-only rules of {@link #checked} for the resource's own context object. */
    private void checkReadOnly(LwsResource meta, JsonObject relations, boolean wholeDocument) {
        String linksetIri = Iris.linkset(meta.iri());
        Map<String, String> targets = Map.of(
                "linkset", linksetIri,
                "describedby", Iris.description(meta.iri()),
                LWS.REL_STORAGE, config.storageIri());
        Set<String> stated = new java.util.HashSet<>();
        for (Map.Entry<String, JsonValue> entry : relations.entrySet()) {
            String rel = entry.getKey();
            String readOnly = named(READ_ONLY, rel);
            if (readOnly != null) {
                stated.add(readOnly);
                if (!isExactly(entry.getValue(), targets.get(readOnly), linksetIri)) {
                    throw readOnly(readOnly, "is read-only: its one target is " + targets.get(readOnly));
                }
            } else if (rel.equalsIgnoreCase(LEGACY_STORAGE)) {
                throw readOnly(rel, "is not a link a client may set; the storage is linked with "
                        + LWS.REL_STORAGE);
            } else if (isServerRelation(RESERVED, rel)
                    || (meta.isContainer() && isServerRelation(RESERVED_ON_CONTAINERS, rel))) {
                throw readOnly(rel, "is managed by the server, which sends it on the resource's own "
                        + "responses and keeps it out of the linkset");
            }
        }
        if (wholeDocument) {
            for (String rel : READ_ONLY) {
                if (!stated.contains(rel)) {
                    throw readOnly(rel, "is read-only, and this write would remove it");
                }
            }
        }
    }

    /** The other anchors' rules of {@link #checked}. */
    private static JsonArray checkOthers(LwsResource meta, JsonArray proposed, JsonArray stored) {
        Map<String, JsonObject> before = new java.util.HashMap<>();
        for (JsonValue v : stored) {
            if (v instanceof JsonObject context && context.get("anchor") instanceof JsonString a) {
                before.put(a.getString(), context);
            }
        }
        JsonArrayBuilder out = Json.createArrayBuilder();
        for (JsonValue v : proposed) {
            JsonObject context = v.asJsonObject();
            String anchor = context.getString("anchor");
            JsonObject previous = before.getOrDefault(anchor, JsonValue.EMPTY_JSON_OBJECT);
            JsonObjectBuilder kept = Json.createObjectBuilder().add("anchor", anchor);
            int relations = 0;
            for (Map.Entry<String, JsonValue> entry : context.entrySet()) {
                String rel = entry.getKey();
                if (rel.equals("anchor")) {
                    continue;
                }
                if (rel.equalsIgnoreCase("anchor") || isServerRelation(PRIMARY_ONLY, rel)) {
                    throw readOnly(rel, "is the resource's own (exactly one, anchored at " + meta.iri()
                            + "); it cannot be given to " + anchor);
                }
                if (isServerRelation(RESERVED, rel)
                        || (meta.isContainer() && isServerRelation(RESERVED_ON_CONTAINERS, rel))) {
                    throw readOnly(rel, "is managed by the server, whatever its anchor");
                }
                if (isServerRelation(SERVER_AUGMENTED, rel)) {
                    JsonArray allowed = declarableTargets(entry.getValue());
                    if (!allowed.isEmpty()) {
                        kept.add(rel, allowed);
                        relations++;
                    }
                    continue;
                }
                kept.add(rel, requireLinks(rel, entry.getValue(), previous.get(rel), Iris.linkset(meta.iri())));
                relations++;
            }
            if (relations > 0) {
                out.add(kept);
            }
        }
        return out.build();
    }

    /**
     * What to store for a user-defined relation: {@code 422} if it is not a set of links this server
     * can store and send, unless it is exactly what is stored already ({@code stored}), which is kept
     * as it is. Each target's {@code href} is stored resolved against the linkset's URL, so that a
     * relative one keeps naming what it named when the resource moves, and so that what the linkset
     * costs as {@code Link} headers does not change with where the resource is.
     */
    private static JsonValue requireLinks(String rel, JsonValue value, JsonValue stored, String linksetIri) {
        if (value.equals(stored)) {
            return value;
        }
        if (!WebLinks.isRelationType(rel)) {
            throw new LwsException(422, "\"" + rel + "\" is not a link relation type: a registered name "
                    + "(RFC 8288 section 2.1.1) or an absolute URI");
        }
        String problem = WebLinks.problemWithTarget(value);
        if (problem != null) {
            throw new LwsException(422, "The " + rel + " relation is not a set of links: " + problem
                    + ". Metadata that is not a link belongs in the resource's description (rel=\"describedby\")");
        }
        URI base = URI.create(linksetIri);
        JsonArrayBuilder absolute = Json.createArrayBuilder();
        for (JsonValue t : value.asJsonArray()) {
            JsonObject target = t.asJsonObject();
            try {
                absolute.add(Json.createObjectBuilder(target).add("href",
                        WebLinks.resolve(base, new URI(target.getString("href")))));
            } catch (URISyntaxException e) {
                throw new LwsException(422, "An href is not a URI reference"); // problemWithTarget parsed it
            }
        }
        return absolute.build();
    }

    /** Whether a relation's value is exactly one link target whose href resolves to {@code target}. */
    private static boolean isExactly(JsonValue value, String target, String linksetIri) {
        if (value.getValueType() != JsonValue.ValueType.ARRAY || value.asJsonArray().size() != 1
                || !(value.asJsonArray().get(0) instanceof JsonObject t)
                || !(t.get("href") instanceof JsonString href)) {
            return false;
        }
        try {
            return WebLinks.resolve(new URI(linksetIri), new URI(href.getString())).equals(target);
        } catch (URISyntaxException e) {
            return false;
        }
    }

    private static LwsException readOnly(String rel, String why) {
        return LwsException.conflict("Read-only link", "The " + rel + " link " + why
                + " (lws10-core, Metadata: such links cannot be modified by clients)");
    }

    /**
     * Learn, outside any transaction, whether this write will move its resource, and if so prepare
     * the move: warm every authorization it will make and capture who may be told (see
     * {@link ResourceService#prepareMove}). The mutation is pure, so applying it to a snapshot here
     * and again inside the transaction costs CPU and nothing else.
     *
     * <p>Advisory: whatever goes wrong here — the resource is not there, the patch does not apply,
     * the {@code up} it asks for is refused — is raised by the write itself, in its proper place,
     * after the precondition. A write the snapshot did not foresee as a move still moves, with its
     * decisions made from cache alone, and tells nobody about the previous IRI (the fail-closed
     * direction).
     */
    private ResourceService.MovePreparation prepareMove(String targetPath, LwsPrincipal principal,
            BiFunction<LwsResource, Stored, Proposal> mutation) {
        String[] planned;
        try {
            planned = rdf.read(conn -> {
                LwsResource meta = resources.stat(conn, targetPath).orElse(null);
                if (meta == null || !config.movable(meta.isContainer())) {
                    return null;
                }
                Stored stored = readStored(conn, meta.iri());
                String destination = destinationOf(meta,
                        mutation.apply(meta, new Stored(storable(meta, stored.primary()), stored.others())).up());
                return destination == null ? null : new String[] {meta.iri(), destination};
            });
        } catch (RuntimeException e) {
            return ResourceService.MovePreparation.NONE;
        }
        return planned == null ? ResourceService.MovePreparation.NONE
                : resources.prepareMove(principal, planned[0], planned[1]);
    }

    /** The rendered linkset document and its entity-tag. */
    private Linkset render(LwsResource meta, Stored stored) {
        String json = document(meta, stored).toString();
        return new Linkset(json, Etags.sha16(json));
    }

    private static JsonObject asObject(JsonValue value) {
        return value.getValueType() == JsonValue.ValueType.OBJECT
                ? value.asJsonObject() : JsonValue.EMPTY_JSON_OBJECT;
    }

    private static Stored readStored(RDFConnection conn, String iri) {
        String primary = readLiteral(conn, iri, USER_META);
        String others = readLiteral(conn, iri, USER_CONTEXTS);
        return new Stored(primary == null ? JsonValue.EMPTY_JSON_OBJECT : parseObjectOrEmpty(primary, iri),
                others == null ? JsonValue.EMPTY_JSON_ARRAY : parseArrayOrEmpty(others, iri));
    }

    private static String readLiteral(RDFConnection conn, String iri, String predicate) {
        ParameterizedSparqlString q = new ParameterizedSparqlString();
        q.setCommandText("SELECT ?json WHERE { GRAPH ?g { ?s ?p ?json } } LIMIT 1");
        q.setIri("g", META_GRAPH);
        q.setIri("s", iri);
        q.setIri("p", predicate);
        String[] holder = new String[1];
        conn.querySelect(q.asQuery(), row -> holder[0] = row.getLiteral("json").getString());
        return holder[0];
    }

    /**
     * A stored JSON literal, parsed defensively.
     *
     * <p>Guard first, so the parser never sees a document it cannot survive — the same order
     * JsonLimits was written for. This is the backstop for anything stored before the write-side
     * bound existed (finding N5); the control is the bound in update(). RuntimeException, not just
     * JsonException: the provider on this classpath enforces its own nesting cap and reports it as a
     * bare java.lang.RuntimeException, which an earlier catch let through as a 500 on every read of
     * the resource, for everyone including its owner. Degrading to "no user-managed links" is what
     * makes the repair path work: update() reads through here first, so without it a poisoned
     * linkset could not even be overwritten by a PUT. Warned, because silently dropping stored
     * metadata is not something to discover from a diff.
     */
    private static JsonStructure parseStored(String json, String iri) {
        try {
            JsonLimits.requireBoundedNesting(json, JsonLimits.MAX_NESTING_DEPTH);
            try (JsonReader reader = Json.createReader(new StringReader(json))) {
                return reader.read();
            }
        } catch (RuntimeException | StackOverflowError e) {
            log.warn("Stored linkset metadata for {} could not be read and was ignored: {}", iri, e.toString());
            return null;
        }
    }

    private static JsonObject parseObjectOrEmpty(String json, String iri) {
        return parseStored(json, iri) instanceof JsonObject o ? o : JsonValue.EMPTY_JSON_OBJECT;
    }

    private static JsonArray parseArrayOrEmpty(String json, String iri) {
        return parseStored(json, iri) instanceof JsonArray a ? a : JsonValue.EMPTY_JSON_ARRAY;
    }

    /** Store a resource's user-defined links, replacing what was stored; nothing is stored for none. */
    private static void store(RDFConnection conn, String iri, JsonObject primary, JsonArray others) {
        deleteStored(conn, iri);
        if (!primary.isEmpty()) {
            insertLiteral(conn, iri, USER_META, primary.toString());
        }
        if (!others.isEmpty()) {
            insertLiteral(conn, iri, USER_CONTEXTS, others.toString());
        }
    }

    private static void insertLiteral(RDFConnection conn, String iri, String predicate, String json) {
        ParameterizedSparqlString u = new ParameterizedSparqlString();
        u.setCommandText("INSERT DATA { GRAPH ?g { ?s ?p ?json } }");
        u.setIri("g", META_GRAPH);
        u.setIri("s", iri);
        u.setIri("p", predicate);
        u.setLiteral("json", json);
        conn.update(u.asUpdate());
    }

    private static void deleteStored(RDFConnection conn, String iri) {
        for (String predicate : List.of(USER_META, USER_CONTEXTS)) {
            ParameterizedSparqlString u = new ParameterizedSparqlString();
            u.setCommandText("DELETE WHERE { GRAPH ?g { ?s ?p ?json } }");
            u.setIri("g", META_GRAPH);
            u.setIri("s", iri);
            u.setIri("p", predicate);
            conn.update(u.asUpdate());
        }
    }

    /**
     * The linkset document a GET returns, and a JSON Patch edits: the resource's own link context
     * object first — its server-managed links, then its user-defined ones — and then those of the
     * other anchors, each naming its anchor, as lws10-core requires of every link context object.
     */
    private JsonObject document(LwsResource meta, Stored stored) {
        JsonObjectBuilder own = Json.createObjectBuilder();
        own.add("anchor", meta.iri());
        // The structural type this server assigns, then any the client has declared. Both are types
        // of the anchor, which is what RFC 9264's `type` relation means; the server's is always
        // present and always first, so a declared type can add to the picture and never replace it.
        own.add("type", allTypes(meta, stored.primary()));
        if (meta.parentIri() != null) {
            own.add("up", hrefs(meta.parentIri()));
        }
        own.add("linkset", hrefs(Iris.linkset(meta.iri())));
        own.add("describedby", hrefs(Iris.description(meta.iri())));
        own.add(LWS.REL_STORAGE, hrefs(config.storageIri()));
        for (var entry : stored.primary().entrySet()) {
            if (!managedFor(meta, entry.getKey()) && !isServerRelation(SERVER_AUGMENTED, entry.getKey())) {
                own.add(entry.getKey(), entry.getValue());
            }
        }
        JsonArrayBuilder contexts = Json.createArrayBuilder().add(own);
        for (JsonValue v : stored.others()) {
            if (v instanceof JsonObject context && context.get("anchor") instanceof JsonString) {
                contexts.add(context);
            }
        }
        return Json.createObjectBuilder().add("linkset", contexts).build();
    }

    /** The server's structural type for a resource, followed by any the client has declared. */
    private static JsonArray allTypes(LwsResource meta, JsonObject user) {
        JsonArrayBuilder out = Json.createArrayBuilder();
        out.add(Json.createObjectBuilder().add("href", typeIri(meta)));
        for (String type : typesOf(user)) {
            out.add(Json.createObjectBuilder().add("href", type));
        }
        return out.build();
    }

    private static String typeIri(LwsResource meta) {
        return (meta.type() == ResourceType.CONTAINER ? LWS.Container : LWS.DataResource).getURI();
    }

    private static JsonArray hrefs(String href) {
        return Json.createArrayBuilder().add(Json.createObjectBuilder().add("href", href)).build();
    }

    private static JsonObject parseObject(byte[] body) {
        JsonLimits.requireBoundedNesting(body);
        try (JsonReader reader = Json.createReader(new java.io.ByteArrayInputStream(body))) {
            JsonStructure parsed = reader.read();
            if (parsed.getValueType() != JsonValue.ValueType.OBJECT) {
                throw LwsException.badRequest("Linkset document must be a JSON object");
            }
            return parsed.asJsonObject();
        } catch (JsonException | IllegalStateException | StackOverflowError e) {
            throw LwsException.badRequest("Invalid linkset document: " + e);
        }
    }

    /** A linkset document's link context objects; none for a document without a {@code linkset} array. */
    private static JsonArray contextsOf(JsonObject doc) {
        return doc.get("linkset") instanceof JsonArray contexts ? contexts : JsonValue.EMPTY_JSON_ARRAY;
    }
}
