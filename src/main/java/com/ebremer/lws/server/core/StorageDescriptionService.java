package com.ebremer.lws.server.core;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import jakarta.json.Json;
import jakarta.json.JsonArray;
import jakarta.json.JsonArrayBuilder;
import jakarta.json.JsonObject;
import jakarta.json.JsonObjectBuilder;
import jakarta.json.JsonString;
import jakarta.json.JsonValue;
import org.apache.jena.rdf.model.Model;
import org.apache.jena.rdf.model.ModelFactory;
import org.apache.jena.rdf.model.RDFNode;
import org.apache.jena.rdf.model.Resource;
import org.apache.jena.vocabulary.DCTerms;
import org.apache.jena.vocabulary.RDF;
import com.ebremer.lws.server.LwsConfiguration;
import com.ebremer.lws.server.rdf.RdfFormats;
import com.ebremer.lws.server.vocab.CID;
import com.ebremer.lws.server.vocab.LWS;

/**
 * Builds the storage description resource: a W3C controlled identifier document, extended with the
 * LWS vocabulary, that describes the storage, its services and its capabilities (lws10-core,
 * Storage Description Resource).
 *
 * <p><b>The storage is the subject, and its URI is the document's own.</b> The description's
 * {@code id} is the canonical URI of the storage, which is also the canonical URL of the document
 * (CID 1.0). On this server that URI is the root container's, which lws10-core permits ("Storage
 * MAY function as a root container"), so {@code /} answers with this document when it is asked for
 * {@code application/cid} (or {@code application/lws+cid}, its media type before 23 November 2026)
 * — or for nothing in particular — and with the root container listing
 * when it is asked for a container representation. It is still served at
 * {@code <system-prefix>/storage-description} as well, for clients that learned that address.
 *
 * <p><b>Services.</b> A {@code StorageRoot} service naming the root container is mandatory; the
 * notification, type-index, type-search, access-request, access-grant and (optional) SPARQL
 * services follow it. Each is a map with a {@code type}, a {@code serviceEndpoint} and, since
 * w3c/lws-protocol#317 (18 December 2026), {@code conformsTo}: the URI of each version of each
 * specification the service implements (lws10-core, Specification Versions).
 *
 * <p><b>Verification methods.</b> Every key this storage signs with is published here as a
 * {@code JsonWebKey} verification method referenced from {@code authentication}, as the webhook
 * notification suite requires: a subscriber verifying a delivery strips the fragment from the
 * signature's {@code keyid}, dereferences what is left — this document — and finds the key by
 * {@code id}.
 *
 * <p><b>One document, several renderings.</b> {@link #buildJson()} is the canonical form and
 * {@link #buildModel()} is derived from it by {@link #toModel}, using the term mappings of the CID
 * context for the CID terms and the LWS namespace for the rest. They used to be written out
 * separately and had drifted apart (finding M22), and {@link #etagBase()} — a hash of the JSON — is
 * a valid validator for every rendering only because they cannot.
 *
 * @author Erich Bremer
 */
public final class StorageDescriptionService {

    /** W3C SPARQL 1.1 Service Description {@code Service} class — the standard type for a SPARQL endpoint. */
    private static final String SPARQL_SERVICE = "http://www.w3.org/ns/sparql-service-description#Service";

    // Capability type identifiers. A capability is an object with a required `type` plus
    // feature-specific fields. The spec's own examples use placeholder URLs because these feature
    // types are not minted in the LWS vocabulary, so the LWS-defined features are identified under
    // the LWS namespace and the digest feature by its defining RFC.
    private static final String PATCH_SUPPORT = "https://www.w3.org/ns/lws#PatchSupport";
    private static final String CONTENT_NEGOTIATION = "https://www.w3.org/ns/lws#ContentNegotiation";
    private static final String DIGEST_FIELDS = "https://www.rfc-editor.org/info/rfc9530";

    /**
     * The specifications this server implements, advertised as type-only capabilities. Access
     * requests and grants are a specification of their own, {@code lws10-access}, since the core
     * Working Draft of 3 December 2026 (w3c/lws-protocol#310), which removed the core section this
     * capability had named ({@code lws10-core/#access-requests-and-grants}).
     *
     * <p>These are this server's own, from before the core had a way to say it: since #317 the
     * versions a client should go by are the services' {@code conformsTo}, below. They are kept for
     * the clients that read them, and a client that does not know them ignores them, as it MUST.
     */
    private static final String CORE = "https://w3c.github.io/lws-protocol/lws10-core/";
    private static final String ACCESS_REQUESTS = "https://w3c.github.io/lws-protocol/lws10-access/";
    private static final String NOTIFICATIONS_WEBHOOK =
            "https://w3c.github.io/lws-protocol/lws10-notifications-webhook/";
    private static final String INDEX = "https://w3c.github.io/lws-protocol/lws10-index/";

    /**
     * The versions of the specifications the services implement, as {@code conformsTo} names them
     * (w3c/lws-protocol#317, 18 December 2026): "a specification published by the W3C is identified
     * by the URI of its latest version", a later version by another URI, added beside the earlier
     * one when a service implements both.
     *
     * <p>The core's is REQUIRED on the {@code StorageRoot} service. The webhook suite defines its own
     * ("Specification Identifier"). {@code lws10-index} does not define one yet, so it is named by the
     * same rule, from its short name. The SPARQL service is defined by the SPARQL 1.1 Protocol.
     */
    private static final String CORE_VERSION = "https://www.w3.org/TR/lws10-core/";
    private static final String NOTIFICATIONS_WEBHOOK_VERSION =
            "https://www.w3.org/TR/lws10-notifications-webhook/";
    private static final String INDEX_VERSION = "https://www.w3.org/TR/lws10-index/";
    private static final String SPARQL_PROTOCOL_VERSION = "https://www.w3.org/TR/sparql11-protocol/";

    /**
     * The authentication suites this server accepts, as capability URLs.
     *
     * <p>The self-signed {@code did:key} suite is not among them: it was discontinued on
     * 18 September 2026 in favour of the self-signed controlled identifier suite, which now covers
     * {@code did:key} and {@code did:web} subjects. SAML is advertised only when an IdP certificate
     * is configured, because until then it can verify nothing.
     */
    private static final String AUTHN_OPENID = "https://w3c.github.io/lws-protocol/lws10-authn-openid/";
    private static final String AUTHN_SSI_CID = "https://w3c.github.io/lws-protocol/lws10-authn-ssi-cid/";
    private static final String AUTHN_SAML = "https://w3c.github.io/lws-protocol/lws10-authn-saml/";

    /** The RDF serialisations this storage can read and write (for the ContentNegotiation capability). */
    private static final List<String> RDF_MEDIA_TYPES = List.of(
            RdfFormats.TURTLE, RdfFormats.JSONLD, RdfFormats.NTRIPLES, RdfFormats.RDFXML, RdfFormats.TRIG);

    /**
     * A key this storage signs with, as it is published: the verification method's fragment and
     * the public JWK. The method's {@code id} is the storage URI with that fragment.
     */
    public record VerificationKey(String fragment, JsonObject publicJwk) {
    }

    /** Terms the CID v1 context defines, and the IRIs it maps them to. */
    private static final Map<String, String> CID_TERMS = Map.of(
            "service", CID.service.getURI(),
            "serviceEndpoint", CID.serviceEndpoint.getURI(),
            "verificationMethod", CID.verificationMethod.getURI(),
            "authentication", CID.authentication.getURI(),
            "controller", CID.controller.getURI(),
            "publicKeyJwk", CID.publicKeyJwk.getURI());

    /** CID and Dublin Core terms whose string values are IRIs ({@code "@type": "@id"}). */
    private static final Set<String> IRI_VALUED =
            Set.of("serviceEndpoint", "authentication", "controller", "conformsTo", "subscriptionType");

    /** Types the CID context defines; every other bare type term is in the LWS namespace. */
    private static final Map<String, String> CID_TYPES =
            Map.of("JsonWebKey", CID.JsonWebKey.getURI(), "Multikey", CID.Multikey.getURI());

    /** Keys handled structurally by {@link #toModel} rather than emitted as predicates. */
    private static final Set<String> STRUCTURAL = Set.of("@context", "id", "type");

    private final LwsConfiguration config;
    private final List<VerificationKey> keys;
    private final JsonObject document;
    private final String etagBase;

    /** A description that publishes no verification method. */
    public StorageDescriptionService(LwsConfiguration config) {
        this(config, List.of());
    }

    public StorageDescriptionService(LwsConfiguration config, List<VerificationKey> keys) {
        this.config = config;
        this.keys = List.copyOf(keys);
        this.document = buildDocument();
        // Computed once: every input is a final configuration field or a key loaded at startup, so
        // the description cannot change while the process lives. Nothing here reads a clock, a
        // request or the store.
        this.etagBase = Etags.sha16(document.toString());
    }

    /**
     * A validator for the storage description, stable for the life of the process.
     *
     * <p>It used to be {@code Etags.forModel(buildModel())}, computed per request over a model whose
     * service and capability nodes are blank, so two calls on identical content produced different
     * tags and a conditional {@code GET} on discovery could never return {@code 304} (finding M22).
     */
    public String etagBase() {
        return etagBase;
    }

    /** The canonical storage description, as {@code application/cid}. */
    public String buildJson() {
        return document.toString();
    }

    /** The canonical storage description as a JSON object. */
    public JsonObject document() {
        return document;
    }

    /** The same description as RDF, derived from {@link #buildJson()} so the two cannot disagree. */
    public Model buildModel() {
        Model m = ModelFactory.createDefaultModel();
        m.setNsPrefix(LWS.PREFIX, LWS.NS);
        m.setNsPrefix("sec", CID.SEC);
        m.setNsPrefix("did", CID.DID);
        m.setNsPrefix("dcterms", DCTerms.getURI());
        toModel(m, document);
        return m;
    }

    /** The {@code id} of the verification method publishing {@code fragment}. */
    public String verificationMethodId(String fragment) {
        return config.storageIri() + "#" + fragment;
    }

    // ----- the one document every rendering comes from -----

    private JsonObject buildDocument() {
        String storage = config.storageIri();

        JsonArrayBuilder services = Json.createArrayBuilder();
        // Mandatory, and first: the entry point of the containment hierarchy.
        services.add(jsonService("StorageRoot", config.storageRootIri())
                .add("conformsTo", arr(CORE_VERSION)));
        services.add(jsonService("NotificationService", config.subscriptionsEndpointIri())
                .add("subscriptionType", arr("WebhookSubscription"))
                .add("conformsTo", arr(NOTIFICATIONS_WEBHOOK_VERSION)));
        if (config.searchIndexEnabled()) {
            services.add(jsonService("TypeIndexService", config.typeIndexEndpointIri())
                    .add("conformsTo", arr(INDEX_VERSION)));
            services.add(jsonService("TypeSearchService", config.typeSearchEndpointIri())
                    .add("conformsTo", arr(INDEX_VERSION)));
        }
        if (config.accessRequestsEnabled()) {
            services.add(jsonService("AccessRequestService", config.accessRequestsEndpointIri())
                    .add("conformsTo", arr(accessProfiles())));
            services.add(jsonService("AccessGrantService", config.accessGrantsEndpointIri())
                    .add("conformsTo", arr(accessProfiles())));
        }
        if (config.sparqlEndpointEnabled()) {
            services.add(jsonService(SPARQL_SERVICE, config.sparqlEndpointAdvertisedUrl())
                    .add("conformsTo", arr(SPARQL_PROTOCOL_VERSION)));
        }

        JsonArrayBuilder capabilities = Json.createArrayBuilder();
        for (JsonObject capability : capabilities()) {
            capabilities.add(capability);
        }

        JsonObjectBuilder doc = Json.createObjectBuilder()
                .add("@context", Json.createArrayBuilder().add(CID.CONTEXT).add(LWS.JSON_CONTEXT))
                .add("id", storage)
                .add("type", "Storage");
        if (!keys.isEmpty()) {
            JsonArrayBuilder methods = Json.createArrayBuilder();
            JsonArrayBuilder authentication = Json.createArrayBuilder();
            for (VerificationKey key : keys) {
                String id = verificationMethodId(key.fragment());
                methods.add(Json.createObjectBuilder()
                        .add("id", id)
                        .add("type", "JsonWebKey")
                        .add("controller", storage)
                        .add("publicKeyJwk", key.publicJwk()));
                authentication.add(id);
            }
            doc.add("verificationMethod", methods).add("authentication", authentication);
        }
        return doc.add("capability", capabilities)
                .add("service", services)
                .build();
    }

    /**
     * What the two access services conform to. lws10-access makes the value the access profiles
     * "supported at that endpoint", not itself: the LWS ODRL Access Profile's URL first (since #324,
     * 15 December 2026, "A server that supports this profile SHOULD include the same URI in the
     * conformsTo property"), then the identifier of the earlier {@code AccessPolicy} form, for as
     * long as this server accepts it (divergence 17). With
     * {@code lws.access.accept-earlier-profile=false} a policy of that form is refused, so the
     * services do not name it: each value is a specification the service implements (#317).
     */
    private List<String> accessProfiles() {
        return config.accessAcceptEarlierProfile()
                ? List.of(LWS.ODRL_PROFILE, LWS.ACCESS_PROFILE) : List.of(LWS.ODRL_PROFILE);
    }

    /**
     * The capability objects advertised on the storage (lws10-core, Storage Capabilities): the
     * specifications this server implements (type only), {@code PatchSupport} — which PATCH formats
     * each target format accepts, keyed {@code format} as in the core's own example —,
     * {@code MoveResource} unless moving is off, one {@code ContentNegotiation} per RDF source
     * format, and the RFC 9530 digest algorithms.
     */
    private List<JsonObject> capabilities() {
        List<JsonObject> caps = new ArrayList<>();
        caps.add(typeOnly(CORE));
        caps.add(typeOnly(NOTIFICATIONS_WEBHOOK));
        caps.add(typeOnly(AUTHN_OPENID));
        caps.add(typeOnly(AUTHN_SSI_CID));
        if (config.samlEnabled()) {
            caps.add(typeOnly(AUTHN_SAML));
        }
        if (config.searchIndexEnabled()) {
            caps.add(typeOnly(INDEX));
        }
        if (config.accessRequestsEnabled()) {
            caps.add(typeOnly(ACCESS_REQUESTS));
        }

        JsonObjectBuilder patchMap = Json.createObjectBuilder();
        // SPARQL Update only for RDF: JSON Merge Patch is not defined over RDF and is refused with
        // 415 (finding H21). A capability document that advertises an operation the server rejects
        // is worse than one that omits it — it is what a client reads to decide what to send.
        for (String rdf : RDF_MEDIA_TYPES) {
            patchMap.add(rdf, arr("application/sparql-update"));
        }
        // JSON Patch first: the format lws10-core requires since w3c/lws-protocol#255, listed first
        // in the draft's own example; merge patch is still accepted.
        patchMap.add("application/json", arr("application/json-patch+json", "application/merge-patch+json"));
        patchMap.add("application/linkset+json",
                arr("application/json-patch+json", "application/merge-patch+json"));
        caps.add(Json.createObjectBuilder().add("type", PATCH_SUPPORT).add("format", patchMap).build());

        // MoveResource (lws10-core, Moving Resources): a client may change the `up` link of the
        // resource types named in lws.move.applies-to, and a server that lets it MUST say so here —
        // and MUST NOT say so when it does not, so the capability is left out entirely when moving is
        // off. appliesTo is always written out, because its absence would mean "data resources
        // only". preservesIdentifier is false because this server derives an IRI from the resource's
        // place in the containment hierarchy: a moved resource gets the IRI of its new place, and
        // the response to the move reports it (Content-Location, and the linkset's anchor).
        if (!config.moveAppliesTo().isEmpty()) {
            caps.add(Json.createObjectBuilder()
                    .add("type", "MoveResource")
                    .add("appliesTo", arr(config.moveAppliesTo()))
                    .add("preservesIdentifier", false)
                    .build());
        }

        // ContentNegotiation, one per source format as in the core's example: an RDF resource stored
        // in any supported serialisation can be read back in any of the others.
        for (String source : RDF_MEDIA_TYPES) {
            List<String> targets = RDF_MEDIA_TYPES.stream().filter(t -> !t.equals(source)).toList();
            caps.add(Json.createObjectBuilder()
                    .add("type", CONTENT_NEGOTIATION)
                    .add("source", source)
                    .add("target", arr(targets))
                    .build());
        }

        caps.add(Json.createObjectBuilder()
                .add("type", DIGEST_FIELDS)
                .add("algorithm", arr("sha-256", "sha-512"))
                .build());
        return caps;
    }

    // ----- JSON-LD -> RDF, over the CID and LWS contexts' term mappings -----

    /**
     * Interpret one node of the description as RDF and return the node it became.
     *
     * <p>{@code id} is the node, {@code type} is {@code rdf:type}, {@code @context} is not data. A
     * CID term becomes the IRI the CID context maps it to, {@code conformsTo} is Dublin Core's, and
     * every other key is the LWS term of that name. A nested object is a node of its own, except a
     * {@code publicKeyJwk} — {@code "@type": "@json"} in the CID context — and a capability's
     * feature map, which are JSON literals. An array is the key repeated.
     */
    private static Resource toModel(Model m, JsonObject node) {
        String id = stringOf(node.get("id"));
        Resource subject = id == null ? m.createResource() : m.createResource(id);
        for (String term : stringsOf(node.get("type"))) {
            subject.addProperty(RDF.type, m.createResource(expandType(term)));
        }
        for (Map.Entry<String, JsonValue> entry : node.entrySet()) {
            String key = entry.getKey();
            if (STRUCTURAL.contains(key)) {
                continue;
            }
            String predicate = predicateFor(key);
            for (RDFNode object : objectsOf(m, key, entry.getValue())) {
                subject.addProperty(m.createProperty(predicate), object);
            }
        }
        return subject;
    }

    private static String predicateFor(String key) {
        if (CID_TERMS.containsKey(key)) {
            return CID_TERMS.get(key);
        }
        if (key.equals("conformsTo")) {
            return DCTerms.conformsTo.getURI();
        }
        return key.contains(":") ? key : LWS.NS + key;
    }

    private static List<RDFNode> objectsOf(Model m, String key, JsonValue value) {
        List<RDFNode> out = new ArrayList<>();
        switch (value.getValueType()) {
            case ARRAY -> value.asJsonArray().forEach(v -> out.addAll(objectsOf(m, key, v)));
            case OBJECT -> {
                boolean node = !key.equals("publicKeyJwk") && value.asJsonObject().containsKey("type");
                out.add(node ? toModel(m, value.asJsonObject())
                        : m.createTypedLiteral(value.toString(), CID.RDF_JSON));
            }
            case STRING -> {
                String s = ((JsonString) value).getString();
                out.add(IRI_VALUED.contains(key) ? m.createResource(expandType(s)) : m.createLiteral(s));
            }
            case NUMBER -> out.add(m.createLiteral(value.toString()));
            // xsd:boolean, as JSON-LD makes a JSON boolean and as the lws/v1 context types
            // MoveResource's preservesIdentifier. A plain "false" string would read as true to any
            // consumer that tests the value for presence or for a non-empty lexical form.
            case TRUE, FALSE ->
                    out.add(m.createTypedLiteral(value.getValueType() == JsonValue.ValueType.TRUE));
            default -> { /* null: no statement */ }
        }
        return out;
    }

    /** A bare type term is a CID type or an LWS one; anything already absolute stays as it is. */
    private static String expandType(String term) {
        if (term.contains(":")) {
            return term;
        }
        return CID_TYPES.getOrDefault(term, LWS.NS + term);
    }

    private static String stringOf(JsonValue value) {
        return value != null && value.getValueType() == JsonValue.ValueType.STRING
                ? ((JsonString) value).getString() : null;
    }

    private static List<String> stringsOf(JsonValue value) {
        List<String> out = new ArrayList<>();
        if (value == null) {
            return out;
        }
        if (value.getValueType() == JsonValue.ValueType.ARRAY) {
            for (JsonValue v : value.asJsonArray()) {
                if (v.getValueType() == JsonValue.ValueType.STRING) {
                    out.add(((JsonString) v).getString());
                }
            }
        } else if (value.getValueType() == JsonValue.ValueType.STRING) {
            out.add(((JsonString) value).getString());
        }
        return out;
    }

    private static JsonObject typeOnly(String type) {
        return Json.createObjectBuilder().add("type", type).build();
    }

    private static JsonArrayBuilder arr(String... values) {
        JsonArrayBuilder b = Json.createArrayBuilder();
        for (String v : values) {
            b.add(v);
        }
        return b;
    }

    private static JsonArrayBuilder arr(List<String> values) {
        JsonArrayBuilder b = Json.createArrayBuilder();
        values.forEach(b::add);
        return b;
    }

    private static JsonObjectBuilder jsonService(String type, String endpointIri) {
        return Json.createObjectBuilder().add("type", type).add("serviceEndpoint", endpointIri);
    }

    /** The advertised capability types, for tests and tooling. */
    public List<String> capabilityTypes() {
        List<String> types = new ArrayList<>();
        JsonArray caps = document.getJsonArray("capability");
        for (JsonValue v : caps) {
            types.add(v.asJsonObject().getString("type", null));
        }
        return types;
    }

    /** The advertised service types, in document order, for tests and tooling. */
    public List<String> serviceTypes() {
        List<String> types = new ArrayList<>();
        for (JsonValue v : document.getJsonArray("service")) {
            types.add(v.asJsonObject().getString("type", null));
        }
        return types;
    }
}
