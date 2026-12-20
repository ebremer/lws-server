package com.ebremer.lws.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import java.io.StringReader;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.util.List;
import java.util.Properties;
import jakarta.json.Json;
import jakarta.json.JsonObject;
import jakarta.json.JsonValue;
import org.eclipse.jetty.server.Server;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;

/**
 * Conformance tests for the lws10-core operations and processes that are HTTP-observable: the
 * JSON-LD container representation in the LWS profile and its content negotiation, byte-range requests, conditional
 * PUT (428/412), the metadata Link relations (rel="up"/"linkset"), the linkset metadata resource
 * (read, OPTIONS, conditional PATCH/PUT), linkset removal on delete, and RFC 9457 problem+json.
 *
 * <p><strong>Why this is abstract (finding M47).</strong> These assertions used to run in exactly
 * one posture: {@code lws.dev.open=true}, with no {@code Authorization} header on any request. That
 * is the posture in which {@code DefaultAccessPolicy} short-circuits every read and every write, so
 * four hundred lines of protocol conformance were pinned only for a deployment nobody runs. The
 * suite therefore could not have caught a regression that made the protocol behave differently once
 * an owner was configured — a conditional PUT answered {@code 403} instead of {@code 412}, an
 * absent resource masked as {@code 401} instead of {@code 404}, a container listing silently
 * filtered down to nothing. Each of those is an authorization change that presents as a protocol
 * bug, and the open-mode run is blind to all of them.
 *
 * <p>So the tests live here, unchanged, and two thin subclasses run them: one in open mode
 * ({@link OperationsConformanceTest}, the historical posture) and one with a configured owner
 * presenting a real credential ({@link OperationsConformanceOwnerTest}). Subclasses differ only in
 * {@link #configure(Properties)} and {@link #authorizationToken()}; every expected status code is
 * shared, which is the claim being made — the protocol is the same protocol either way.
 *
 * <p><strong>Why the lifecycle is {@code PER_CLASS}.</strong> The server is booted in
 * {@code @BeforeAll}, and the posture is what the boot depends on, so {@code @BeforeAll} has to be
 * able to call an overridable method. That requires it to be non-static, which requires this
 * lifecycle. It also gives each subclass its own {@code server} / {@code components} /
 * {@code baseUrl} / {@code tempDir} rather than one copy shared on the base class — the two servers
 * run against two TDB2 datasets, and a TDB2 lock is per-directory.
 *
 * @author Erich Bremer
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
abstract class AbstractOperationsConformance {

    /**
     * This subclass's data directory. Deleted on the way out where the platform allows it, and by
     * the next run's sweep where it does not — see {@link TestDirs}. It used to be a bare
     * {@code createTempDirectory} that nothing ever removed, and the leak once filled a disk.
     *
     * <p>One per test instance, and with {@code PER_CLASS} that is one per concrete subclass. Two
     * {@code LwsComponents} must never share a directory: the TDB2 lock is held per-directory.
     */
    private final Path tempDir = TestDirs.create();

    private Server server;
    private LwsComponents components;
    private String baseUrl;
    private HttpClient http;

    /**
     * Declare the authorization posture of this run. {@code lws.base-uri} and {@code lws.data-dir}
     * are already set on {@code p}; the base URI is passed through rather than kept private because
     * a credential minted for this storage has to name it as its audience.
     */
    protected abstract void configure(Properties p);

    /**
     * The Bearer credential every request in this run carries, or {@code null} to run anonymously.
     * Read once per request, after {@link #configure(Properties)} has run.
     */
    protected String authorizationToken() {
        return null;
    }

    @BeforeAll
    void start() throws Exception {
        int port = freePort();
        baseUrl = "http://localhost:" + port;
        Properties p = new Properties();
        p.setProperty("lws.base-uri", baseUrl);
        p.setProperty("lws.data-dir", tempDir.toString());
        configure(p);
        LwsConfiguration config = LwsConfiguration.of(p);
        components = LwsComponents.create(config);
        server = new Server(port);
        server.setHandler(JettyLauncher.buildHandler(components, config));
        server.start();
        http = HttpClient.newHttpClient();
    }

    @AfterAll
    void stop() throws Exception {
        if (server != null) {
            server.stop();
        }
        if (components != null) {
            components.close();
        }
    }

    @Test
    void ifUnmodifiedSinceGuardsReadsAndWrites() throws Exception {
        // RFC 9110 13.1.4, step 2 of 13.2.2: modified after the date -> 412; unmodified -> proceed.
        assertEquals(201, send("PUT", "/ius", "<#it> <http://schema.org/name> \"x\" .",
                "Content-Type", "text/turtle").statusCode());
        String lastModified = send("GET", "/ius", null).headers().firstValue("Last-Modified").orElseThrow();
        String epoch = "Thu, 01 Jan 1970 00:00:00 GMT";

        assertEquals(200, send("GET", "/ius", null, "If-Unmodified-Since", lastModified).statusCode());
        assertEquals(412, send("GET", "/ius", null, "If-Unmodified-Since", epoch).statusCode());
        assertEquals(412, send("HEAD", "/ius", null, "If-Unmodified-Since", epoch).statusCode());
        // An unparseable date is ignored, and so is the date alongside an If-Match (step 1 decides).
        assertEquals(200, send("GET", "/ius", null, "If-Unmodified-Since", "yesterday").statusCode());
        assertEquals(200, send("GET", "/ius", null, "If-Unmodified-Since", epoch,
                "If-Match", etagOf("/ius")).statusCode());
        // A GET with an If-Match naming no state of the resource fails step 1.
        assertEquals(412, send("GET", "/ius", null, "If-Match", "\"not-a-state\"").statusCode());

        // Containers, the JSON listing included.
        assertEquals(201, send("PUT", "/iusc/", null, "Link", "<https://www.w3.org/ns/lws#Container>; rel=\"type\"")
                .statusCode());
        assertEquals(412, send("GET", "/iusc/", null, "If-Unmodified-Since", epoch).statusCode());

        // Writes: a stale date refuses the write and changes nothing.
        assertEquals(412, send("DELETE", "/ius", null, "If-Unmodified-Since", epoch).statusCode());
        assertEquals(200, send("GET", "/ius", null).statusCode(), "the refused DELETE removed nothing");
        // Alongside a matching If-Match the date is ignored, so the write proceeds.
        assertEquals(204, send("PATCH", "/ius", "INSERT DATA { <http://ex/s> <http://schema.org/x> \"y\" }",
                "Content-Type", "application/sparql-update", "If-Match", etagOf("/ius"),
                "If-Unmodified-Since", epoch).statusCode());
        lastModified = send("GET", "/ius", null).headers().firstValue("Last-Modified").orElseThrow();
        assertEquals(204, send("DELETE", "/ius", null, "If-Unmodified-Since", lastModified).statusCode());
    }

    @Test
    void linkHeadersOnPostBecomeInitialMetadata() throws Exception {
        // lws10-core 9.2: "Clients MAY provide initial user-managed metadata for the new resource by
        // including one or more Link headers in the POST request"; server-managed ones are refused.
        assertEquals(201, send("PUT", "/lhp/", null, "Link", "<https://www.w3.org/ns/lws#Container>; rel=\"type\"")
                .statusCode());
        HttpResponse<String> created = send("POST", "/lhp/", "body", "Content-Type", "text/plain",
                "Link", "<https://shapes.example/S>; rel=\"profile\"; title=\"Shape\"",
                "Link", "<https://shapes.example/Other>; rel=\"describedby\"",
                "Link", "<https://elsewhere.example/acl>; rel=\"acl\"",
                "Link", "<https://elsewhere.example/>; rel=\"up\"");
        assertEquals(201, created.statusCode());
        String location = created.headers().firstValue("Location").orElseThrow();
        String meta = location.substring(baseUrl.length()) + ".meta";
        JsonObject m = parse(send("GET", meta, null).body()).getJsonArray("linkset").getJsonObject(0);
        assertEquals("https://shapes.example/S", m.getJsonArray("profile").getJsonObject(0).getString("href"));
        assertEquals("Shape", m.getJsonArray("profile").getJsonObject(0).getString("title"),
                "target attributes come along");
        // lws10-core, Create Resource: server-managed metadata "MUST NOT be overridden by
        // client-provided links" -- describedby has been the server's since 14 December 2026.
        assertEquals(location + ".desc", m.getJsonArray("describedby").getJsonObject(0).getString("href"));
        assertFalse(m.containsKey("acl"), "the acl link is the server's");
        assertTrue(!m.containsKey("up") || !m.toString().contains("elsewhere.example"),
                "up is server-managed and cannot be overridden");
    }

    @Test
    void containerRepresentationIsLwsJsonAndNegotiable() throws Exception {
        assertEquals(201, send("PUT", "/cnt/", null, "Link", "<https://www.w3.org/ns/lws#Container>; rel=\"type\"")
                .statusCode());
        assertEquals(201, send("POST", "/cnt/", "hi there", "Content-Type", "text/plain", "Slug", "note.txt")
                .statusCode());

        HttpResponse<String> json = send("GET", "/cnt/", null);
        assertEquals(200, json.statusCode());
        // JSON-LD in the LWS profile, profile named (lws10-core since 23 November 2026, #307).
        assertTrue(json.headers().firstValue("Content-Type").orElse("")
                .startsWith("application/ld+json;profile=\"https://www.w3.org/ns/lws/v1\""),
                json.headers().firstValue("Content-Type").orElse(""));
        JsonObject doc = parse(json.body());
        assertEquals("Container", doc.getString("type"));
        assertEquals(baseUrl + "/cnt/", doc.getString("id"));
        assertEquals(1, doc.getInt("totalItems"));
        JsonObject item = doc.getJsonArray("items").getJsonObject(0);
        assertEquals(baseUrl + "/cnt/note.txt", item.getString("id"));
        assertEquals("DataResource", item.getString("type"));
        // A data resource's description "MUST also include: representations" (since 23 November 2026,
        // #277): the representation in the media type it was created with, with its format (MUST) and
        // size (SHOULD). Until then `format` and `size` were the member's own (`format` was
        // `mediaType` until the drafts of 21 August 2026).
        jakarta.json.JsonArray representations = item.getJsonArray("representations");
        assertEquals(1, representations.size());
        assertEquals("text/plain", representations.getJsonObject(0).getString("format"));
        assertEquals(8, representations.getJsonObject(0).getJsonNumber("size").longValue());
        assertFalse(item.containsKey("format"));
        assertFalse(item.containsKey("size"));
        assertFalse(item.containsKey("mediaType"));
        assertTrue(item.containsKey("modified"));

        // The Content-Type is echoed across the JSON family (same body), application/lws+json (the
        // earlier drafts' media type) included; text/turtle yields RDF.
        assertTrue(send("GET", "/cnt/", null, "Accept", "application/json").headers()
                .firstValue("Content-Type").orElse("").startsWith("application/json"));
        assertTrue(send("GET", "/cnt/", null, "Accept", "application/lws+json").headers()
                .firstValue("Content-Type").orElse("").startsWith("application/lws+json"));
        assertTrue(send("GET", "/cnt/", null, "Accept", "application/ld+json").headers()
                .firstValue("Content-Type").orElse("").startsWith("application/ld+json"));
        HttpResponse<String> turtle = send("GET", "/cnt/", null, "Accept", "text/turtle");
        assertTrue(turtle.headers().firstValue("Content-Type").orElse("").startsWith("text/turtle"));
        assertTrue(turtle.body().contains("/cnt/note.txt"));
    }

    @Test
    void byteRangeRequestsAreSupported() throws Exception {
        assertEquals(201, send("PUT", "/range.bin", "0123456789", "Content-Type", "application/octet-stream")
                .statusCode());

        HttpResponse<String> full = send("GET", "/range.bin", null);
        assertEquals(200, full.statusCode());
        assertEquals("bytes", full.headers().firstValue("Accept-Ranges").orElse(""));

        HttpResponse<String> head = send("GET", "/range.bin", null, "Range", "bytes=0-3");
        assertEquals(206, head.statusCode());
        assertEquals("bytes 0-3/10", head.headers().firstValue("Content-Range").orElse(""));
        assertEquals("0123", head.body());

        assertEquals("56789", send("GET", "/range.bin", null, "Range", "bytes=5-").body());
        assertEquals("89", send("GET", "/range.bin", null, "Range", "bytes=-2").body());

        HttpResponse<String> unsatisfiable = send("GET", "/range.bin", null, "Range", "bytes=50-60");
        assertEquals(416, unsatisfiable.statusCode());
        assertEquals("bytes */10", unsatisfiable.headers().firstValue("Content-Range").orElse(""));
        // Problem details, as every other error (Touchstone error-problem-details-416): it had been the
        // resource's own application/octet-stream, with no body.
        assertTrue(unsatisfiable.headers().firstValue("Content-Type").orElse("")
                .startsWith("application/problem+json"), unsatisfiable.headers().toString());
        assertEquals(416, Json.createReader(new java.io.StringReader(unsatisfiable.body())).readObject()
                .getInt("status"));
    }

    @Test
    void replacingAResourceIsConditional() throws Exception {
        assertEquals(201, send("PUT", "/cput", "<#it> <http://schema.org/name> \"v1\" .",
                "Content-Type", "text/turtle").statusCode());

        // Unconditional replacement is rejected.
        assertEquals(428, send("PUT", "/cput", "<#it> <http://schema.org/name> \"v2\" .",
                "Content-Type", "text/turtle").statusCode());

        String etag = send("GET", "/cput", null).headers().firstValue("ETag").orElseThrow();
        // Stale precondition fails.
        assertEquals(412, send("PUT", "/cput", "<#it> <http://schema.org/name> \"v2\" .",
                "Content-Type", "text/turtle", "If-Match", "\"deadbeef00000000\"").statusCode());
        // Correct precondition succeeds.
        assertEquals(204, send("PUT", "/cput", "<#it> <http://schema.org/name> \"v2\" .",
                "Content-Type", "text/turtle", "If-Match", etag).statusCode());
    }

    @Test
    void responsesCarryMetadataLinkRelations() throws Exception {
        assertEquals(201, send("PUT", "/links", "<#it> <http://schema.org/name> \"x\" .",
                "Content-Type", "text/turtle").statusCode());

        List<String> links = send("GET", "/links", null).headers().allValues("Link");
        assertTrue(links.stream().anyMatch(l -> l.contains(baseUrl + "/") && l.contains("rel=\"up\"")), links.toString());
        assertTrue(links.stream().anyMatch(l ->
                l.contains(baseUrl + "/links.meta") && l.contains("rel=\"linkset\"")), links.toString());

        // The storage root has no parent: rel="up" must be absent, but rel="linkset" present.
        List<String> rootLinks = send("GET", "/", null, "Accept", "text/turtle").headers().allValues("Link");
        assertFalse(rootLinks.stream().anyMatch(l -> l.contains("rel=\"up\"")), rootLinks.toString());
        assertTrue(rootLinks.stream().anyMatch(l -> l.contains("rel=\"linkset\"")), rootLinks.toString());
    }

    @Test
    void linksetResourceReadAndConditionalWrite() throws Exception {
        assertEquals(201, send("PUT", "/lset", "<#it> <http://schema.org/name> \"x\" .",
                "Content-Type", "text/turtle").statusCode());

        HttpResponse<String> get = send("GET", "/lset.meta", null);
        assertEquals(200, get.statusCode());
        assertTrue(get.headers().firstValue("Content-Type").orElse("").startsWith("application/linkset+json"));
        assertTrue(get.headers().firstValue("Accept-Patch").orElse("").contains("merge-patch+json"));
        String etag = get.headers().firstValue("ETag").orElseThrow();
        JsonObject anchor = parse(get.body()).getJsonArray("linkset").getJsonObject(0);
        assertEquals(baseUrl + "/lset", anchor.getString("anchor"));
        assertEquals("https://www.w3.org/ns/lws#DataResource",
                anchor.getJsonArray("type").getJsonObject(0).getString("href"));
        assertEquals(baseUrl + "/", anchor.getJsonArray("up").getJsonObject(0).getString("href"));

        HttpResponse<String> options = send("OPTIONS", "/lset.meta", null);
        assertEquals(204, options.statusCode());
        assertTrue(options.headers().firstValue("Allow").orElse("").contains("PATCH"));

        // Metadata writes MUST be conditional.
        assertEquals(428, send("PATCH", "/lset.meta", "{\"profile\":[{\"href\":\"https://shapes.example/S\"}]}",
                "Content-Type", "application/merge-patch+json").statusCode());
        // Wrong patch media type.
        assertEquals(415, send("PUT", "/lset.meta", "{}", "Content-Type", "application/json", "If-Match", etag)
                .statusCode());

        // Conditional JSON Merge Patch adds a user-managed link.
        HttpResponse<String> patched = send("PATCH", "/lset.meta",
                "{\"profile\":[{\"href\":\"https://shapes.example/S\"}]}",
                "Content-Type", "application/merge-patch+json", "If-Match", etag);
        assertEquals(204, patched.statusCode());

        JsonObject after = parse(send("GET", "/lset.meta", null).body()).getJsonArray("linkset").getJsonObject(0);
        assertEquals("https://shapes.example/S",
                after.getJsonArray("profile").getJsonObject(0).getString("href"));

        // A stale precondition is rejected.
        assertEquals(412, send("PATCH", "/lset.meta", "{\"license\":[{\"href\":\"https://x/\"}]}",
                "Content-Type", "application/merge-patch+json", "If-Match", "\"deadbeef00000000\"").statusCode());
    }

    /**
     * A merge patch in the RFC 9264 form a GET returns is understood, not silently ignored
     * (Touchstone linkset-patch-merge): here the whole document read back, plus a license. An entry
     * for another anchor adds links about that anchor (lws10-core, Metadata, since 14 December 2026:
     * user-defined links "including links with anchors different from the primary resource"), and a
     * stale validator is a 412 before the body is read.
     */
    @Test
    void linksetMergePatchInTheDocumentFormItWasReadIn() throws Exception {
        assertEquals(201, send("PUT", "/ldoc", "<#it> <http://schema.org/name> \"x\" .",
                "Content-Type", "text/turtle").statusCode());
        HttpResponse<String> get = send("GET", "/ldoc.meta", null);
        JsonObject entry = parse(get.body()).getJsonArray("linkset").getJsonObject(0);
        String patch = "{\"linkset\":[" + jakarta.json.Json.createObjectBuilder(entry)
                .add("license", jakarta.json.Json.createArrayBuilder().add(jakarta.json.Json
                        .createObjectBuilder().add("href", "https://creativecommons.org/licenses/by/4.0/")))
                .build() + "]}";

        assertEquals(204, send("PATCH", "/ldoc.meta", patch, "Content-Type", "application/merge-patch+json",
                "If-Match", get.headers().firstValue("ETag").orElseThrow()).statusCode());

        HttpResponse<String> after = send("GET", "/ldoc.meta", null);
        JsonObject a = parse(after.body()).getJsonArray("linkset").getJsonObject(0);
        assertEquals("https://creativecommons.org/licenses/by/4.0/",
                a.getJsonArray("license").getJsonObject(0).getString("href"));
        assertEquals(entry.get("up"), a.get("up"), "server-managed links are untouched");

        String other = "{\"linkset\":[{\"anchor\":\"" + baseUrl + "/elsewhere\","
                + "\"license\":[{\"href\":\"https://x/\"}]}]}";
        String etag = after.headers().firstValue("ETag").orElseThrow();
        assertEquals(412, send("PATCH", "/ldoc.meta", other, "Content-Type", "application/merge-patch+json",
                "If-Match", "\"deadbeef00000000\"").statusCode());
        assertEquals(204, send("PATCH", "/ldoc.meta", other, "Content-Type", "application/merge-patch+json",
                "If-Match", etag).statusCode());
        jakarta.json.JsonArray contexts = parse(send("GET", "/ldoc.meta", null).body()).getJsonArray("linkset");
        assertEquals(2, contexts.size());
        assertEquals(baseUrl + "/ldoc", contexts.getJsonObject(0).getString("anchor"));
        assertEquals(baseUrl + "/elsewhere", contexts.getJsonObject(1).getString("anchor"));
        assertEquals("https://x/", contexts.getJsonObject(1).getJsonArray("license").getJsonObject(0).getString("href"));
    }

    @Test
    void deletingAResourceRemovesItsLinkset() throws Exception {
        assertEquals(201, send("PUT", "/del", "<#it> <http://schema.org/name> \"x\" .",
                "Content-Type", "text/turtle").statusCode());
        String etag = send("GET", "/del.meta", null).headers().firstValue("ETag").orElseThrow();
        assertEquals(204, send("PATCH", "/del.meta", "{\"profile\":[{\"href\":\"https://shapes.example/S\"}]}",
                "Content-Type", "application/merge-patch+json", "If-Match", etag).statusCode());
        assertEquals(200, send("GET", "/del.meta", null).statusCode());

        assertEquals(204, send("DELETE", "/del", null).statusCode());
        assertEquals(404, send("GET", "/del.meta", null).statusCode());

        // A resource created at the same path must not inherit the dead one's metadata: the linkset
        // is erased in the transaction that deletes the resource, not by a listener afterwards that
        // could fail and only log (finding H24).
        assertEquals(201, send("PUT", "/del", "<#it> <http://schema.org/name> \"y\" .",
                "Content-Type", "text/turtle").statusCode());
        JsonObject reborn = parse(send("GET", "/del.meta", null).body()).getJsonArray("linkset").getJsonObject(0);
        assertFalse(reborn.containsKey("profile"), "a re-created path must not resurrect the old linkset");
    }

    /**
     * The storage description is a controlled identifier document served as
     * {@code application/cid} (lws10-core, Discovery, since 23 November 2026; it was
     * {@code application/lws+cid}), with the mandatory {@code StorageRoot}
     * service; and the storage URI — this server's root container URI — answers with it unless
     * the client asks for a container representation.
     */
    @Test
    void storageDescriptionIsACidDocumentAtTheStorageUri() throws Exception {
        HttpResponse<String> r = send("GET", "/.lws/storage-description", null);
        assertEquals(200, r.statusCode());
        assertTrue(r.headers().firstValue("Content-Type").orElse("").startsWith("application/cid"));
        JsonObject doc = parse(r.body());
        assertEquals("Storage", doc.getString("type"));
        assertEquals(baseUrl + "/", doc.getString("id"));
        assertEquals("https://www.w3.org/ns/cid/v1", doc.getJsonArray("@context").getString(0));
        assertEquals("https://www.w3.org/ns/lws/v1", doc.getJsonArray("@context").getString(1));

        boolean hasRoot = false;
        boolean hasNotification = false;
        for (JsonValue v : doc.getJsonArray("service")) {
            JsonObject s = v.asJsonObject();
            if (s.getString("type").equals("StorageRoot") && s.getString("serviceEndpoint").equals(baseUrl + "/")) {
                hasRoot = true;
                // The version of the core this storage implements, which the service MUST name
                // (Specification Versions, w3c/lws-protocol#317 of 18 December 2026).
                assertTrue(s.containsKey("conformsTo") && s.getJsonArray("conformsTo").getValuesAs(
                        jakarta.json.JsonString::getString).contains("https://www.w3.org/TR/lws10-core/"), s.toString());
            }
            if (s.getString("type").equals("NotificationService")) {
                hasNotification = true;
                assertTrue(s.containsKey("conformsTo") && s.getJsonArray("conformsTo").getValuesAs(
                        jakarta.json.JsonString::getString)
                        .contains("https://www.w3.org/TR/lws10-notifications-webhook/"), s.toString());
            }
        }
        assertTrue(hasRoot, "the service array MUST contain a StorageRoot service: " + r.body());
        assertTrue(hasNotification, r.body());

        // The storage URI dereferences to the same document, by default and on request...
        HttpResponse<String> storage = send("GET", "/", null);
        assertEquals(200, storage.statusCode());
        assertTrue(storage.headers().firstValue("Content-Type").orElse("").startsWith("application/cid"),
                storage.headers().toString());
        assertEquals(doc, parse(storage.body()));
        assertTrue(ct("/", "application/cid").startsWith("application/cid"));
        assertTrue(ct("/", "application/lws+cid").startsWith("application/lws+cid"),
                "the earlier drafts' media type, asked for by name");
        // ...and to the root container when a container representation is what the client asks for.
        String inProfile = "application/ld+json;profile=\"https://www.w3.org/ns/lws/v1\"";
        assertTrue(ct("/", inProfile).startsWith(inProfile));
        assertEquals("Container", parse(send("GET", "/", null, "Accept", inProfile).body()).getString("type"));
        assertTrue(ct("/", "application/lws+json").startsWith("application/lws+json"));
        assertTrue(ct("/", "text/turtle").startsWith("text/turtle"));

        // Other representations stay available via negotiation, the same JSON under another name.
        assertTrue(ct("/.lws/storage-description", "application/json").startsWith("application/json"));
        assertTrue(ct("/.lws/storage-description", "application/ld+json").startsWith("application/ld+json"));
        assertTrue(ct("/.lws/storage-description", "text/turtle").startsWith("text/turtle"));
    }

    /** Every Storage Resource links to its storage (lws10-core, Discovery and Binding). */
    @Test
    void everyResourceLinksToItsStorage() throws Exception {
        assertEquals(201, send("PUT", "/linked", "x", "Content-Type", "text/plain").statusCode());
        String storageLink = "<" + baseUrl + "/>; rel=\"https://www.w3.org/ns/lws#storage\"";
        for (String path : new String[] {"/linked", "/linked.meta", "/.lws/storage-description"}) {
            HttpResponse<String> r = send("GET", path, null);
            assertEquals(200, r.statusCode(), path);
            assertTrue(r.headers().allValues("Link").contains(storageLink),
                    path + " links to its storage: " + r.headers().allValues("Link"));
            assertFalse(r.headers().allValues("Link").stream().anyMatch(l -> l.contains("storageDescription")),
                    "the pre-lws10-core relation is gone: " + r.headers().allValues("Link"));
        }
        HttpResponse<String> head = send("HEAD", "/linked", null);
        assertTrue(head.headers().allValues("Link").contains(storageLink), "HEAD too");
    }

    private String ct(String path, String accept) throws Exception {
        return send("GET", path, null, "Accept", accept).headers().firstValue("Content-Type").orElse("");
    }

    @Test
    void recursiveContainerDelete() throws Exception {
        assertEquals(201, send("PUT", "/tree/", null,
                "Link", "<https://www.w3.org/ns/lws#Container>; rel=\"type\"").statusCode());
        assertEquals(201, send("PUT", "/tree/sub/", null,
                "Link", "<https://www.w3.org/ns/lws#Container>; rel=\"type\"").statusCode());
        assertEquals(201, send("PUT", "/tree/sub/leaf", "hi", "Content-Type", "text/plain").statusCode());

        // A non-empty container without Depth is refused.
        assertEquals(409, send("DELETE", "/tree/", null).statusCode());

        // Depth: infinity removes the container and its whole subtree.
        assertEquals(204, send("DELETE", "/tree/", null, "Depth", "infinity").statusCode());
        assertEquals(404, send("GET", "/tree/", null).statusCode());
        assertEquals(404, send("GET", "/tree/sub/", null).statusCode());
        assertEquals(404, send("GET", "/tree/sub/leaf", null).statusCode());
    }

    @Test
    void ifModifiedSinceConditionalGet() throws Exception {
        assertEquals(201, send("PUT", "/ims", "<#it> <http://schema.org/name> \"x\" .",
                "Content-Type", "text/turtle").statusCode());
        String lastModified = send("GET", "/ims", null).headers().firstValue("Last-Modified").orElseThrow();

        // Unchanged since its own Last-Modified -> 304.
        assertEquals(304, send("GET", "/ims", null, "If-Modified-Since", lastModified).statusCode());
        // Modified since a long-past date -> 200.
        assertEquals(200, send("GET", "/ims", null, "If-Modified-Since", "Mon, 01 Jan 1990 00:00:00 GMT").statusCode());

        // What the server SENDS must be an IMF-fixdate — a two-digit day, which
        // DateTimeFormatter.RFC_1123_DATE_TIME does not produce (RFC 9110 §5.6.7).
        assertTrue(lastModified.matches("\\w{3}, \\d{2} \\w{3} \\d{4} \\d{2}:\\d{2}:\\d{2} GMT"),
                "Last-Modified must be an IMF-fixdate: " + lastModified);

        // ...and what it ACCEPTS is wider, which is a separate requirement in the same section and
        // was briefly broken by fixing the sender. The unpadded day is the sharp case: it is exactly
        // what this server itself emitted before the sender was corrected, so a client echoing a
        // validator it cached then would silently have lost conditional GET — an unparseable
        // If-Modified-Since is treated as absent, so the answer is a full 200.
        String unpadded = lastModified.replaceFirst(", 0(\\d) ", ", $1 ");
        if (!unpadded.equals(lastModified)) {
            assertEquals(304, send("GET", "/ims", null, "If-Modified-Since", unpadded).statusCode(),
                    "an unpadded day must still be understood: " + unpadded);
        }
        assertEquals(304, send("GET", "/ims", null, "If-Modified-Since",
                lastModified.toUpperCase(java.util.Locale.ROOT)).statusCode(),
                "the date is case-insensitive");
        assertEquals(304, send("GET", "/ims", null, "If-Modified-Since",
                lastModified.replace("GMT", "+0000")).statusCode(),
                "a numeric offset must still be understood");
    }

    @Test
    void sparqlUpdateLoadAndServiceAreBlocked() throws Exception {
        assertEquals(201, send("PUT", "/su", "<#it> <http://schema.org/name> \"x\" .",
                "Content-Type", "text/turtle").statusCode());
        // A local update works. PATCH names the version it changes, as PUT does (prior-review 14).
        assertEquals(204, send("PATCH", "/su", "INSERT DATA { <http://x/> <http://schema.org/name> \"y\" }",
                "Content-Type", "application/sparql-update", "If-Match", etagOf("/su")).statusCode());
        // LOAD (SSRF) is refused.
        assertEquals(403, send("PATCH", "/su", "LOAD <http://169.254.169.254/latest/meta-data/>",
                "Content-Type", "application/sparql-update").statusCode());
        // SERVICE inside a WHERE is refused.
        assertEquals(403, send("PATCH", "/su", "INSERT { <http://x/> <http://schema.org/name> ?n } "
                + "WHERE { SERVICE <http://evil.example/sparql> { <http://x/> <http://schema.org/name> ?n } }",
                "Content-Type", "application/sparql-update").statusCode());
    }

    @Test
    void errorsUseProblemJson() throws Exception {
        HttpResponse<String> notFound = send("GET", "/no-such-resource", null);
        assertEquals(404, notFound.statusCode());
        assertTrue(notFound.headers().firstValue("Content-Type").orElse("").startsWith("application/problem+json"));
        JsonObject problem = parse(notFound.body());
        assertEquals(404, problem.getInt("status"));
        assertTrue(problem.containsKey("title"));
    }

    @Test
    void linksetJsonPatch() throws Exception {
        assertEquals(201, send("PUT", "/ljp", "<#it> <http://schema.org/name> \"x\" .",
                "Content-Type", "text/turtle").statusCode());
        HttpResponse<String> meta = send("GET", "/ljp.meta", null);
        // The linkset advertises both PATCH formats.
        assertTrue(meta.headers().firstValue("Accept-Patch").orElse("").contains("json-patch+json"));
        String etag = meta.headers().firstValue("ETag").orElseThrow();

        // RFC 6902 add of a user-managed relation (conditional, like merge patch).
        assertEquals(204, send("PATCH", "/ljp.meta",
                "[{\"op\":\"add\",\"path\":\"/profile\",\"value\":[{\"href\":\"https://shapes.example/S\"}]}]",
                "Content-Type", "application/json-patch+json", "If-Match", etag).statusCode());

        JsonObject after = parse(send("GET", "/ljp.meta", null).body()).getJsonArray("linkset").getJsonObject(0);
        assertEquals("https://shapes.example/S",
                after.getJsonArray("profile").getJsonObject(0).getString("href"));
    }

    /**
     * JSON Patch, the format a linkset MUST take (w3c/lws-protocol#255), addresses the document a GET
     * returns: {@code /linkset/0} is the resource's own link context object. These are the requests
     * Touchstone's linkset-patch-json-patch, linkset-up-not-redirected and linkset-patch-stays-linkset
     * send.
     */
    @Test
    void linksetJsonPatchAddressesTheDocumentAGetReturns() throws Exception {
        assertEquals(201, send("PUT", "/ljd", "<#it> <http://schema.org/name> \"x\" .",
                "Content-Type", "text/turtle").statusCode());
        HttpResponse<String> meta = send("GET", "/ljd.meta", null);
        assertTrue(meta.headers().firstValue("Accept-Patch").orElse("").startsWith("application/json-patch+json"),
                "JSON Patch is advertised first: " + meta.headers().firstValue("Accept-Patch"));
        JsonObject before = parse(meta.body()).getJsonArray("linkset").getJsonObject(0);

        assertEquals(204, send("PATCH", "/ljd.meta",
                "[{\"op\":\"add\",\"path\":\"/linkset/0/license\","
                        + "\"value\":[{\"href\":\"https://creativecommons.org/licenses/by/4.0/\"}]}]",
                "Content-Type", "application/json-patch+json",
                "If-Match", meta.headers().firstValue("ETag").orElseThrow()).statusCode());
        JsonObject after = parse(send("GET", "/ljd.meta", null).body()).getJsonArray("linkset").getJsonObject(0);
        assertEquals("https://creativecommons.org/licenses/by/4.0/",
                after.getJsonArray("license").getJsonObject(0).getString("href"));
        assertEquals(before.get("up"), after.get("up"), "server-managed links are untouched");
        assertEquals(before.get("type"), after.get("type"), "server-managed links are untouched");

        // A forged parent is ignored, as a server-managed relation is everywhere: rel="up" is unchanged.
        String tag = send("GET", "/ljd.meta", null).headers().firstValue("ETag").orElseThrow();
        int forged = send("PATCH", "/ljd.meta",
                "[{\"op\":\"add\",\"path\":\"/linkset/0/up\","
                        + "\"value\":[{\"href\":\"https://linkset.invalid/forged-parent/\"}]}]",
                "Content-Type", "application/json-patch+json", "If-Match", tag).statusCode();
        assertTrue(forged == 204 || forged / 100 == 4, "status " + forged);
        assertEquals(before.get("up"), parse(send("GET", "/ljd.meta", null).body())
                .getJsonArray("linkset").getJsonObject(0).get("up"));

        // A patch that would leave something that is not a linkset document is refused.
        tag = send("GET", "/ljd.meta", null).headers().firstValue("ETag").orElseThrow();
        assertEquals(422, send("PATCH", "/ljd.meta",
                "[{\"op\":\"replace\",\"path\":\"/linkset\",\"value\":\"not a linkset\"}]",
                "Content-Type", "application/json-patch+json", "If-Match", tag).statusCode());

        // All or nothing: a failed test after an add is a 409, and the linkset keeps its tag.
        assertEquals(409, send("PATCH", "/ljd.meta",
                "[{\"op\":\"add\",\"path\":\"/linkset/0/author\",\"value\":[{\"href\":\"https://example.org/a\"}]},"
                        + "{\"op\":\"test\",\"path\":\"/linkset/0/anchor\",\"value\":\"https://example.org/other\"}]",
                "Content-Type", "application/json-patch+json", "If-Match", tag).statusCode());
        assertEquals(tag, send("GET", "/ljd.meta", null).headers().firstValue("ETag").orElseThrow());

        // And remove takes the license away again.
        assertEquals(204, send("PATCH", "/ljd.meta",
                "[{\"op\":\"remove\",\"path\":\"/linkset/0/license\"}]",
                "Content-Type", "application/json-patch+json", "If-Match", tag).statusCode());
        assertFalse(parse(send("GET", "/ljd.meta", null).body()).getJsonArray("linkset").getJsonObject(0)
                .containsKey("license"));
    }

    @Test
    void preferSetLinksetCombinedWrite() throws Exception {
        // A Link header without Prefer: set-linkset does NOT touch the linkset (off by default).
        assertEquals(201, send("PUT", "/sl0", "<#it> <http://schema.org/name> \"x\" .",
                "Content-Type", "text/turtle",
                "Link", "<https://shapes.example/S>; rel=\"profile\"").statusCode());
        assertFalse(parse(send("GET", "/sl0.meta", null).body())
                .getJsonArray("linkset").getJsonObject(0).containsKey("profile"),
                "Link headers must be ignored without Prefer: set-linkset");

        // PUT content + Prefer: set-linkset replaces the linkset from the Link headers, anchors and
        // target attributes included.
        HttpResponse<String> put = send("PUT", "/sl", "<#it> <http://schema.org/name> \"x\" .",
                "Content-Type", "text/turtle", "Prefer", "set-linkset",
                "Link", "<https://shapes.example/S>; rel=\"profile\"; title=\"Shape\"",
                "Link", "<https://people.example/alice>; rel=\"author\"; anchor=\"#it\"");
        assertEquals(201, put.statusCode());
        assertEquals("set-linkset", put.headers().firstValue("Preference-Applied").orElse(""));
        jakarta.json.JsonArray contexts = parse(send("GET", "/sl.meta", null).body()).getJsonArray("linkset");
        JsonObject m = contexts.getJsonObject(0);
        assertEquals("https://shapes.example/S", m.getJsonArray("profile").getJsonObject(0).getString("href"));
        assertEquals("Shape", m.getJsonArray("profile").getJsonObject(0).getString("title"));
        assertEquals(baseUrl + "/sl#it", contexts.getJsonObject(1).getString("anchor"));

        // PATCH content + Prefer: set-linkset merges another relation, keeping profile.
        assertEquals(204, send("PATCH", "/sl", "INSERT DATA { <http://ex/s> <http://schema.org/x> \"y\" }",
                "Content-Type", "application/sparql-update", "Prefer", "set-linkset",
                "If-Match", etagOf("/sl"),
                "Link", "<https://example/lic>; rel=\"license\"").statusCode());
        JsonObject after = parse(send("GET", "/sl.meta", null).body()).getJsonArray("linkset").getJsonObject(0);
        assertEquals("https://shapes.example/S", after.getJsonArray("profile").getJsonObject(0).getString("href"));
        assertEquals("https://example/lic", after.getJsonArray("license").getJsonObject(0).getString("href"));

        // A read-only link stated otherwise than it is refuses the whole write, before the content is
        // touched (lws10-core, Update Resource: content and metadata are one atomic operation).
        String tag = etagOf("/sl");
        assertEquals(409, send("PUT", "/sl", "<#it> <http://schema.org/name> \"changed\" .",
                "Content-Type", "text/turtle", "Prefer", "set-linkset", "If-Match", tag,
                "Link", "<https://shapes.example/S>; rel=\"describedby\"").statusCode());
        assertEquals(tag, etagOf("/sl"), "the content was not written either");
        // Echoing the server's own headers back is no attempt to change them.
        HttpResponse<String> read = send("GET", "/sl", null);
        java.util.List<String> echoed = new java.util.ArrayList<>();
        for (String link : read.headers().allValues("Link")) {
            echoed.add("Link");
            echoed.add(link);
        }
        echoed.addAll(java.util.List.of("Content-Type", "text/turtle", "Prefer", "set-linkset", "If-Match", tag));
        assertEquals(204, send("PUT", "/sl", "<#it> <http://schema.org/name> \"echoed\" .",
                echoed.toArray(new String[0])).statusCode());
    }

    @Test
    void preferLinkRelationsFiltersLinksetRead() throws Exception {
        assertEquals(201, send("PUT", "/plr", "<#it> <http://schema.org/name> \"x\" .",
                "Content-Type", "text/turtle").statusCode());
        String etag = send("GET", "/plr.meta", null).headers().firstValue("ETag").orElseThrow();
        assertEquals(204, send("PATCH", "/plr.meta", "{\"profile\":[{\"href\":\"https://shapes.example/S\"}]}",
                "Content-Type", "application/merge-patch+json", "If-Match", etag).statusCode());

        // include="up" -> only the anchor and the up relation are returned.
        HttpResponse<String> inc = send("GET", "/plr.meta", null, "Prefer", "include=\"up\"");
        assertEquals("include", inc.headers().firstValue("Preference-Applied").orElse(""));
        JsonObject m = parse(inc.body()).getJsonArray("linkset").getJsonObject(0);
        assertTrue(m.containsKey("anchor") && m.containsKey("up"));
        assertFalse(m.containsKey("profile"));
        assertFalse(m.containsKey("type"));

        // omit="profile" -> that relation is dropped, the rest retained.
        HttpResponse<String> om = send("GET", "/plr.meta", null, "Prefer", "omit=\"profile\"");
        assertEquals("omit", om.headers().firstValue("Preference-Applied").orElse(""));
        JsonObject m2 = parse(om.body()).getJsonArray("linkset").getJsonObject(0);
        assertFalse(m2.containsKey("profile"));
        assertTrue(m2.containsKey("type"));
    }

    /**
     * Since the core draft of 14 December 2026 a linkset's content is "a set of web links", each of
     * which is also a {@code Link} header of its resource, and arbitrary metadata has a place of its
     * own, the description resource. A literal-valued relation is therefore refused; target
     * attributes such as {@code title} are part of a link and are kept.
     */
    @Test
    void aLinksetHoldsLinksNotLiterals() throws Exception {
        assertEquals(201, send("PUT", "/lit", "<#it> <http://schema.org/name> \"x\" .",
                "Content-Type", "text/turtle").statusCode());
        String etag = send("GET", "/lit.meta", null).headers().firstValue("ETag").orElseThrow();
        for (String notLinks : new String[] {"{\"title\":\"My Document\"}", "{\"creator\":[\"Alice\",\"Bob\"]}",
                "{\"profile\":[{\"title\":\"no href\"}]}", "{\"two words\":[{\"href\":\"https://x/\"}]}"}) {
            assertEquals(422, send("PATCH", "/lit.meta", notLinks, "Content-Type", "application/merge-patch+json",
                    "If-Match", etag).statusCode(), notLinks);
        }
        assertEquals(204, send("PATCH", "/lit.meta",
                "{\"profile\":[{\"href\":\"https://shapes.example/S\",\"title\":\"Schema\"}]}",
                "Content-Type", "application/merge-patch+json", "If-Match", etag).statusCode());
        JsonObject m = parse(send("GET", "/lit.meta", null).body()).getJsonArray("linkset").getJsonObject(0);
        assertEquals("Schema", m.getJsonArray("profile").getJsonObject(0).getString("title"));
    }

    // ----- lws10-core, Metadata: the Working Draft of 14 December 2026 (w3c/lws-protocol #323) -----

    /**
     * "The following restricted links relation types MUST have exactly one link in every linkset
     * resource, with the primary resource as their anchor": linkset, describedby (the description
     * resource) and the storage. "Any attempt by a client to modify them is an error and MUST be
     * rejected as such by the server" -- whether it changes one, removes one by merge patch or JSON
     * Patch, or reaches it through an anchor equivalent to the resource's. Stating them as they are,
     * or leaving them out of a PUT, is no attempt.
     */
    @Test
    void theLinksetHasItsReadOnlyLinksAndRefusesEveryChangeToThem() throws Exception {
        assertEquals(201, send("PUT", "/ro", "x", "Content-Type", "text/plain").statusCode());
        HttpResponse<String> get = send("GET", "/ro.meta", null);
        JsonObject own = parse(get.body()).getJsonArray("linkset").getJsonObject(0);
        assertEquals(baseUrl + "/ro", own.getString("anchor"));
        assertEquals(baseUrl + "/ro.meta", own.getJsonArray("linkset").getJsonObject(0).getString("href"));
        assertEquals(baseUrl + "/ro.desc", own.getJsonArray("describedby").getJsonObject(0).getString("href"));
        assertEquals(linkTarget(send("GET", "/ro", null), "https://www.w3.org/ns/lws#storage"),
                own.getJsonArray("https://www.w3.org/ns/lws#storage").getJsonObject(0).getString("href"));
        String etag = get.headers().firstValue("ETag").orElseThrow();
        String upper = baseUrl.replaceFirst("^http://localhost", "HTTP://LOCALHOST");
        String[][] attempts = {
            {"application/merge-patch+json", "{\"describedby\":[{\"href\":\"https://shapes.example/S\"}]}"},
            {"application/merge-patch+json", "{\"describedby\":null}"},
            {"application/merge-patch+json", "{\"linkset\":[{\"anchor\":\"" + baseUrl + "/ro\",\"linkset\":null}]}"},
            {"application/json-patch+json", "[{\"op\":\"replace\",\"path\":\"/linkset/0/describedby/0/href\","
                    + "\"value\":\"https://shapes.example/S\"}]"},
            {"application/json-patch+json", "[{\"op\":\"remove\",\"path\":\"/linkset/0/https:~1~1www.w3.org~1ns~1lws#storage\"}]"},
            {"application/json-patch+json", "[{\"op\":\"add\",\"path\":\"/describedby\","
                    + "\"value\":[{\"href\":\"https://shapes.example/S\"}]}]"},
            // Relations the server sends itself and keeps out of the linkset.
            {"application/merge-patch+json", "{\"acl\":[{\"href\":\"https://evil.example/acl\"}]}"},
            {"application/merge-patch+json", "{\"linkset\":[{\"anchor\":\"https://elsewhere.example/\","
                    + "\"acl\":[{\"href\":\"https://evil.example/acl\"}]}]}"},
            // An anchor that is the resource's own IRI in another spelling is the resource's own.
            {"application/merge-patch+json", "{\"linkset\":[{\"anchor\":\"" + upper + "/ro\","
                    + "\"describedby\":[{\"href\":\"https://shapes.example/S\"}]}]}"},
            // Another anchor cannot be given the resource's own relations.
            {"application/merge-patch+json", "{\"linkset\":[{\"anchor\":\"https://elsewhere.example/\","
                    + "\"up\":[{\"href\":\"" + baseUrl + "/\"}]}]}"},
        };
        for (String[] attempt : attempts) {
            HttpResponse<String> refused = send("PATCH", "/ro.meta", attempt[1], "Content-Type", attempt[0],
                    "If-Match", etag);
            assertEquals(409, refused.statusCode(), attempt[1] + " -> " + refused.body());
        }
        assertEquals(etag, send("GET", "/ro.meta", null).headers().firstValue("ETag").orElseThrow(),
                "nothing was written");
        // The document as read, PUT back, is no attempt to modify anything.
        assertEquals(204, send("PUT", "/ro.meta", get.body(), "Content-Type", "application/linkset+json",
                "If-Match", etag).statusCode());
        // A PUT that leaves the server-managed links out keeps them.
        assertEquals(204, send("PUT", "/ro.meta", "{\"linkset\":[{\"anchor\":\"" + baseUrl + "/ro\","
                + "\"license\":[{\"href\":\"https://creativecommons.org/licenses/by/4.0/\"}]}]}",
                "Content-Type", "application/linkset+json", "If-Match", etag).statusCode());
        JsonObject kept = parse(send("GET", "/ro.meta", null).body()).getJsonArray("linkset").getJsonObject(0);
        assertEquals(baseUrl + "/ro.desc", kept.getJsonArray("describedby").getJsonObject(0).getString("href"));
        assertTrue(kept.containsKey("license"));
        String tag = etagOf("/ro.meta");
        assertEquals(409, send("PUT", "/ro.meta", "{\"linkset\":[{\"anchor\":\"" + baseUrl + "/ro\","
                + "\"describedby\":[{\"href\":\"https://shapes.example/S\"}]}]}",
                "Content-Type", "application/linkset+json", "If-Match", tag).statusCode());
    }

    /**
     * "All responses MUST include all the links described in the associated linkset resource, as HTTP
     * Link headers": the user-defined links with their target attributes, and links anchored
     * elsewhere with their anchor. Prefer may omit or select relations, but never linkset, up, type
     * or the storage link ("In all cases, the server MUST include").
     */
    @Test
    void everyLinkOfTheLinksetIsALinkHeaderOfItsResource() throws Exception {
        assertEquals(201, send("PUT", "/hdr", "x", "Content-Type", "text/plain").statusCode());
        assertEquals(204, send("PATCH", "/hdr.meta", "["
                + "{\"op\":\"add\",\"path\":\"/linkset/0/license\",\"value\":"
                + "[{\"href\":\"https://creativecommons.org/licenses/by/4.0/\",\"title\":\"CC BY\"}]},"
                + "{\"op\":\"add\",\"path\":\"/linkset/-\",\"value\":"
                + "{\"anchor\":\"" + baseUrl + "/hdr#part\",\"author\":[{\"href\":\"https://people.example/a\"}]}}]",
                "Content-Type", "application/json-patch+json", "If-Match", etagOf("/hdr.meta")).statusCode());
        for (String method : new String[] {"GET", "HEAD"}) {
            java.util.List<String> links = send(method, "/hdr", null).headers().allValues("Link");
            assertTrue(links.contains("<https://creativecommons.org/licenses/by/4.0/>; rel=\"license\"; title=\"CC BY\""),
                    links.toString());
            assertTrue(links.contains("<https://people.example/a>; rel=\"author\"; anchor=\"" + baseUrl + "/hdr#part\""),
                    links.toString());
            assertTrue(links.contains("<" + baseUrl + "/hdr.desc>; rel=\"describedby\"; type=\"text/turtle\""),
                    links.toString());
        }
        HttpResponse<String> omitted = send("GET", "/hdr", null, "Prefer", "omit=\"license describedby\"");
        assertEquals("omit", omitted.headers().firstValue("Preference-Applied").orElse(""));
        java.util.List<String> links = omitted.headers().allValues("Link");
        assertFalse(links.stream().anyMatch(l -> l.contains("rel=\"license\"") || l.contains("rel=\"describedby\"")),
                links.toString());
        for (String always : new String[] {"rel=\"linkset\"", "rel=\"up\"", "rel=\"type\"",
                "rel=\"https://www.w3.org/ns/lws#storage\""}) {
            assertTrue(links.stream().anyMatch(l -> l.contains(always)), always + " in " + links);
        }
        java.util.List<String> only = send("GET", "/hdr", null, "Prefer", "include=\"author\"")
                .headers().allValues("Link");
        assertTrue(only.stream().anyMatch(l -> l.contains("rel=\"author\"")), only.toString());
        assertFalse(only.stream().anyMatch(l -> l.contains("rel=\"license\"")), only.toString());
        assertTrue(only.stream().anyMatch(l -> l.contains("rel=\"linkset\"")), only.toString());
    }

    /** A linkset whose links would not fit in a response's headers is refused when it is written. */
    @Test
    void aLinksetIsBoundedByWhatItsResourcesHeadersCanCarry() throws Exception {
        assertEquals(201, send("PUT", "/big", "x", "Content-Type", "text/plain").statusCode());
        StringBuilder targets = new StringBuilder();
        for (int i = 0; i < 60; i++) {
            targets.append(i == 0 ? "" : ",").append("{\"href\":\"https://related.example/a/rather/long/path/")
                    .append(i).append("\"}");
        }
        assertEquals(400, send("PATCH", "/big.meta", "{\"related\":[" + targets + "]}",
                "Content-Type", "application/merge-patch+json", "If-Match", etagOf("/big.meta")).statusCode());
    }

    /**
     * "Every container or data resource MUST have an associated description resource, which is
     * created at the same time as the primary resource itself, and is only deleted when the primary
     * resource is deleted. The description resource MUST be available as text/turtle."
     */
    @Test
    void everyResourceHasADescriptionResource() throws Exception {
        assertEquals(201, send("PUT", "/dsc", "x", "Content-Type", "text/plain").statusCode());
        HttpResponse<String> empty = send("GET", "/dsc.desc", null);
        assertEquals(200, empty.statusCode());
        assertTrue(empty.headers().firstValue("Content-Type").orElse("").startsWith("text/turtle"));
        assertTrue(empty.headers().allValues("Link").contains("<" + baseUrl + "/dsc>; rel=\"describes\""),
                empty.headers().allValues("Link").toString());
        String tag = empty.headers().firstValue("ETag").orElseThrow();

        String turtle = "<dsc> <http://purl.org/dc/terms/title> \"A title\" .";
        assertEquals(428, send("PUT", "/dsc.desc", turtle, "Content-Type", "text/turtle").statusCode());
        assertEquals(415, send("PUT", "/dsc.desc", "A title", "Content-Type", "text/plain", "If-Match", tag)
                .statusCode());
        HttpResponse<String> put = send("PUT", "/dsc.desc", turtle, "Content-Type", "text/turtle", "If-Match", tag);
        assertEquals(204, put.statusCode());
        String written = put.headers().firstValue("ETag").orElseThrow();
        assertEquals(412, send("PATCH", "/dsc.desc", "INSERT DATA { <http://x/s> <http://x/p> 1 }",
                "Content-Type", "application/sparql-update", "If-Match", tag).statusCode());
        assertEquals(204, send("PATCH", "/dsc.desc",
                "INSERT DATA { <" + baseUrl + "/dsc> <http://purl.org/dc/terms/creator> \"Alice\" }",
                "Content-Type", "application/sparql-update", "If-Match", written).statusCode());
        String body = send("GET", "/dsc.desc", null, "Accept", "application/n-triples").body();
        assertTrue(body.contains("<" + baseUrl + "/dsc> <http://purl.org/dc/terms/title> \"A title\""), body);
        assertTrue(body.contains("\"Alice\""), body);

        // Deleted only with its resource.
        assertEquals(405, send("DELETE", "/dsc.desc", null).statusCode());
        assertEquals(405, send("POST", "/dsc.desc", turtle, "Content-Type", "text/turtle").statusCode());
        assertEquals(204, send("DELETE", "/dsc", null).statusCode());
        assertEquals(404, send("GET", "/dsc.desc", null).statusCode());
        assertEquals(201, send("PUT", "/dsc", "y", "Content-Type", "text/plain").statusCode());
        assertFalse(send("GET", "/dsc.desc", null, "Accept", "application/n-triples").body().contains("A title"),
                "a resource created again at the same IRI does not inherit the old description");

        // Containers have one too, the storage root included. A name with the suffix is reserved, so
        // a write to one is a write to the description of a resource that is not there.
        assertEquals(201, send("PUT", "/dc/", null, "Link", "<https://www.w3.org/ns/lws#Container>; rel=\"type\"")
                .statusCode());
        assertEquals(200, send("GET", "/dc/.desc", null).statusCode());
        assertEquals(200, send("GET", "/.desc", null).statusCode());
        assertEquals(404, send("GET", "/nothing-here.desc", null).statusCode());
        assertEquals(404, send("PUT", "/dc/notes.desc", "x", "Content-Type", "text/plain").statusCode());
    }

    /**
     * A deleted resource leaves nothing behind for the next one at its IRI, and a replaced one nothing
     * of what it held: neither of its content nor of its description, whatever values they have. A
     * decimal such as {@code 1.50} used to stay, as TDB2 reads it back as {@code 1.5}.
     */
    @Test
    void nothingOfADeletedOrReplacedResourceComesBack() throws Exception {
        String price = "<#it> <http://x.example/price> 1.50, 100.00, 2.0 .";
        String other = "<#it> <http://x.example/name> \"other\" .";
        assertEquals(201, send("PUT", "/price.ttl", price, "Content-Type", "text/turtle").statusCode());
        assertEquals(204, send("PUT", "/price.ttl.desc", price, "Content-Type", "text/turtle",
                "If-Match", etagOf("/price.ttl.desc")).statusCode());

        // Replaced, each by itself.
        assertEquals(204, send("PUT", "/price.ttl", other, "Content-Type", "text/turtle",
                "If-Match", etagOf("/price.ttl")).statusCode());
        assertNoPrice("/price.ttl", true);
        assertEquals(204, send("PUT", "/price.ttl.desc", other, "Content-Type", "text/turtle",
                "If-Match", etagOf("/price.ttl.desc")).statusCode());
        assertNoPrice("/price.ttl.desc", true);

        // Deleted, and created again.
        for (String path : new String[] {"/price.ttl", "/price.ttl.desc"}) {
            assertEquals(204, send("PUT", path, price, "Content-Type", "text/turtle", "If-Match", etagOf(path))
                    .statusCode());
        }
        assertEquals(204, send("DELETE", "/price.ttl", null).statusCode());
        assertEquals(201, send("PUT", "/price.ttl", other, "Content-Type", "text/turtle").statusCode());
        assertNoPrice("/price.ttl", true);
        assertNoPrice("/price.ttl.desc", false);
    }

    private void assertNoPrice(String path, boolean hasOther) throws Exception {
        String body = send("GET", path, null, "Accept", "application/n-triples").body();
        assertFalse(body.contains("price>"), path + " must not hold the old values: " + body);
        assertEquals(hasOther, body.contains("\"other\""), body);
    }

    /** The target of the first {@code Link} header of {@code response} with relation {@code rel}. */
    private static String linkTarget(HttpResponse<String> response, String rel) {
        for (String link : response.headers().allValues("Link")) {
            if (link.contains("rel=\"" + rel + "\"")) {
                return link.substring(link.indexOf('<') + 1, link.indexOf('>'));
            }
        }
        throw new AssertionError("no " + rel + " link in " + response.headers().allValues("Link"));
    }

    @Test
    void rfc9530DigestFields() throws Exception {
        String body = "<#it> <http://schema.org/name> \"d\" .";
        // A correct inbound Content-Digest is accepted; a wrong one is refused before any write.
        HttpResponse<String> created = send("PUT", "/dig", body, "Content-Type", "text/turtle",
                "Content-Digest", contentDigest(body));
        assertEquals(201, created.statusCode());
        // The write response advertises that integrity-protected writes are accepted (RFC 9530 §4).
        assertTrue(created.headers().firstValue("Want-Content-Digest").orElse("").contains("sha-256"),
                created.headers().map().toString());
        // OPTIONS advertises the same.
        assertTrue(send("OPTIONS", "/dig", null).headers().firstValue("Want-Content-Digest")
                .orElse("").contains("sha-512"));
        assertEquals(400, send("PUT", "/dig2", body, "Content-Type", "text/turtle",
                "Content-Digest", contentDigest("a different body")).statusCode());
        assertEquals(404, send("GET", "/dig2", null).statusCode()); // the rejected write created nothing

        // A read honours Want-Repr-Digest and the digest matches the representation actually sent.
        HttpResponse<String> rdf = send("GET", "/dig", null, "Accept", "text/turtle", "Want-Repr-Digest", "sha-256=1");
        assertEquals(contentDigest(rdf.body()), rdf.headers().firstValue("Repr-Digest").orElse(""));

        // Binary Repr-Digest is served from the persisted content hash (sha-512 unavailable -> sha-256).
        assertEquals(201, send("PUT", "/dig.bin", "PAYLOAD", "Content-Type", "application/octet-stream").statusCode());
        HttpResponse<String> bin = send("GET", "/dig.bin", null, "Want-Repr-Digest", "sha-512=2, sha-256=1");
        assertEquals(contentDigest("PAYLOAD"), bin.headers().firstValue("Repr-Digest").orElse(""));
    }

    /** The RFC 9530 {@code sha-256} Content-Digest value of a UTF-8 string. */
    private static String contentDigest(String body) throws Exception {
        byte[] d = java.security.MessageDigest.getInstance("SHA-256")
                .digest(body.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        return "sha-256=:" + java.util.Base64.getEncoder().encodeToString(d) + ":";
    }

    // ----- helpers -----

    // ----- M21: an entity-tag names a representation, not just a resource -----

    /**
     * The five RDF serializations of one resource carry five different entity-tags, and a tag from
     * one of them does not revalidate another (RFC 9110 §8.8.1).
     *
     * <p>Against the pre-fix code all five are {@code meta.etag()}, so the first assertion fails and
     * — more damagingly — a client that had cached the Turtle and asked for JSON-LD was answered
     * {@code 304} and went on using the Turtle.
     */
    @Test
    void eachSerializationHasItsOwnEntityTag() throws Exception {
        assertEquals(201, send("PUT", "/m21", "<#it> <http://schema.org/name> \"x\" .",
                "Content-Type", "text/turtle").statusCode());

        String turtle = etagOf("/m21", "text/turtle");
        String jsonld = etagOf("/m21", "application/ld+json");
        String ntriples = etagOf("/m21", "application/n-triples");
        assertEquals(3, new java.util.HashSet<>(java.util.List.of(turtle, jsonld, ntriples)).size(),
                "three serializations, three tags: " + turtle + " " + jsonld + " " + ntriples);

        // The tag from one representation must not 304 a request for another.
        assertEquals(200, send("GET", "/m21", null, "Accept", "application/ld+json",
                "If-None-Match", turtle).statusCode(),
                "a Turtle validator must not satisfy a JSON-LD request");
        // Its own does.
        assertEquals(304, send("GET", "/m21", null, "Accept", "text/turtle",
                "If-None-Match", turtle).statusCode());
    }

    /**
     * A {@code 304} carries the headers a {@code 200} would have carried for the same request —
     * above all {@code Vary}, without which a shared cache cannot tell the stored variant apart
     * (RFC 9110 §15.4.5).
     *
     * <p>Pre-fix this fails: {@code Vary: Accept} and {@code Accept-Patch} were set two lines
     * <em>after</em> the {@code 304} returned.
     */
    @Test
    void notModifiedStillCarriesVaryAndAcceptPatch() throws Exception {
        assertEquals(201, send("PUT", "/m21v", "<#it> <http://schema.org/name> \"x\" .",
                "Content-Type", "text/turtle").statusCode());
        String tag = etagOf("/m21v", "text/turtle");
        HttpResponse<String> notModified =
                send("GET", "/m21v", null, "Accept", "text/turtle", "If-None-Match", tag);
        assertEquals(304, notModified.statusCode());
        assertEquals("Accept", notModified.headers().firstValue("Vary").orElse(""));
        assertTrue(notModified.headers().firstValue("Accept-Patch").isPresent());
        assertTrue(notModified.headers().firstValue("ETag").isPresent());
    }

    /**
     * A conditional write may be conditioned on the tag from <em>any</em> representation, because
     * they all name one resource state. This is what stops the per-representation tags from breaking
     * optimistic concurrency: a client that reads JSON-LD and writes Turtle holds a JSON-LD tag.
     *
     * <p>A guard, not a discriminator: it passes pre-fix too, because pre-fix there was only one tag.
     * It is here because it is the assertion that would have failed had {@code If-Match} been left
     * comparing exactly — which is the obvious way to implement per-representation tags and the way
     * that silently breaks every conditional write in the server.
     */
    @Test
    void aTagFromAnyRepresentationConditionsAWrite() throws Exception {
        assertEquals(201, send("PUT", "/m21w", "<#it> <http://schema.org/name> \"x\" .",
                "Content-Type", "text/turtle").statusCode());
        String jsonld = etagOf("/m21w", "application/ld+json");
        assertEquals(204, send("PUT", "/m21w", "<#it> <http://schema.org/name> \"y\" .",
                "Content-Type", "text/turtle", "If-Match", jsonld).statusCode());
        // And a tag for a state that has moved on is still refused.
        assertEquals(412, send("PUT", "/m21w", "<#it> <http://schema.org/name> \"z\" .",
                "Content-Type", "text/turtle", "If-Match", jsonld).statusCode());
    }

    // ----- M22 / conformance: the storage description is one document with two renderings -----

    /**
     * The storage description's entity-tag is stable, so a conditional {@code GET} on discovery can
     * return {@code 304}.
     *
     * <p>Pre-fix it was {@code Etags.forModel} over a model containing fresh blank nodes, so it
     * differed on every call: two successive GETs returned different tags and no revalidation could
     * ever match.
     */
    @Test
    void discoveryIsConditionallyCacheable() throws Exception {
        String first = send("GET", "/.lws/storage-description", null).headers()
                .firstValue("ETag").orElseThrow();
        String second = send("GET", "/.lws/storage-description", null).headers()
                .firstValue("ETag").orElseThrow();
        assertEquals(first, second, "the description cannot change while the process lives");
        assertEquals(304, send("GET", "/.lws/storage-description", null, "If-None-Match", first).statusCode());
        // The RDF rendering is a different representation, so a different tag — and the JSON tag
        // must not revalidate it.
        String turtle = send("GET", "/.lws/storage-description", null, "Accept", "text/turtle")
                .headers().firstValue("ETag").orElseThrow();
        assertFalse(first.equals(turtle), "one tag per representation");
        assertEquals(200, send("GET", "/.lws/storage-description", null,
                "Accept", "text/turtle", "If-None-Match", first).statusCode());
    }

    /**
     * Both renderings describe the same graph. The RDF one used to emit a capability node carrying
     * only its {@code rdf:type}, silently dropping the {@code PatchSupport} media-type map, the
     * negotiable serializations and the digest algorithms — so a client that negotiated Turtle was
     * told materially less than one that took the default.
     */
    @Test
    void bothRenderingsOfTheDescriptionCarryTheSameFacts() throws Exception {
        String turtle = send("GET", "/.lws/storage-description", null, "Accept", "text/turtle").body();
        assertTrue(turtle.contains("sha-256"), "digest algorithms reach the RDF rendering: " + turtle);
        assertTrue(turtle.contains("application/sparql-update"), "PatchSupport detail does too");
        assertTrue(turtle.contains("StorageRoot"), "and the root service is there");
        assertTrue(turtle.contains("JsonWebKey"), "and the signing key's verification method");

        // The webhook signing key is published as a verification method referenced from
        // authentication (lws10-notifications-webhook).
        JsonObject doc = parse(send("GET", "/.lws/storage-description", null).body());
        JsonObject method = doc.getJsonArray("verificationMethod").getJsonObject(0);
        assertTrue(method.getString("id").startsWith(baseUrl + "/#"), method.toString());
        assertEquals(baseUrl + "/", method.getString("controller"));
        assertEquals(method.getString("id"), doc.getJsonArray("authentication").getString(0));
    }

    /**
     * Every authentication suite this deployment can actually accept is advertised. Only OpenID used
     * to be, though all four are implemented — and a client reads this document to decide what to
     * present.
     */
    @Test
    void everyUsableAuthenticationSuiteIsAdvertised() throws Exception {
        JsonObject doc = parse(send("GET", "/.lws/storage-description", null).body());
        java.util.Set<String> types = new java.util.HashSet<>();
        for (JsonValue v : doc.getJsonArray("capability")) {
            types.add(v.asJsonObject().getString("type", ""));
        }
        assertTrue(types.contains("https://w3c.github.io/lws-protocol/lws10-authn-openid/"), types.toString());
        assertTrue(types.contains("https://w3c.github.io/lws-protocol/lws10-authn-ssi-cid/"), types.toString());
        // The did:key suite was discontinued; the SSI-CID suite now covers did:key subjects.
        assertFalse(types.contains("https://w3c.github.io/lws-protocol/lws10-authn-ssi-did-key/"), types.toString());
        // SAML is inert until an IdP certificate is configured, and this server has none, so it is
        // the one suite that must NOT be advertised here.
        assertFalse(types.contains("https://w3c.github.io/lws-protocol/lws10-authn-saml/"),
                "an unconfigured suite must not be advertised: " + types);
    }

    // ----- conformance: POST to a data resource is 405, not 409 -----

    /**
     * A data resource does not support {@code POST}, which is what {@code 405} says. {@code 409}
     * says the request conflicts with the target's current state — retry when it changes — and no
     * state change makes {@code POST} work on a data resource.
     */
    @Test
    void postingToADataResourceIsMethodNotAllowed() throws Exception {
        assertEquals(201, send("PUT", "/notacontainer", "x", "Content-Type", "text/plain").statusCode());
        HttpResponse<String> r = send("POST", "/notacontainer", "y", "Content-Type", "text/plain");
        assertEquals(405, r.statusCode());
        String allow = r.headers().firstValue("Allow").orElse("");
        assertFalse(allow.contains("POST"), "Allow must not offer the method just refused: " + allow);
        assertTrue(allow.contains("PUT"), allow);
    }

    // ----- conformance: a create in a missing container is Target Not Found (#263) -----

    /**
     * The core of 9 November 2026 (w3c/lws-protocol #263) dropped "MUST return 404 unless another
     * status code is more appropriate" for a create in a container that does not exist. What it
     * says now: the operation reports the <em>Target Not Found</em> outcome, the status table maps
     * that to {@code 404} with optional RFC 9457 details, and a create adds a resource to a
     * <em>single existing</em> container, so it never creates the missing levels on the way.
     *
     * <p>The first request is the core's own example (a {@code text/plain} "test" posted to a
     * container that does not exist). The PUTs and the request two levels down check that no
     * method creates a container on the way, and the existing parent's listing that the refused
     * requests left nothing in it.
     */
    @Test
    void createInAMissingContainerIsTargetNotFound() throws Exception {
        assertEquals(201, send("PUT", "/tnf/", null,
                "Link", "<https://www.w3.org/ns/lws#Container>; rel=\"type\"").statusCode());

        HttpResponse<String> post = send("POST", "/tnf/notes/", "test", "Content-Type", "text/plain");
        assertEquals(404, post.statusCode(), post.body());
        assertTrue(post.headers().firstValue("Content-Type").orElse("").startsWith("application/problem+json"),
                "the error details the status table offers, in RFC 9457 form");
        assertEquals(404, parse(post.body()).getInt("status"));

        assertEquals(404, send("PUT", "/tnf/notes/note1", "test", "Content-Type", "text/plain").statusCode(),
                "a PUT into the missing container reports the same outcome");
        assertEquals(404, send("POST", "/tnf/notes/deeper/", "test", "Content-Type", "text/plain").statusCode());
        assertEquals(404, send("PUT", "/tnf/notes/deeper/leaf", "test", "Content-Type", "text/plain").statusCode());

        assertEquals(404, send("GET", "/tnf/notes/", null).statusCode(), "no container was created on the way");
        assertEquals(404, send("GET", "/tnf/notes/deeper/", null).statusCode());
        HttpResponse<String> listing = send("GET", "/tnf/", null, "Accept", "application/lws+json");
        assertEquals(200, listing.statusCode(), listing.body());
        assertEquals(0, parse(listing.body()).getJsonArray("items").size(),
                "the refused creates left the parent empty: " + listing.body());
    }

    // ----- conformance: a type search is a QUERY (lws10-index) -----

    /**
     * The Type Search Service takes an HTTP {@code QUERY} whose body is an
     * {@code application/lws-query+json} filter; the {@code GET} and {@code POST} forms the draft
     * had until July 2026 are gone. A filter with no constraint at all matches every resource the
     * client may read — lws10-index says so explicitly, where this server used to refuse it.
     */
    @Test
    void typeSearchIsAQuery() throws Exception {
        assertEquals(405, send("GET", "/.lws/type-search", null).statusCode(), "not a GET any more");
        assertEquals(405, send("POST", "/.lws/type-search", "{\"type\":[]}",
                "Content-Type", "application/lws-query+json").statusCode(), "nor a POST");
        HttpResponse<String> all = send("QUERY", "/.lws/type-search", "{}",
                "Content-Type", "application/lws-query+json");
        assertEquals(200, all.statusCode(), all.body());
        assertEquals("ContainerPage", parse(all.body()).getString("type"));
        HttpResponse<String> typed = send("QUERY", "/.lws/type-search",
                "{\"type\":[\"https://www.w3.org/ns/lws#DataResource\"]}",
                "Content-Type", "application/lws-query+json");
        assertEquals(200, typed.statusCode(), typed.body());
    }

    // ----- L28: If-None-Match on writes, and PATCH aligned with PUT -----

    /**
     * {@code If-None-Match: *} is create-only {@code PUT}: it succeeds when nothing is there and is
     * refused {@code 412} when something is.
     *
     * <p>Pre-fix the header was never read on a write at all, so the second PUT here replaced the
     * resource and answered {@code 204} — the client asked to create a resource and silently
     * overwrote somebody's.
     */
    @Test
    void ifNoneMatchStarMakesPutCreateOnly() throws Exception {
        assertEquals(201, send("PUT", "/l28-new", "first", "Content-Type", "text/plain",
                "If-None-Match", "*").statusCode(), "nothing is there, so it is created");
        assertEquals(412, send("PUT", "/l28-new", "second", "Content-Type", "text/plain",
                "If-None-Match", "*").statusCode(), "something is there now, so it is refused");
        assertEquals("first", send("GET", "/l28-new", null).body(), "and the original survived");
    }

    /**
     * A create-only PUT is a conditional request, so it must not be answered {@code 428} for want of
     * an {@code If-Match} naming a version the client is asserting does not exist. A tag
     * <em>list</em> is not the same thing: it names no version of this resource, so accepting it
     * would turn one junk header into the unconditional overwrite the rule exists to refuse.
     */
    @Test
    void onlyTheStarFormRelaxesTheMandatoryPrecondition() throws Exception {
        assertEquals(201, send("PUT", "/l28-star", "v1", "Content-Type", "text/plain").statusCode());
        assertEquals(412, send("PUT", "/l28-star", "v2", "Content-Type", "text/plain",
                "If-None-Match", "*").statusCode(), "412, not 428: it is a conditional request");
        assertEquals(428, send("PUT", "/l28-star", "v2", "Content-Type", "text/plain",
                "If-None-Match", "\"not-a-real-tag\"").statusCode(),
                "a tag list names no version of this resource and must not stand in for If-Match");
        assertEquals("v1", send("GET", "/l28-star", null).body());
    }

    /**
     * {@code PATCH} names the version it changes, exactly as {@code PUT} does (prior-review finding
     * 14). It was the one read-modify-write method that accepted an unconditional request, so two
     * clients could patch from the same starting state and the second silently discarded the first.
     */
    @Test
    void patchingAnExistingResourceIsConditional() throws Exception {
        assertEquals(201, send("PUT", "/l28-patch", "{\"a\":1}", "Content-Type", "application/json")
                .statusCode());
        assertEquals(428, send("PATCH", "/l28-patch", "{\"b\":2}",
                "Content-Type", "application/merge-patch+json").statusCode());
        String etag = etagOf("/l28-patch");
        assertEquals(412, send("PATCH", "/l28-patch", "{\"b\":2}",
                "Content-Type", "application/merge-patch+json",
                "If-Match", "\"deadbeef00000000\"").statusCode());
        assertEquals(204, send("PATCH", "/l28-patch", "{\"b\":2}",
                "Content-Type", "application/merge-patch+json", "If-Match", etag).statusCode());
        assertTrue(send("GET", "/l28-patch", null).body().contains("\"b\":2"));
    }

    /**
     * {@code DELETE} stays optionally conditional, deliberately. It is not an update, it does not
     * depend on having read a version, and RFC 9110 asks for no precondition on it — requiring one
     * would break every ordinary cleanup without closing a lost update, because there is no lost
     * state after a delete.
     */
    @Test
    void deleteRemainsUnconditional() throws Exception {
        assertEquals(201, send("PUT", "/l28-del", "x", "Content-Type", "text/plain").statusCode());
        assertEquals(204, send("DELETE", "/l28-del", null).statusCode());
    }

    /** The current entity-tag of a resource, for a conditional write. */
    private String etagOf(String path) throws Exception {
        return send("GET", path, null).headers().firstValue("ETag").orElseThrow();
    }

    /** The unquoted entity-tag a GET of {@code path} returns for the named media type. */
    private String etagOf(String path, String accept) throws Exception {
        return send("GET", path, null, "Accept", accept).headers().firstValue("ETag").orElseThrow();
    }

    private HttpResponse<String> send(String method, String path, String body, String... headers)
            throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(baseUrl + path));
        String token = authorizationToken();
        if (token != null) {
            b.header("Authorization", "Bearer " + token);
        }
        for (int i = 0; i + 1 < headers.length; i += 2) {
            b.header(headers[i], headers[i + 1]);
        }
        b.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static JsonObject parse(String json) {
        return Json.createReader(new StringReader(json)).readObject();
    }

    private static int freePort() throws Exception {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }
}
