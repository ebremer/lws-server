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
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import jakarta.json.Json;
import jakarta.json.JsonObject;
import org.eclipse.jetty.server.Server;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import com.ebremer.lws.server.tools.DidKeyTool;

/**
 * Access requests and grants in the LWS ODRL Access Profile as w3c/lws-protocol #324 made it on
 * 15 December 2026: each policy an ODRL {@code Request} or {@code Agreement} naming the profile, with
 * permissions whose targets are single Storage Resources or asset collections refined by
 * {@code format} and {@code type}. In owner mode, the default, where a create's ownership matters.
 *
 * <p>What is pinned, beyond the happy paths: that a single container target does not reach the
 * container's members; that a collection reaches its members and not a sibling sharing its prefix;
 * that refinements decide reads by what a resource's {@code Link} headers say, not by what its RDF
 * content claims; that a create is judged by the resource the write will store and a replacement by
 * what it puts in place; that what a grantee creates is not the grantee's to own; and that a policy
 * the server would not enforce whole is refused rather than stored.
 *
 * @author Erich Bremer
 */
class OdrlAccessProfileTest {

    private static final Path tempDir = TestDirs.create();
    private static final String PROFILE = "https://www.w3.org/TR/lws10-odrl-profile/";
    private static final String CONTEXTS = "[\"https://www.w3.org/ns/lws/v1\", \"https://www.w3.org/ns/lws/odrl/v1\"]";

    private static Server server;
    private static LwsComponents components;
    private static String baseUrl;
    private static HttpClient http;
    private static String ownerToken;
    private static String ownerDid;
    private static String bobToken;
    private static String bobDid;

    @BeforeAll
    static void start() throws Exception {
        int port = freePort();
        baseUrl = "http://localhost:" + port;
        DidKeyTool.Minted owner = DidKeyTool.mint(null, 3600, baseUrl);
        DidKeyTool.Minted bob = DidKeyTool.mint(null, 3600, baseUrl);
        ownerToken = owner.token();
        ownerDid = owner.did();
        bobToken = bob.token();
        bobDid = bob.did();
        Properties p = new Properties();
        p.setProperty("lws.base-uri", baseUrl);
        p.setProperty("lws.data-dir", tempDir.toString());
        p.setProperty("lws.owners", owner.did());
        p.setProperty("lws.public-read", "false");
        LwsConfiguration config = LwsConfiguration.of(p);
        components = LwsComponents.create(config);
        server = new Server(port);
        server.setHandler(JettyLauncher.buildHandler(components, config));
        server.start();
        http = HttpClient.newHttpClient();
    }

    @AfterAll
    static void stop() throws Exception {
        if (server != null) {
            server.stop();
        }
        if (components != null) {
            components.close();
        }
    }

    // ----- what a policy must be -----

    @Test
    void aGrantInTheProfileIsStoredWithItsUidAndBothContexts() throws Exception {
        container("/v/");
        HttpResponse<String> r = grant(permission("[\"read\"]", bobDid, "\"" + baseUrl + "/v/\""));
        assertEquals(201, r.statusCode(), r.body());
        JsonObject doc = parse(r.body());
        String id = r.headers().firstValue("Location").orElseThrow();
        assertEquals(id + "#policy", doc.getJsonArray("access").getJsonObject(0).getString("uid"),
                "the server mints the uid ODRL requires, from the document's own id");
        assertEquals(List.of("https://www.w3.org/ns/lws/v1", "https://www.w3.org/ns/lws/odrl/v1"),
                doc.getJsonArray("@context").getValuesAs(jakarta.json.JsonString::getString));
    }

    @Test
    void whatTheProfileDoesNotAllowIsRefused() throws Exception {
        String target = "\"" + baseUrl + "/v/\"";
        String ok = "\"action\":[\"read\"], \"assignee\":\"" + bobDid + "\", \"assigner\":\"" + ownerDid
                + "\", \"target\":" + target;
        List<String> refused = List.of(
                // a Request in a grant, and no profile, and another profile beside this one
                policy("[\"Request\"]", "\"" + PROFILE + "\"", "{" + ok + "}"),
                policy("[\"Agreement\"]", null, "{" + ok + "}"),
                policy("[\"Agreement\"]", "[\"" + PROFILE + "\", \"https://other.example/profile\"]", "{" + ok + "}"),
                // a grant's assigner is required, and is the issuer
                policy("[\"Agreement\"]", "\"" + PROFILE + "\", \"assignee\":\"" + bobDid + "\"", "{" + ok + "}"),
                policy("[\"Agreement\"]", "\"" + PROFILE + "\"", "{\"action\":[\"read\"], \"assignee\":\"" + bobDid
                        + "\", \"target\":" + target + "}"),
                policy("[\"Agreement\"]", "\"" + PROFILE + "\"", "{\"action\":[\"read\"], \"assignee\":\"" + bobDid
                        + "\", \"assigner\":\"https://someone-else.example/\", \"target\":" + target + "}"),
                // what the server would not enforce
                policy("[\"Agreement\"]", "\"" + PROFILE + "\", \"prohibition\":[{" + ok + "}]", "{" + ok + "}"),
                policy("[\"Agreement\"]", "\"" + PROFILE + "\"", "{" + ok + ", \"duty\":[{\"action\":\"inform\"}]}"),
                policy("[\"Agreement\"]", "\"" + PROFILE + "\"", "{" + ok + ", \"constraint\":[{\"leftOperand\":"
                        + "\"format\", \"operator\":\"eq\", \"rightOperand\":\"image/png\"}]}"),
                // targets
                policy("[\"Agreement\"]", "\"" + PROFILE + "\"", "{\"action\":[\"create\"], \"assignee\":\"" + bobDid
                        + "\", \"assigner\":\"" + ownerDid + "\", \"target\":\"" + baseUrl + "/v/doc\"}"),
                policy("[\"Agreement\"]", "\"" + PROFILE + "\"", "{\"action\":[\"read\"], \"assignee\":\"" + bobDid
                        + "\", \"assigner\":\"" + ownerDid + "\", \"target\":\"https://elsewhere.example/x\"}"),
                policy("[\"Agreement\"]", "\"" + PROFILE + "\"", "{\"action\":[\"read\"], \"assignee\":\"" + bobDid
                        + "\", \"assigner\":\"" + ownerDid + "\", \"target\":{\"type\":\"AssetCollection\", "
                        + "\"source\":\"" + baseUrl + "/v/doc\"}}"));
        for (String body : refused) {
            HttpResponse<String> r = owner("POST", "/.lws/access-grants", body, "application/ld+json");
            assertEquals(400, r.statusCode(), body + " -> " + r.body());
        }
        // Both contexts are required of a document whose policies use the profile.
        String oneContext = policy("[\"Agreement\"]", "\"" + PROFILE + "\"", "{" + ok + "}")
                .replace(CONTEXTS, "\"https://www.w3.org/ns/lws/v1\"");
        assertEquals(400, owner("POST", "/.lws/access-grants", oneContext, "application/ld+json").statusCode());
        // An Agreement in a request is refused too; a Request is accepted there, assigner optional.
        assertEquals(400, owner("POST", "/.lws/access-requests", request("[\"Agreement\"]",
                "{\"action\":[\"read\"], \"assignee\":\"" + bobDid + "\", \"target\":" + target + "}"),
                "application/ld+json").statusCode());
        assertEquals(201, bob("POST", "/.lws/access-requests", request("[\"Request\"]",
                "{\"action\":[\"read\"], \"assignee\":\"" + bobDid + "\", \"target\":" + target + "}"),
                "application/ld+json").statusCode());
    }

    // ----- what a policy reaches -----

    @Test
    void aSingleContainerTargetDoesNotReachItsMembers() throws Exception {
        container("/sc/");
        put("/sc/doc", "text/plain", "secret");
        String id = location(grant(permission("[\"read\"]", bobDid, "\"" + baseUrl + "/sc/\"")));
        assertEquals(200, bob("GET", "/sc/", null, null).statusCode(), "the container itself");
        assertDenied(bob("GET", "/sc/doc", null, null), "the profile: not the resources contained within it");
        assertEquals(0, parse(bob("GET", "/sc/", null, null, "Accept", "application/ld+json").body())
                .getJsonArray("items").size(), "and its listing shows none of them");
        owner("DELETE", path(id), null, null);
    }

    @Test
    void aCollectionReachesItsMembersAndNotASiblingSharingItsPrefix() throws Exception {
        container("/col/");
        container("/colx/");
        put("/col/doc", "text/plain", "inside");
        put("/colx/doc", "text/plain", "outside");
        String id = location(grant(permission("[\"read\"]", bobDid, collection("/col/", null))));
        assertEquals(200, bob("GET", "/col/", null, null).statusCode());
        assertEquals(200, bob("GET", "/col/doc", null, null).statusCode());
        assertDenied(bob("GET", "/colx/doc", null, null), "/col/ is no prefix of /colx/");
        owner("DELETE", path(id), null, null);
        assertDenied(bob("GET", "/col/doc", null, null), "revoked");
    }

    /** "type — representing the type URLs expressed in the HTTP Link headers of a Storage Resource". */
    @Test
    void refinementsDecideByWhatTheLinkHeadersSay() throws Exception {
        container("/music/");
        put("/music/song.png", "image/png", "png");
        put("/music/notes.txt", "text/plain", "text");
        assertEquals(201, owner("PUT", "/music/list.json", "{}", "application/json",
                "Link", "<https://type.example/Playlist>; rel=\"type\"").statusCode());
        // Content that merely asserts the type, about a fragment of itself, is not of that type.
        put("/music/claims.ttl", "text/turtle", "<#p> a <https://type.example/Playlist> .");
        String byFormat = location(grant(permission("[\"read\"]", bobDid, collection("/music/",
                "[{\"leftOperand\":\"format\", \"operator\":\"isAnyOf\", \"rightOperand\":[\"image/png\", \"image/jpeg\"]}]"))));
        assertEquals(200, bob("GET", "/music/song.png", null, null).statusCode());
        assertDenied(bob("GET", "/music/notes.txt", null, null), "format isAnyOf");
        owner("DELETE", path(byFormat), null, null);

        String byType = location(grant(permission("[\"read\"]", bobDid, collection("/music/",
                "[{\"leftOperand\":\"type\", \"operator\":\"eq\", \"rightOperand\":{\"id\":\"https://type.example/Playlist\"}}]"))));
        assertEquals(200, bob("GET", "/music/list.json", null, null).statusCode());
        assertDenied(bob("GET", "/music/claims.ttl", null, null), "an rdf:type in the content is no Link header");
        assertDenied(bob("GET", "/music/song.png", null, null), "type eq");
        owner("DELETE", path(byType), null, null);
    }

    // ----- create and modify -----

    /**
     * A single container target: create directly within it, and nothing more. What the grantee
     * creates belongs to the container's owner, not to the grantee: as its owner it could otherwise
     * create anything beneath a container it made, and read, replace or delete whatever it made.
     */
    @Test
    void aCreateGrantCreatesDirectlyWithinAndOwnsNothing() throws Exception {
        container("/in/");
        String id = location(grant(permission("[\"create\"]", bobDid, "\"" + baseUrl + "/in/\"")));
        HttpResponse<String> created = bob("POST", "/in/", "hello", "text/plain", "Slug", "note");
        assertEquals(201, created.statusCode(), created.body());
        String note = path(created.headers().firstValue("Location").orElseThrow());
        assertDenied(bob("GET", note, null, null), "create is not read");
        assertDenied(bob("DELETE", note, null, null), "nor delete");
        HttpResponse<String> sub = bob("POST", "/in/", null, null, "Slug", "sub/",
                "Link", "<https://www.w3.org/ns/lws#Container>; rel=\"type\"");
        assertEquals(201, sub.statusCode(), sub.body());
        String subPath = path(sub.headers().firstValue("Location").orElseThrow());
        assertDenied(bob("POST", subPath, "deeper", "text/plain"), "directly within /in/ only");
        assertEquals(200, owner("GET", note, null, null).statusCode(), "the owner owns it");
        owner("DELETE", path(id), null, null);
    }

    /**
     * A refined collection: a create is judged by the resource the write will store, and a replacement
     * by what it puts in place, so the collection only ever gains members that satisfy it.
     */
    @Test
    void refinementsHoldForWhatACreateOrAReplacementStores() throws Exception {
        container("/photos/");
        String id = location(grant(permission("[\"create\", \"modify\", \"read\"]", bobDid, collection("/photos/",
                "[{\"leftOperand\":\"format\", \"operator\":\"eq\", \"rightOperand\":\"image/jpeg\"}]"))));
        HttpResponse<String> jpeg = bob("POST", "/photos/", "jpeg", "image/jpeg", "Slug", "a.jpg");
        assertEquals(201, jpeg.statusCode(), jpeg.body());
        assertDenied(bob("POST", "/photos/", "<b>x</b>", "text/html", "Slug", "b.html"), "not a member");
        assertDenied(bob("POST", "/photos/", null, "image/jpeg", "Slug", "c/"),
                "a container has no media type, whatever the request's Content-Type says");
        String a = path(jpeg.headers().firstValue("Location").orElseThrow());
        String tag = bob("GET", a, null, null).headers().firstValue("ETag").orElseThrow();
        assertDenied(bob("PUT", a, "<b>x</b>", "text/html", "If-Match", tag), "a replacement must stay a member");
        assertEquals(204, bob("PUT", a, "jpeg2", "image/jpeg", "If-Match", tag).statusCode());
        owner("DELETE", path(id), null, null);
    }

    // ----- constraints and visibility -----

    @Test
    void constraintsUseTheProfilesOperandShapes() throws Exception {
        container("/k/");
        put("/k/doc", "text/plain", "k");
        String expired = location(grant(permission("[\"read\"]", bobDid, "\"" + baseUrl + "/k/doc\"",
                "[{\"leftOperand\":\"dateTime\", \"operator\":\"lteq\", \"rightOperand\":"
                        + "{\"@value\":\"2000-01-01T00:00:00Z\", \"type\":\"xsd:dateTime\"}}]")));
        assertDenied(bob("GET", "/k/doc", null, null), "expired");
        owner("DELETE", path(expired), null, null);
        String otherClient = location(grant(permission("[\"read\"]", bobDid, "\"" + baseUrl + "/k/doc\"",
                "[{\"leftOperand\":\"client\", \"operator\":\"eq\", \"rightOperand\":\"https://app.example/other\"}]")));
        assertDenied(bob("GET", "/k/doc", null, null), "another client");
        owner("DELETE", path(otherClient), null, null);
        String ownClient = location(grant(permission("[\"read\"]", bobDid, "\"" + baseUrl + "/k/doc\"",
                "[{\"leftOperand\":\"client\", \"operator\":\"eq\", \"rightOperand\":\"" + bobDid + "\"},"
                        + "{\"leftOperand\":\"dateTime\", \"operator\":\"gteq\", \"rightOperand\":"
                        + "{\"@value\":\"2000-01-01T00:00:00Z\", \"type\":\"xsd:dateTime\"}}]")));
        assertEquals(200, bob("GET", "/k/doc", null, null).statusCode());
        owner("DELETE", path(ownClient), null, null);
    }

    /** A grant whose permission for this assignee needs another client is not shown through this one. */
    @Test
    void aClientBoundPermissionIsHiddenFromOtherClients() throws Exception {
        container("/vis/");
        String hidden = location(grant(permission("[\"read\"]", bobDid, "\"" + baseUrl + "/vis/\"",
                "[{\"leftOperand\":\"client\", \"operator\":\"eq\", \"rightOperand\":\"https://app.example/other\"}]")));
        String shown = location(grant(permission("[\"read\"]", bobDid, "\"" + baseUrl + "/vis/\"")));
        List<String> visible = new ArrayList<>();
        parse(bob("GET", "/.lws/access-grants", null, null, "Accept", "application/ld+json").body())
                .getJsonArray("items").forEach(v -> visible.add(v.asJsonObject().getString("id")));
        assertTrue(visible.contains(shown), visible.toString());
        assertFalse(visible.contains(hidden), visible.toString());
        owner("DELETE", path(hidden), null, null);
        owner("DELETE", path(shown), null, null);
    }

    // ----- helpers -----

    private static String permission(String actions, String assignee, String target) {
        return permission(actions, assignee, target, null);
    }

    private static String permission(String actions, String assignee, String target, String constraints) {
        return "{\"action\":" + actions + ", \"assignee\":\"" + assignee + "\", \"assigner\":\"" + ownerDid
                + "\", \"target\":" + target + (constraints == null ? "" : ", \"constraint\":" + constraints) + "}";
    }

    private static String collection(String path, String refinements) {
        return "{\"type\":\"AssetCollection\", \"source\":\"" + baseUrl + path + "\""
                + (refinements == null ? "" : ", \"refinement\":" + refinements) + "}";
    }

    /** A grant document: one Agreement of the profile, with {@code profile} spliced in as given. */
    private static String policy(String type, String profile, String permission) {
        return "{\"@context\":" + CONTEXTS + ", \"type\":[\"AccessGrant\"], \"storage\":\"" + baseUrl + "/\", "
                + "\"access\":[{\"type\":" + type + (profile == null ? "" : ", \"profile\":" + profile)
                + ", \"permission\":[" + permission + "]}]}";
    }

    private static String request(String type, String permission) {
        return "{\"@context\":" + CONTEXTS + ", \"type\":[\"AccessRequest\"], \"storage\":\"" + baseUrl + "/\", "
                + "\"access\":[{\"type\":" + type + ", \"profile\":\"" + PROFILE + "\", \"permission\":["
                + permission + "]}]}";
    }

    private static HttpResponse<String> grant(String permission) throws Exception {
        return owner("POST", "/.lws/access-grants", policy("[\"Agreement\"]", "\"" + PROFILE + "\"", permission),
                "application/ld+json");
    }

    private static String location(HttpResponse<String> created) {
        assertEquals(201, created.statusCode(), created.body());
        return created.headers().firstValue("Location").orElseThrow();
    }

    private static void container(String path) throws Exception {
        HttpResponse<String> r = owner("PUT", path, null, null, "Link", "<https://www.w3.org/ns/lws#Container>; rel=\"type\"");
        assertTrue(r.statusCode() == 201 || r.statusCode() == 409, r.statusCode() + " " + r.body());
    }

    private static void put(String path, String contentType, String body) throws Exception {
        HttpResponse<String> r = owner("PUT", path, body, contentType);
        assertEquals(201, r.statusCode(), r.body());
    }

    private static void assertDenied(HttpResponse<String> r, String why) {
        assertTrue(r.statusCode() == 401 || r.statusCode() == 403 || r.statusCode() == 404,
                why + ": " + r.statusCode() + " " + r.body());
    }

    private static HttpResponse<String> owner(String method, String path, String body, String contentType,
            String... extra) throws Exception {
        return send(method, path, body, ownerToken, contentType, extra);
    }

    private static HttpResponse<String> bob(String method, String path, String body, String contentType,
            String... extra) throws Exception {
        return send(method, path, body, bobToken, contentType, extra);
    }

    private static HttpResponse<String> send(String method, String path, String body, String token,
            String contentType, String... extra) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Authorization", "Bearer " + token);
        if (contentType != null) {
            b.header("Content-Type", contentType);
        }
        for (int i = 0; i + 1 < extra.length; i += 2) {
            b.header(extra[i], extra[i + 1]);
        }
        b.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static String path(String iri) {
        return iri.substring(baseUrl.length());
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
