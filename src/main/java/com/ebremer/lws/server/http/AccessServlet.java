package com.ebremer.lws.server.http;

import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.List;
import jakarta.json.Json;
import jakarta.json.JsonObject;
import jakarta.json.JsonValue;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import com.ebremer.lws.server.LwsConfiguration;
import com.ebremer.lws.server.auth.AuthenticationFilter;
import com.ebremer.lws.server.core.AccessService;
import com.ebremer.lws.server.core.AccessService.Kind;
import com.ebremer.lws.server.core.AccessService.Record;
import com.ebremer.lws.server.core.LwsException;
import com.ebremer.lws.server.core.LwsPrincipal;
import com.ebremer.lws.server.core.ResourceService;
import com.ebremer.lws.server.notifications.NotificationEmitter;
import com.ebremer.lws.server.rdf.RdfFormats;

/**
 * Serves the LWS {@code AccessRequestService} and {@code AccessGrantService} endpoints
 * (<a href="https://w3c.github.io/lws-protocol/lws10-access/">LWS Access Requests and Grants</a>,
 * in lws10-core until its Working Draft of 3 December 2026) in their JSON-LD serialization,
 * {@code application/ld+json} in the LWS profile since the core draft of 23 November 2026
 * ({@code application/lws+json} before it, which a request body may still be). Each endpoint behaves as an LWS container:
 *
 * <ul>
 *   <li>{@code POST} the collection creates a request/grant ({@code 201} + {@code Location}). Any
 *       authenticated agent may submit a request; only a storage controller may issue a grant.</li>
 *   <li>{@code GET} the collection lists the entries the caller may see; {@code GET} an entry
 *       retrieves it.</li>
 *   <li>{@code DELETE} an entry cancels a request or revokes a grant.</li>
 * </ul>
 *
 * One servlet instance serves both endpoints and dispatches on the request path.
 *
 * @author Erich Bremer
 */
public final class AccessServlet extends HttpServlet {

    private static final Logger log = LoggerFactory.getLogger(AccessServlet.class);

    private final transient AccessService access;
    private final transient ResourceService resources;
    private final transient LwsConfiguration config;
    private final transient NotificationEmitter notifications;
    private final transient Clock clock;

    public AccessServlet(AccessService access, ResourceService resources, LwsConfiguration config,
            NotificationEmitter notifications, Clock clock) {
        this.access = access;
        this.resources = resources;
        this.config = config;
        this.notifications = notifications;
        this.clock = clock;
    }

    @Override
    protected void service(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String path = path(req);
        Kind kind = path.equals(config.accessRequestsPath()) || path.startsWith(config.accessRequestsPath() + "/")
                ? Kind.REQUEST : Kind.GRANT;
        String collectionPath = kind == Kind.REQUEST ? config.accessRequestsPath() : config.accessGrantsPath();
        boolean collection = path.equals(collectionPath) || path.equals(collectionPath + "/");
        String id = config.baseUri() + path;
        LwsPrincipal principal = AuthenticationFilter.principal(req);
        try {
            switch (req.getMethod()) {
                case "POST" -> {
                    if (!collection) {
                        throw LwsException.methodNotAllowed("POST");
                    }
                    create(req, resp, kind, principal);
                }
                case "GET", "HEAD" -> {
                    boolean body = req.getMethod().equals("GET");
                    // Both endpoints are LWS containers and their entries data resources, so every
                    // read of them links to the storage like any other Storage Resource.
                    HttpSupport.addStorageLink(resp, config);
                    if (collection) {
                        listCollection(req, resp, kind, principal, body);
                    } else {
                        getOne(resp, kind, principal, id, body);
                    }
                }
                case "DELETE" -> {
                    if (collection) {
                        throw LwsException.methodNotAllowed("DELETE");
                    }
                    deleteOne(resp, kind, principal, id);
                }
                case "OPTIONS" -> {
                    resp.setHeader("Allow", collection ? "GET, HEAD, POST, OPTIONS" : "GET, HEAD, DELETE, OPTIONS");
                    if (collection) {
                        resp.setHeader("Accept-Post", HttpSupport.LWS_JSONLD + ", " + HttpSupport.LWS_JSON);
                    }
                    resp.setStatus(HttpServletResponse.SC_NO_CONTENT);
                }
                default -> throw LwsException.methodNotAllowed(req.getMethod());
            }
        } catch (LwsException e) {
            if (e.status() == 401) {
                HttpSupport.setUnauthorizedHeaders(req, resp, config);
            }
            if (e.status() == 405) {
                // Mandatory on a 405 (RFC 9110 §15.5.6), and it was the one status here that
                // omitted it. The same list the OPTIONS branch above hands out.
                resp.setHeader("Allow", collection
                        ? "GET, HEAD, POST, OPTIONS" : "GET, HEAD, DELETE, OPTIONS");
            }
            sendProblem(resp, e.status(), e.getMessage());
        } catch (RuntimeException e) {
            log.error("Error handling {} {}", req.getMethod(), path, e);
            sendProblem(resp, 500, "Internal server error");
        }
    }

    private void create(HttpServletRequest req, HttpServletResponse resp, Kind kind, LwsPrincipal principal)
            throws IOException {
        if (LwsPrincipal.isAnonymous(principal)) {
            throw LwsException.unauthorized("Authentication required");
        }
        // Answered separately from the controller test below so the operator gets a reason rather
        // than a shrug: nobody is a controller here, so no wording about "only a controller" helps.
        if (kind == Kind.GRANT && config.isOpenMode()) {
            throw LwsException.forbidden("This storage has no controller: lws.owners is empty, so no "
                    + "agent is entitled to issue an access grant. Set lws.owners and restart.");
        }
        if (kind == Kind.GRANT && !isController(principal)) {
            throw LwsException.forbidden("Only a storage controller may issue access grants");
        }
        HttpSupport.requireJsonContentType(req);
        Record record = access.create(principal, kind, HttpSupport.readBody(req, config.maxRequestBytes()));
        // SHOULD: notify the relevant inboxes — the document's own inbox, the storage controller
        // (new request), and the associated request's inbox (new grant).
        for (String inbox : access.notificationInboxes(record)) {
            notifications.notifyAccessCreated(inbox, record.id(), kind == Kind.GRANT,
                    principal.webId(), clock.instant());
        }
        resp.setStatus(HttpServletResponse.SC_CREATED);
        resp.setHeader("Location", record.id());
        writeJson(resp, record.json(), true);
    }

    /**
     * List the entries the caller may see, as an LWS container representation (lws10-access,
     * Protocol: "the access request and access grant endpoints are LWS containers").
     * Each entry is a data resource — {@code type} {@code ["DataResource", "AccessGrant"]} or
     * {@code ["DataResource", "AccessRequest"]}, with one representation, JSON-LD in the LWS profile —
     * and the listing is paginated at {@code lws.container.page-size} like any other container, and
     * negotiated like one: the JSON-LD document in the LWS profile, or the same document as
     * {@code application/lws+json} or {@code application/json}, or its RDF in the LWS profile. It used to be sent as
     * {@code application/lws+json} whatever was asked, which never claimed a profile but did not
     * honour one either. The entries themselves are not containers and keep their single
     * representation.
     */
    private void listCollection(HttpServletRequest req, HttpServletResponse resp, Kind kind,
            LwsPrincipal principal, boolean body) throws IOException {
        boolean controller = isController(principal);
        String collectionIri = kind == Kind.REQUEST ? config.accessRequestsEndpointIri()
                : config.accessGrantsEndpointIri();
        String type = kind == Kind.REQUEST ? "AccessRequest" : "AccessGrant";
        List<JsonObject> members = new java.util.ArrayList<>();
        for (Record record : access.all(kind)) {
            if (controller || canView(principal, record)) {
                members.add(LwsJsonContainers.member(record.id(), type));
            }
        }
        LwsJsonContainers.Page page = LwsJsonContainers.page(members,
                LwsJsonContainers.requestedPage(req), config.containerPageSize());
        JsonObject doc = LwsJsonContainers.document(resp, collectionIri, page);
        LwsJsonContainers.writeContainer(req, resp, collectionIri, doc, body);
    }

    private void getOne(HttpServletResponse resp, Kind kind, LwsPrincipal principal, String id, boolean body)
            throws IOException {
        Record record = access.get(id).orElseThrow(() -> LwsException.notFound(id));
        if (record.kind() != kind) {
            throw LwsException.notFound(id);
        }
        if (!isController(principal) && !canView(principal, record)) {
            denied(principal);
        }
        writeJson(resp, record.json(), body);
    }

    private void deleteOne(HttpServletResponse resp, Kind kind, LwsPrincipal principal, String id) {
        Record record = access.get(id).orElseThrow(() -> LwsException.notFound(id));
        if (record.kind() != kind) {
            throw LwsException.notFound(id);
        }
        if (!isController(principal) && !isCreator(principal, record)) {
            denied(principal);
        }
        access.delete(id);
        resp.setStatus(HttpServletResponse.SC_NO_CONTENT);
    }

    // ----- authorization helpers -----

    /**
     * A storage controller is an agent with Control over the storage root — and only where the
     * storage has a configured controller at all.
     *
     * <p>The {@code isOpenMode()} clause is what makes that second half true. With
     * {@code lws.owners} empty, <em>every</em> authorization model answers yes to every Control
     * question: the owner policy because nothing is configured, and WAC because the bootstrapped
     * root ACL opens the storage to the public. Reading either answer as "this agent was entrusted
     * with the storage" is H22 — a self-signed {@code did:key} issued itself a storage-wide access
     * grant that then outlived a restart, an owner list and a switch to WAC.
     */
    private boolean isController(LwsPrincipal principal) {
        return !config.isOpenMode() && !LwsPrincipal.isAnonymous(principal)
                && resources.canControl(principal, config.storageRootIri());
    }

    private static boolean isCreator(LwsPrincipal principal, Record record) {
        return !LwsPrincipal.isAnonymous(principal) && principal.webId().equals(record.creator());
    }

    /**
     * A request/grant is viewable by its creator, and a grant additionally by its assignee — through
     * a client the grant allows. lws10-core's privacy considerations advise filtering a grant that
     * carries a {@code client} constraint from responses to other clients: a grant usable only from
     * one application should not tell a different application what it would have allowed.
     */
    private static boolean canView(LwsPrincipal principal, Record record) {
        if (isCreator(principal, record)) {
            return true;
        }
        return record.kind() == Kind.GRANT && !LwsPrincipal.isAnonymous(principal)
                && visibleToAssignee(record.json(), principal);
    }

    /**
     * Whether some policy of the grant names {@code principal} as assignee and either has no
     * {@code client} constraint or has one the principal's client satisfies.
     */
    private static boolean visibleToAssignee(String json, LwsPrincipal principal) {
        try (var reader = Json.createReader(new StringReader(json))) {
            JsonObject doc = reader.readObject();
            JsonValue access = doc.get("access");
            if (access == null || access.getValueType() != JsonValue.ValueType.ARRAY) {
                return false;
            }
            for (JsonValue value : access.asJsonArray()) {
                if (value.getValueType() != JsonValue.ValueType.OBJECT) {
                    continue;
                }
                JsonObject policy = value.asJsonObject();
                if (com.ebremer.lws.server.core.OdrlAccessProfile.isOdrlPolicy(policy)) {
                    // The current form: assignees and client constraints are per permission (#324).
                    if (com.ebremer.lws.server.core.OdrlAccessProfile.visibleTo(policy, principal.webId(),
                            principal.clientId())) {
                        return true;
                    }
                    continue;
                }
                JsonValue assignee = policy.get("assignee");
                if (assignee == null || assignee.getValueType() != JsonValue.ValueType.STRING
                        || !((jakarta.json.JsonString) assignee).getString().equals(principal.webId())) {
                    continue;
                }
                if (clientAllowed(policy, principal.clientId())) {
                    return true;
                }
            }
        } catch (RuntimeException | StackOverflowError ignored) {
            // malformed stored document: nothing to show. The Error arm matters because a document
            // deep enough to overflow the parser is not a RuntimeException.
        }
        return false;
    }

    /** True if the policy has no {@code client} constraint, or {@code clientId} satisfies each one. */
    private static boolean clientAllowed(JsonObject policy, String clientId) {
        JsonValue constraints = policy.get("constraint");
        if (constraints == null || constraints.getValueType() != JsonValue.ValueType.ARRAY) {
            return true;
        }
        for (JsonValue c : constraints.asJsonArray()) {
            if (c.getValueType() != JsonValue.ValueType.OBJECT) {
                continue;
            }
            JsonObject constraint = c.asJsonObject();
            if (!"client".equals(constraint.getString("leftOperand", null))) {
                continue;
            }
            if (clientId == null) {
                return false;
            }
            JsonValue right = constraint.get("rightOperand");
            boolean ok = switch (constraint.getString("operator", "")) {
                case "eq" -> right != null && right.getValueType() == JsonValue.ValueType.STRING
                        && clientId.equals(((jakarta.json.JsonString) right).getString());
                case "isAnyOf" -> right != null && right.getValueType() == JsonValue.ValueType.ARRAY
                        && right.asJsonArray().stream()
                                .anyMatch(v -> v.getValueType() == JsonValue.ValueType.STRING
                                        && clientId.equals(((jakarta.json.JsonString) v).getString()));
                default -> false;
            };
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    private static void denied(LwsPrincipal principal) {
        if (LwsPrincipal.isAnonymous(principal)) {
            throw LwsException.unauthorized("Authentication required");
        }
        throw LwsException.forbidden("Not authorized");
    }

    // ----- response helpers -----

    private void writeJson(HttpServletResponse resp, String json, boolean body) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        if (resp.getStatus() != HttpServletResponse.SC_CREATED) {
            resp.setStatus(HttpServletResponse.SC_OK);
        }
        // The JSON-LD serialization's media type (lws10-core, JSON-LD Serialization, since 23 November 2026).
        resp.setContentType(HttpSupport.LWS_JSONLD + ";charset=utf-8");
        resp.setHeader("Cache-Control", "private, no-store");
        resp.setContentLength(bytes.length);
        if (body) {
            resp.getOutputStream().write(bytes);
        }
    }

    private void sendProblem(HttpServletResponse resp, int status, String message) throws IOException {
        if (resp.isCommitted()) {
            return;
        }
        resp.setStatus(status);
        resp.setContentType(HttpSupport.PROBLEM_JSON + ";charset=utf-8");
        byte[] body = HttpSupport.problemJson(status, message);
        resp.setContentLength(body.length);
        resp.getOutputStream().write(body);
    }

    private String path(HttpServletRequest req) {
        String uri = req.getRequestURI();
        String ctx = req.getContextPath();
        String p = (ctx != null && !ctx.isEmpty() && uri.startsWith(ctx)) ? uri.substring(ctx.length()) : uri;
        return p.isEmpty() ? "/" : p;
    }
}
