package com.ebremer.lws.server.http;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.jena.rdf.model.Model;
import org.apache.jena.riot.Lang;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import com.ebremer.lws.server.LwsConfiguration;
import com.ebremer.lws.server.auth.AuthenticationFilter;
import com.ebremer.lws.server.auth.WacAclService;
import com.ebremer.lws.server.core.AclMode;
import com.ebremer.lws.server.core.DescriptionService;
import com.ebremer.lws.server.core.Etags;
import com.ebremer.lws.server.core.IfMatch;
import com.ebremer.lws.server.core.IfNoneMatch;
import com.ebremer.lws.server.core.Iris;
import com.ebremer.lws.server.core.LinksetService;
import com.ebremer.lws.server.core.LwsException;
import com.ebremer.lws.server.core.LwsPrincipal;
import com.ebremer.lws.server.core.LwsResource;
import com.ebremer.lws.server.core.ResourceRegistry.ChildDesc;
import com.ebremer.lws.server.core.ResourceRegistry.ChildRef;
import com.ebremer.lws.server.core.ResourceService;
import com.ebremer.lws.server.core.ResourceService.PutOutcome;
import com.ebremer.lws.server.core.ResourceService.ReadResult;
import com.ebremer.lws.server.core.ResourceService.WriteRequest;
import com.ebremer.lws.server.core.ResourceType;
import com.ebremer.lws.server.core.WebLink;
import com.ebremer.lws.server.core.WebLinks;
import com.ebremer.lws.server.rdf.RdfFormats;
import com.ebremer.lws.server.rdf.RdfIO;

/**
 * The catch-all LWS resource servlet. It maps HTTP methods to {@link ResourceService}
 * operations over the containment hierarchy and renders responses with content negotiation,
 * Link relations, conditional-request handling and protocol status codes.
 *
 * @author Erich Bremer
 */
public final class LwsResourceServlet extends HttpServlet {

    private static final Logger log = LoggerFactory.getLogger(LwsResourceServlet.class);

    private final transient ResourceService service;
    private final transient LwsConfiguration config;
    private final transient WacAclService aclService; // nullable: only when WAC is enabled
    private final transient LinksetService linksets;
    // nullable: without it the storage URI answers only as the root container
    private final transient StorageDescriptionResponder storageDescription;
    // nullable: without it a description address answers 404
    private final transient DescriptionService descriptions;

    public LwsResourceServlet(ResourceService service, LwsConfiguration config, WacAclService aclService,
            LinksetService linksets) {
        this(service, config, aclService, linksets, null, null);
    }

    public LwsResourceServlet(ResourceService service, LwsConfiguration config, WacAclService aclService,
            LinksetService linksets, StorageDescriptionResponder storageDescription) {
        this(service, config, aclService, linksets, storageDescription, null);
    }

    public LwsResourceServlet(ResourceService service, LwsConfiguration config, WacAclService aclService,
            LinksetService linksets, StorageDescriptionResponder storageDescription,
            DescriptionService descriptions) {
        this.service = service;
        this.config = config;
        this.aclService = aclService;
        this.linksets = linksets;
        this.storageDescription = storageDescription;
        this.descriptions = descriptions;
    }

    @Override
    protected void service(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String path = path(req);
        LwsPrincipal principal = AuthenticationFilter.principal(req);
        try {
            if (aclService != null && Iris.isAclPath(path)) {
                handleAcl(req, resp, path, principal);
                return;
            }
            if (Iris.isLinksetPath(path)) {
                handleLinkset(req, resp, path, principal);
                return;
            }
            // A resource stored under a *.desc name before the suffix was reserved keeps its address:
            // until it is renamed or deleted it shadows the description of the resource its name
            // extends, rather than becoming a resource no request can reach (finding H18's shape).
            if (Iris.isDescriptionPath(path) && service.stat(path).isEmpty()) {
                handleDescription(req, resp, path, principal);
                return;
            }
            if (config.isSystemPath(path)) {
                throw LwsException.notFound(path);
            }
            switch (req.getMethod()) {
                case "GET" -> handleRead(req, resp, path, principal, true);
                case "HEAD" -> handleRead(req, resp, path, principal, false);
                case "OPTIONS" -> handleOptions(resp, path, principal);
                case "POST" -> handlePost(req, resp, path, principal);
                case "PUT" -> handlePut(req, resp, path, principal);
                case "PATCH" -> handlePatch(req, resp, path, principal);
                case "DELETE" -> handleDelete(req, resp, path, principal);
                default -> {
                    resp.setHeader("Allow", String.join(", ", service.allowedMethods(path, principal)));
                    HttpSupport.setPrivateNoStore(resp);
                    sendProblem(resp, 405, "Method not allowed: " + req.getMethod());
                }
            }
        } catch (LwsException e) {
            if (e.status() == 401) {
                HttpSupport.setUnauthorizedHeaders(req, resp, config);
            }
            // Allow lists the methods the target supports, so it is right for a state conflict
            // ("not a container", "container is not empty") but wrong for a reserved name, where
            // advertising PUT would invite a retry of the request just permanently refused.
            if (e.status() == 405 || (e.status() == 409 && !config.isReservedPath(path))) {
                resp.setHeader("Allow", String.join(", ", service.allowedMethods(path, principal)));
                // Allow now varies by principal, and 405 is heuristically cacheable (RFC 9110
                // 15.1). Without this a shared cache could serve one client's view to another.
                HttpSupport.setPrivateNoStore(resp);
            }
            sendProblem(resp, e.status(), e.title(), e.getMessage());
        } catch (IllegalArgumentException e) {
            sendProblem(resp, 400, e.getMessage());
        } catch (RuntimeException e) {
            log.error("Unexpected error handling {} {}", req.getMethod(), path, e);
            sendProblem(resp, 500, "Internal server error");
        }
    }

    /**
     * Read a non-container resource.
     *
     * <p>For an RDF source the serialization is chosen <em>first</em>, and everything that depends on
     * it — the entity-tag, {@code Vary}, {@code Accept-Patch} — is set before the conditional check
     * rather than after it (finding M21). Two RFC 9110 requirements were being missed at once. The
     * tag was the stored one, shared by all five serializations, so a client holding a cached Turtle
     * representation asked for JSON-LD and was told {@code 304 Not Modified} — of the Turtle
     * (&sect;8.8.1). And {@code Vary: Accept} was set two lines <em>below</em> the {@code 304}
     * return, so the one response that most needs it, the one a cache stores against a key, never
     * carried it (&sect;15.4.5).
     */
    private void handleRead(HttpServletRequest req, HttpServletResponse resp, String path,
            LwsPrincipal principal, boolean writeBody) throws IOException {
        // The storage URI is the root container's URI, so it has two representations. lws10-core
        // says a request for the storage URI gets the storage description "unless content
        // negotiation requires a different format": a client that asks for a container
        // representation gets the listing below; anyone else — including a client that states no
        // preference, and one that is not authorized to list the root — gets the description,
        // which is public because it is how a client finds out how to authenticate.
        if (storageDescription != null && Iris.isRoot(path)
                && RdfFormats.prefersStorageDescription(req.getHeader("Accept"))) {
            storageDescription.serve(req, resp, writeBody);
            return;
        }
        ReadResult rr;
        try {
            rr = service.read(path, principal);
        } catch (LwsException refused) {
            // Nothing readable here. If a resource was moved away from this IRI and the caller may
            // read it where it went, say where (lws10-core, Moving Resources); otherwise refuse
            // exactly as before, so the redirect is no existence oracle.
            if (redirectIfMoved(req, resp, Iris.toIri(config.baseUri(), path), AclMode.READ, iri -> iri)) {
                return;
            }
            throw refused;
        }
        LwsResource meta = rr.meta();
        if (rr.isContainer()) {
            handleContainerRead(req, resp, meta, rr, writeBody);
            return;
        }
        if (rr.isRdf()) {
            RdfFormats.Entry fmt = RdfFormats.negotiate(req.getHeader("Accept"));
            LwsResource representation = meta.withEtag(Etags.qualify(meta.etag(), fmt.variantToken()));
            HttpSupport.setResourceHeaders(resp, representation, config);
            addLinkHeaders(req, resp, meta, rr.links());
            addAclLink(resp, meta.iri());
            resp.setHeader("Accept-Patch", HttpSupport.ACCEPT_PATCH);
            HttpSupport.vary(resp, "Accept");
            applyLinkPreference(req, resp, meta);
            if (HttpSupport.preconditionFailed(req, meta)) {
                throw LwsException.preconditionFailed("Precondition Failed");
            }
            if (HttpSupport.ifNoneMatchMatches(req, representation)
                    || HttpSupport.ifModifiedSinceNotModified(req, representation)) {
                resp.setStatus(HttpServletResponse.SC_NOT_MODIFIED);
                return;
            }
            writeRdf(resp, rr.rdf(), fmt, req, writeBody);
            return;
        }
        // A non-RDF resource has exactly one representation — the bytes as stored — so its tag needs
        // no variant and its response does not vary on Accept.
        HttpSupport.setResourceHeaders(resp, meta, config);
        addLinkHeaders(req, resp, meta, rr.links());
        addAclLink(resp, meta.iri());
        applyLinkPreference(req, resp, meta);
        if (HttpSupport.preconditionFailed(req, meta)) {
            throw LwsException.preconditionFailed("Precondition Failed");
        }
        if (HttpSupport.ifNoneMatchMatches(req, meta) || HttpSupport.ifModifiedSinceNotModified(req, meta)) {
            resp.setStatus(HttpServletResponse.SC_NOT_MODIFIED);
            return;
        }
        writeBinary(req, resp, meta, writeBody);
    }

    /**
     * Read a container: one page of its listing — the canonical JSON-LD document in the LWS profile,
     * paginated when the membership exceeds {@code lws.container.page-size} with
     * {@code first}/{@code prev}/{@code next}/{@code last} Link relations — in the representation
     * {@link RdfFormats#negotiateContainer} selects: that document as
     * {@code application/ld+json;profile="https://www.w3.org/ns/lws/v1"} (or as
     * {@code application/lws+json} or {@code application/json}, for a client that asks for them above
     * it), or the RDF it encodes in Turtle, N-Triples, RDF/XML, TriG or N-Quads, with the LWS profile
     * named in {@code Content-Type} when the client asked for it (lws10-core, LWS Profile and Content
     * Negotiation).
     *
     * <p>The RDF used to be a model built beside the JSON, by {@code containerRepresentation}: the
     * whole membership, unpaginated, with statements the JSON does not make (the container's
     * {@code lws:storage} and {@code dcterms:modified}) and without the members' format, size and
     * modified time — so not RDF isomorphic to the JSON representation, which is what the profile
     * requires. It is now the same document, read as JSON-LD, and so paginated, tagged
     * and conditional exactly as the JSON is.
     */
    private void handleContainerRead(HttpServletRequest req, HttpServletResponse resp, LwsResource meta,
            ReadResult rr, boolean writeBody) throws IOException {
        addLinkHeaders(req, resp, meta, rr.links());
        addAclLink(resp, meta.iri());
        resp.setHeader("Accept-Post", HttpSupport.ACCEPT_POST);
        HttpSupport.vary(resp, "Accept");
        // The listing is filtered to what THIS client may read, so two principals get different
        // bodies from the same URL under the same entity-tag. It must never be held by a shared
        // cache (and the ETag is a concurrency token for writers, not a cache validator here).
        resp.setHeader("Cache-Control", "private, no-store");
        // Negotiated first, because the entity-tag names the representation (finding M21): the
        // JSON family shares one token, each RDF serialization has its own.
        RdfFormats.ContainerVariant variant = RdfFormats.negotiateContainer(req.getHeader("Accept"));

        List<ChildRef> all = rr.children();
        int pageSize = config.containerPageSize();
        int total = all.size();
        int pages = Math.max(1, (int) Math.ceil(total / (double) pageSize));
        int page = parsePage(req);
        if (page > pages) {
            throw new LwsException(404, "No such results page: " + page);
        }
        boolean paginated = pages > 1;
        // A page is its own representation, so its ETag must differ per page — and each variant is a
        // different representation from the others, so the whole thing is then qualified with the
        // variant's token. The page number goes into the hashed half rather than the variant half
        // deliberately: a page tag must NOT satisfy an If-Match on the container, since a client
        // that read page 2 has not read the state a write would replace. `namesState` strips only
        // the variant token, so `<state>.lwsjson` names the state and `sha16(<state>|page=2).lwsjson`
        // does not.
        String etag = paginated ? Etags.sha16(meta.etag() + "|page=" + page) : meta.etag();
        LwsResource pageMeta = meta.withEtag(Etags.qualify(etag, variant.variantToken()));
        HttpSupport.setResourceHeaders(resp, pageMeta, config);
        if (paginated) {
            addContainerPageLinks(resp, meta.iri(), page, pages);
        }
        applyLinkPreference(req, resp, meta);
        if (HttpSupport.preconditionFailed(req, meta)) {
            throw LwsException.preconditionFailed("Precondition Failed");
        }
        if (HttpSupport.ifNoneMatchMatches(req, pageMeta) || HttpSupport.ifModifiedSinceNotModified(req, pageMeta)) {
            resp.setStatus(HttpServletResponse.SC_NOT_MODIFIED);
            return;
        }
        int from = (page - 1) * pageSize;
        List<ChildRef> window = from < total ? all.subList(from, Math.min(from + pageSize, total)) : List.of();
        // The media type, size and modified time of one page's members — not of the whole
        // membership, which is what made page 1 of a 200,000-member container cost the same as page
        // 200 (finding M23). The window is bounded by lws.container.page-size.
        List<ChildDesc> items = service.describe(meta.iri(), window.stream().map(ChildRef::iri).toList());
        // And the types each member's own metadata declares, which lws10-core lets a listing name
        // alongside DataResource/Container — one read for the page, not one per member request.
        Map<String, Set<String>> declared = linksets == null ? Map.of()
                : linksets.declaredTypes(items.stream().map(ChildDesc::iri).toList());
        // Built only past the 304 above, and for the RDF variants read back from this very document,
        // after every store read has finished: the JSON-LD reading resolves the LWS context from the
        // bundled copy, so nothing is fetched on a read path either.
        LwsJsonContainers.Rendered rendered = LwsJsonContainers.render(variant, meta.iri(),
                containerJson(meta, items, total, declared));
        byte[] body = rendered.body();
        resp.setContentType(rendered.contentType());
        addDigests(req, resp, body);
        resp.setContentLength(body.length);
        if (writeBody) {
            resp.getOutputStream().write(body);
        }
    }

    private int parsePage(HttpServletRequest req) {
        String raw = req.getParameter("page");
        if (raw == null || raw.isBlank()) {
            return 1;
        }
        try {
            int page = Integer.parseInt(raw.trim());
            if (page < 1) {
                throw LwsException.badRequest("page must be >= 1");
            }
            return page;
        } catch (NumberFormatException e) {
            throw LwsException.badRequest("Invalid page: " + raw);
        }
    }

    private static void addContainerPageLinks(HttpServletResponse resp, String iri, int page, int pages) {
        resp.addHeader("Link", "<" + iri + "?page=1>; rel=\"first\"");
        if (page > 1) {
            resp.addHeader("Link", "<" + iri + "?page=" + (page - 1) + ">; rel=\"prev\"");
        }
        if (page < pages) {
            resp.addHeader("Link", "<" + iri + "?page=" + (page + 1) + ">; rel=\"next\"");
        }
        resp.addHeader("Link", "<" + iri + "?page=" + pages + ">; rel=\"last\"");
    }

    /** Serialize a model in an already-negotiated format; the caller negotiates so the tag can too. */
    private void writeRdf(HttpServletResponse resp, org.apache.jena.rdf.model.Model model,
            RdfFormats.Entry fmt, HttpServletRequest req, boolean writeBody) throws IOException {
        byte[] body = RdfIO.write(model, fmt.writeFormat());
        resp.setContentType(fmt.mediaType() + ";charset=utf-8");
        addDigests(req, resp, body);
        resp.setContentLength(body.length);
        if (writeBody) {
            resp.getOutputStream().write(body);
        }
    }

    /** Emit RFC 9530 Repr-Digest / Content-Digest for an in-memory representation when requested. */
    private static void addDigests(HttpServletRequest req, HttpServletResponse resp, byte[] representation) {
        DigestFields.chooseAlgorithm(req.getHeader("Want-Repr-Digest"), DigestFields.SUPPORTED_SET)
                .ifPresent(alg -> resp.setHeader("Repr-Digest", DigestFields.format(alg, representation)));
        DigestFields.chooseAlgorithm(req.getHeader("Want-Content-Digest"), DigestFields.SUPPORTED_SET)
                .ifPresent(alg -> resp.setHeader("Content-Digest", DigestFields.format(alg, representation)));
    }

    /** Emit digests for a non-RDF resource from its persisted SHA-256 (Repr-Digest is the full content). */
    private static void addBinaryDigests(HttpServletRequest req, HttpServletResponse resp, LwsResource meta,
            boolean partial) {
        if (meta.digest() == null) {
            return;
        }
        if (DigestFields.chooseAlgorithm(req.getHeader("Want-Repr-Digest"), Set.of("sha-256")).isPresent()) {
            resp.setHeader("Repr-Digest", DigestFields.sha256FromHex(meta.digest()));
        }
        // Content-Digest is the digest of the bytes actually sent; only equals the full content for a
        // non-range response, so it is omitted for partial (206) responses.
        if (!partial && DigestFields.chooseAlgorithm(req.getHeader("Want-Content-Digest"), Set.of("sha-256")).isPresent()) {
            resp.setHeader("Content-Digest", DigestFields.sha256FromHex(meta.digest()));
        }
    }

    private byte[] readVerifiedBody(HttpServletRequest req) throws IOException {
        byte[] body = HttpSupport.readBody(req, config.maxRequestBytes());
        DigestFields.verify(req.getHeader("Content-Digest"), body); // RFC 9530 inbound integrity check
        return body;
    }

    /**
     * The LWS container representation, JSON-LD in the LWS profile (lws10-core, Container
     * Representation). {@code items} is the current page; {@code totalItems} reflects the full
     * membership this client may be told about.
     *
     * <p>Each member carries {@code id}, {@code type} — {@code DataResource} or {@code Container},
     * followed by any type its metadata declares — and {@code modified}; a data resource also carries
     * {@code representations}, which its description "MUST also include" since the core draft of 23
     * November 2026 (w3c/lws-protocol#277): one representation description, of the representation in
     * the media type the resource was last created or replaced with, which "the array MUST
     * describe", with its {@code format} (MUST) and, when known, its {@code size} (SHOULD). Until that
     * draft {@code format} and {@code size} were the member's own; {@code format} was
     * {@code mediaType} until the drafts of 21 August 2026. The other RDF syntaxes an RDF source is
     * also served in are representations the array MAY describe, and does not.
     */
    private static String containerJson(LwsResource container, List<ChildDesc> pageItems, int totalItems,
            Map<String, Set<String>> declaredTypes) {
        jakarta.json.JsonArrayBuilder items = jakarta.json.Json.createArrayBuilder();
        for (ChildDesc child : pageItems) {
            String structural = child.container() ? "Container" : "DataResource";
            Set<String> declared = declaredTypes.getOrDefault(child.iri(), Set.of());
            jakarta.json.JsonObjectBuilder item = jakarta.json.Json.createObjectBuilder();
            if (declared.isEmpty()) {
                item.add("type", structural);
            } else {
                jakarta.json.JsonArrayBuilder types = jakarta.json.Json.createArrayBuilder().add(structural);
                declared.forEach(types::add);
                item.add("type", types);
            }
            item.add("id", child.iri());
            if (!child.container()) {
                jakarta.json.JsonObjectBuilder representation = jakarta.json.Json.createObjectBuilder()
                        .add("format", child.mediaType() != null ? child.mediaType() : "application/octet-stream");
                if (child.size() >= 0) {
                    representation.add("size", child.size());
                }
                item.add("representations", jakarta.json.Json.createArrayBuilder().add(representation));
            }
            if (child.modified() != null) {
                item.add("modified", child.modified().toString());
            }
            items.add(item);
        }
        return jakarta.json.Json.createObjectBuilder()
                .add("@context", HttpSupport.LWS_JSON_CONTEXT)
                .add("id", container.iri())
                .add("type", "Container")
                .add("totalItems", totalItems)
                .add("items", items)
                .build().toString();
    }

    /** Serve a non-RDF resource, honouring a single HTTP byte range (RFC 7233). */
    private void writeBinary(HttpServletRequest req, HttpServletResponse resp, LwsResource meta, boolean writeBody)
            throws IOException {
        if (RdfFormats.isJson(meta.contentType())) {
            resp.setHeader("Accept-Patch", HttpSupport.ACCEPT_PATCH_JSON);
        }
        resp.setContentType(meta.contentType() == null ? "application/octet-stream" : meta.contentType());
        HttpSupport.setContentSecurityHeaders(resp, meta);
        resp.setHeader("Accept-Ranges", "bytes");
        long size = meta.size();
        long[] range = size >= 0 ? HttpSupport.parseByteRange(req.getHeader("Range"), size) : null;
        if (range != null && range.length == 1) { // syntactically a byte range, but unsatisfiable
            // RFC 9110 15.5.17, with RFC 9457 problem details like every other error here (the core's
            // status table); it had been the resource's own Content-Type and no body.
            resp.setHeader("Content-Range", "bytes */" + size);
            resp.setStatus(416);
            resp.setContentType(HttpSupport.PROBLEM_JSON + ";charset=utf-8");
            byte[] problem = HttpSupport.problemJson(416,
                    "No range in the Range header is satisfiable for this " + size + "-byte representation");
            resp.setContentLength(problem.length);
            if (writeBody) {
                resp.getOutputStream().write(problem);
            }
            return;
        }
        if (range != null) {
            long start = range[0];
            long end = range[1];
            long length = end - start + 1;
            resp.setStatus(HttpServletResponse.SC_PARTIAL_CONTENT);
            resp.setHeader("Content-Range", "bytes " + start + "-" + end + "/" + size);
            addBinaryDigests(req, resp, meta, true);
            resp.setContentLengthLong(length);
            if (writeBody) {
                try (InputStream in = service.openBinary(meta)) {
                    in.skipNBytes(start);
                    copy(in, resp.getOutputStream(), length);
                }
            }
            return;
        }
        addBinaryDigests(req, resp, meta, false);
        if (size >= 0) {
            resp.setContentLengthLong(size);
        }
        if (writeBody) {
            try (InputStream in = service.openBinary(meta)) {
                in.transferTo(resp.getOutputStream());
            }
        }
    }

    private static void copy(InputStream in, java.io.OutputStream out, long length) throws IOException {
        byte[] buffer = new byte[8192];
        long remaining = length;
        int read;
        while (remaining > 0 && (read = in.read(buffer, 0, (int) Math.min(buffer.length, remaining))) != -1) {
            out.write(buffer, 0, read);
            remaining -= read;
        }
    }

    /**
     * Answer {@code OPTIONS}, for a caller allowed to know the resource is there.
     *
     * <p>It used to take no principal at all: {@code Allow}, {@code Accept-Post} and
     * {@code Accept-Patch} were computed from the stored resource and returned to anyone. That is an
     * existence oracle with a type attached — an unauthenticated request could tell a container from
     * a JSON blob from an RDF source, and tell either from a path with nothing at it.
     */
    private void handleOptions(HttpServletResponse resp, String path, LwsPrincipal principal) {
        String iri = Iris.toIri(config.baseUri(), path);
        // An anonymous client is still told to authenticate, whether or not anything is stored
        // here — otherwise OPTIONS is the oracle every other method just stopped being.
        if (LwsPrincipal.isAnonymous(principal) && !service.canRead(principal, iri)) {
            throw LwsException.unauthorized("Authentication required for " + iri);
        }
        // For everyone else this answers a resource they may not read exactly as it answers one
        // that is not there: allowedMethods already masks the type, and describing it below is
        // skipped for the same reason. No refusal is raised, because a 404 here and a 204 there
        // would be the same disclosure with the codes swapped.
        boolean describable = config.maskForbiddenAsNotFound() ? service.canRead(principal, iri) : true;
        Set<String> allow = service.allowedMethods(path, principal);
        resp.setHeader("Allow", String.join(", ", allow));
        // The 204 below is heuristically cacheable and its headers now depend on who asked, so it
        // must not be shared. AccessServlet and the container listing already do this.
        HttpSupport.setPrivateNoStore(resp);
        service.stat(path).filter(meta -> describable).ifPresent(meta -> {
            if (meta.isContainer()) {
                resp.setHeader("Accept-Post", HttpSupport.ACCEPT_POST);
            } else if (meta.type() == ResourceType.RDF_SOURCE) {
                resp.setHeader("Accept-Patch", HttpSupport.ACCEPT_PATCH);
            } else if (RdfFormats.isJson(meta.contentType())) {
                resp.setHeader("Accept-Patch", HttpSupport.ACCEPT_PATCH_JSON);
            }
        });
        resp.setHeader("Want-Content-Digest", DigestFields.WANT); // invite integrity-protected writes
        resp.setStatus(HttpServletResponse.SC_NO_CONTENT);
    }

    /**
     * Refuse a write the caller plainly cannot perform <em>before</em> its body is read.
     *
     * <p>The authoritative check still happens inside the write transaction; this is only a
     * pre-filter, so it is deliberately permissive — it rejects only when denial is already
     * certain. Without it, a request destined for 401/403 still costs the server a full body
     * buffer first, which is what makes an unauthorized writer expensive.
     *
     * <p>A write into a container that does not exist is refused as absent, not as forbidden. The
     * owner authorizer allows nothing on an IRI with no stored resource, so such a request always
     * failed the check above, and answering it with the plain refusal made a create in a missing
     * container {@code 401} in open mode, where nothing requires authentication, and {@code 403} to
     * the storage's own owner once {@code lws.mask-forbidden-as-not-found} was off. lws10-core
     * gives that create the <em>Target Not Found</em> outcome, {@code 404} (w3c/lws-protocol #263),
     * and the service answers it with {@link ResourceService#absenceFor}; so does this.
     */
    private void requireWriteBeforeBody(HttpServletRequest req, String path, LwsPrincipal principal,
            boolean intoContainer) {
        String iri = Iris.toIri(config.baseUri(), path);
        String parentPath = intoContainer ? null : Iris.parentPath(path);
        String parentIri = parentPath == null ? null : Iris.toIri(config.baseUri(), parentPath);
        boolean allowed;
        if (intoContainer) {
            allowed = service.canAppend(principal, iri);
        } else {
            // A PUT may be a replace (Write on the target) or a create (Append on its parent).
            allowed = service.canWrite(principal, iri)
                    || (parentIri != null && service.canAppend(principal, parentIri));
        }
        if (!allowed) {
            // The container the write would go into, when it is not there: a POST's target, or the
            // parent of a PUT or PATCH whose target is not there either. Asked only of a refused
            // request, so an allowed write costs no extra read.
            String missing = intoContainer
                    ? (service.exists(iri) ? null : iri)
                    : (parentIri == null || service.exists(iri) || service.exists(parentIri) ? null : parentIri);
            if (missing != null) {
                throw service.absenceFor(principal, missing, AclMode.APPEND);
            }
            // Through the same helper the service uses, so this pre-filter cannot disclose by
            // answering 403 what the authoritative check a moment later would have masked as 404.
            // A control that two code paths implement differently is a control with a way around it.
            throw service.refusalFor(principal, iri,
                    intoContainer ? AclMode.APPEND : AclMode.WRITE);
        }
    }

    private void handlePost(HttpServletRequest req, HttpServletResponse resp, String path,
            LwsPrincipal principal) throws IOException {
        String slug = req.getHeader("Slug");
        describeIncoming(req, false, slug != null && slug.trim().endsWith("/"));
        requireWriteBeforeBody(req, path, principal, true);
        WriteRequest wr = new WriteRequest(req.getContentType(), readVerifiedBody(req),
                HttpSupport.parseTypeHint(req), req.getHeader("Slug"));
        // Checked before the resource is created, so a POST whose links cannot be its metadata is
        // refused whole rather than creating a resource and then failing (lws10-core, Create
        // Resource: "All metadata creation and linking MUST be atomic with the resource creation").
        List<WebLink> initial = createLinks(req, path, wr.typeHint() == ResourceService.TypeHint.CONTAINER);
        LwsResource created = service.create(path, principal, wr);
        // A POST can declare the new resource's types too — the server chose its name, so this is
        // the first chance the client has to say what it is.
        if (!initial.isEmpty()) {
            linksets.mergeFromLinks(Iris.toPath(config.baseUri(), created.iri()), initial);
        }
        HttpSupport.setResourceHeaders(resp, created, config);
        addAclLink(resp, created.iri());
        resp.setHeader("Location", created.iri());
        resp.setHeader("Want-Content-Digest", DigestFields.WANT);
        resp.setStatus(HttpServletResponse.SC_CREATED);
    }

    private void handlePut(HttpServletRequest req, HttpServletResponse resp, String path,
            LwsPrincipal principal) throws IOException {
        IfMatch ifMatch = HttpSupport.ifMatch(req);
        IfNoneMatch ifNoneMatch = HttpSupport.ifNoneMatch(req);
        describeIncoming(req, true, Iris.isContainerPath(path));
        requireWriteBeforeBody(req, path, principal, false);
        requirePutPrecondition(req, path, principal, ifMatch, ifNoneMatch);
        checkIfUnmodifiedSince(req, path, principal);
        List<WebLink> links = linksToSet(req, path);
        WriteRequest wr = new WriteRequest(req.getContentType(), readVerifiedBody(req),
                HttpSupport.parseTypeHint(req), null);
        PutOutcome out = service.put(path, principal, wr, ifMatch, ifNoneMatch);
        HttpSupport.setResourceHeaders(resp, out.resource(), config);
        addAclLink(resp, out.resource().iri());
        resp.setHeader("Want-Content-Digest", DigestFields.WANT);
        applySetLinkset(req, resp, path, links, false); // Prefer: set-linkset — replace linkset from Link headers
        if (out.created()) {
            resp.setHeader("Location", out.resource().iri());
            resp.setStatus(HttpServletResponse.SC_CREATED);
        } else {
            resp.setStatus(HttpServletResponse.SC_NO_CONTENT);
        }
    }

    private void handlePatch(HttpServletRequest req, HttpServletResponse resp, String path,
            LwsPrincipal principal) throws IOException {
        IfMatch ifMatch = HttpSupport.ifMatch(req);
        requireWriteBeforeBody(req, path, principal, false);
        checkIfMatch(path, principal, ifMatch);
        checkIfUnmodifiedSince(req, path, principal);
        List<WebLink> links = linksToSet(req, path);
        LwsResource updated = service.patch(path, principal, readVerifiedBody(req), req.getContentType(),
                ifMatch);
        HttpSupport.setResourceHeaders(resp, updated, config);
        addAclLink(resp, updated.iri());
        resp.setHeader("Want-Content-Digest", DigestFields.WANT);
        applySetLinkset(req, resp, path, links, true); // Prefer: set-linkset — partial linkset update from Link headers
        resp.setStatus(HttpServletResponse.SC_NO_CONTENT);
    }

    /**
     * The {@code Link} headers a {@code Prefer: set-linkset} write will apply to its resource's
     * linkset, read and checked <em>before</em> the content is written, or {@code null} without the
     * preference. lws10-core, Update Resource: with the preference "the server MUST interpret the
     * provided {@code Link} headers as a replacement (for PUT) or partial update (for PATCH) to the
     * linkset, in addition to applying the content changes", as "a single atomic operation". The two
     * writes are still sequential here, so everything that could refuse the second — a malformed
     * header ({@code 400}), a read-only link stated otherwise than it is ({@code 409}), a link that
     * is not one ({@code 422}), more links than a resource may carry — refuses the request before the
     * first.
     */
    private List<WebLink> linksToSet(HttpServletRequest req, String path) {
        if (!prefersSetLinkset(req)) {
            return null;
        }
        List<WebLink> links = WebLinks.parse(java.util.Collections.list(req.getHeaders("Link")),
                Iris.toIri(config.baseUri(), path), true);
        linksets.requireApplicable(path, links);
        return links;
    }

    /**
     * Honour {@code Prefer: set-linkset} (RFC 7240, lws10-core update-resource): after the content
     * write, apply the request's {@code Link} headers, already checked by {@link #linksToSet}, to the
     * resource's linkset — a replacement on PUT, a partial update on PATCH, anchors and target
     * attributes included. Off by default (the preference must be set explicitly), so a normal write
     * never touches metadata.
     *
     * <p><b>The metadata write is unconditional</b>, even though a direct {@code PUT} or
     * {@code PATCH} of {@code <resource>.meta} requires an {@code If-Match} (finding L28). It has to
     * be: the request carries one {@code If-Match}, which names the version of the <em>content</em>
     * being replaced, and HTTP has no way to carry a second precondition for a second resource. A
     * client that needs its metadata write to be conditional makes it against the linkset resource,
     * where it is. The same applies to {@link #applyDeclaredTypes}.
     */
    private void applySetLinkset(HttpServletRequest req, HttpServletResponse resp, String path,
            List<WebLink> links, boolean merge) {
        if (links == null) {
            applyDeclaredTypes(req, path);
            return;
        }
        if (merge) {
            linksets.mergeFromLinks(path, links);
        } else {
            linksets.replaceFromLinks(path, links);
        }
        resp.setHeader("Preference-Applied", "set-linkset");
    }

    /**
     * The Link headers a client sent with a POST that become the new resource's user-managed
     * metadata: "Clients MAY provide initial user-managed metadata for the new resource by including
     * one or more Link headers in the POST request" (lws10-core, Create Resource), anchors and target
     * attributes included.
     *
     * <p>Only {@code rel="type"} used to be kept, so a link sent as a header on create was dropped
     * while the same link PATCHed into the linkset was kept and indexed, although lws10-index
     * requires every relation source to be "treated identically" (Touchstone
     * type-search-relation-from-link-header).
     *
     * <p>"Server-managed metadata ... MUST NOT be overridden by client-provided links", so the
     * relations the server manages — {@code up}, the read-only links, those it sends on the
     * resource's own responses ({@code acl}, a container's pagination links) — are dropped rather
     * than refused, as are types a client may not declare; what is left is checked here, before the
     * resource is created, so the create is never followed by a refused metadata write.
     *
     * <p>A PUT or PATCH is different: it modifies content only, and folds metadata in only with
     * {@code Prefer: set-linkset} (lws10-core, Update Resource), so it keeps to
     * {@link #applyDeclaredTypes}.
     */
    private List<WebLink> createLinks(HttpServletRequest req, String containerPath, boolean container) {
        List<WebLink> links = LinksetService.creatable(WebLinks.parse(
                java.util.Collections.list(req.getHeaders("Link")), Iris.toIri(config.baseUri(), containerPath),
                false), container);
        if (!links.isEmpty()) {
            // Checked as the links of a resource in that container; which name it gets cannot change
            // whether they may be its links.
            linksets.requireApplicable(containerPath + "lws-new-resource" + (container ? "/" : ""), links);
        }
        return links;
    }

    /**
     * Describe, for the access grants that authorize this {@code POST} or {@code PUT}, the resource it
     * would create or the content it would put in place: the LWS ODRL Access Profile evaluates an
     * asset collection's refinements for a create "against the resource being created, using the
     * content and metadata supplied in the request that creates it", and a replacement must leave a
     * member of the collection a member. Described as the write will store it
     * ({@link ResourceService#describeIncoming}): the type resolved from the interaction model, the
     * name and the media type; the media type stored; and the types its responses will carry — the
     * structural ones and the declarable types its {@code Link: rel="type"} headers add to its
     * metadata, which is all this server keeps of them. Set for these two methods only: a linkset,
     * description or ACL write is no create, and its media type says nothing about a resource.
     */
    private void describeIncoming(HttpServletRequest req, boolean put, boolean nameIsContainer) {
        Set<String> declared = new LinkedHashSet<>();
        for (WebLink link : WebLinks.parse(java.util.Collections.list(req.getHeaders("Link")),
                Iris.toIri(config.baseUri(), path(req)), false)) {
            if (link.anchor() == null && link.rel().equals("type") && LinksetService.isDeclarableType(link.href())) {
                declared.add(link.href());
            }
        }
        com.ebremer.lws.server.core.RequestContext.setIncoming(ResourceService.describeIncoming(
                HttpSupport.parseTypeHint(req), req.getContentType(), put, nameIsContainer, declared));
    }

    /**
     * Record any {@code Link: rel="type"} the client sent with a PUT or PATCH as a declared type of
     * the resource (lws10-index, which makes this the preferred way to say what a resource is).
     *
     * <p>Not gated on {@code Prefer: set-linkset}. That preference is how a client replaces or merges
     * its <em>whole</em> metadata document from headers, and demanding it here would mean a
     * conformant {@code Link: rel="type"} was ignored unless the client also asked for something
     * else. Only the type relation of the resource itself is applied, and only the IRIs
     * {@code LinksetService} accepts — an interaction model such as {@code ldp:Resource} is a hint
     * about the write, not a declared type, and leaves the declared types alone.
     */
    private void applyDeclaredTypes(HttpServletRequest req, String path) {
        List<WebLink> declared = WebLinks.parse(java.util.Collections.list(req.getHeaders("Link")),
                Iris.toIri(config.baseUri(), path), false).stream()
                .filter(l -> l.anchor() == null && l.rel().equals("type") && LinksetService.isDeclarableType(l.href()))
                .map(l -> WebLink.of("type", l.href()))
                .toList();
        if (!declared.isEmpty()) {
            linksets.mergeFromLinks(path, declared);
        }
    }

    private static boolean prefersSetLinkset(HttpServletRequest req) {
        var e = req.getHeaders("Prefer");
        while (e != null && e.hasMoreElements()) {
            for (String token : e.nextElement().split(",")) {
                if (token.trim().equalsIgnoreCase("set-linkset")) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Parse a {@code Prefer} preference of the form {@code name=value} or {@code name="v1 v2"} into
     * its space-separated tokens, or {@code null} if absent. Used for the LWS PreferLinkRelations
     * {@code include}/{@code omit} read preference (whose wire syntax the spec leaves open).
     */
    private static Set<String> preferenceList(HttpServletRequest req, String name) {
        var e = req.getHeaders("Prefer");
        while (e != null && e.hasMoreElements()) {
            for (String token : e.nextElement().split(",")) {
                String t = token.trim();
                if (!t.regionMatches(true, 0, name + "=", 0, name.length() + 1)) {
                    continue;
                }
                String value = t.substring(name.length() + 1).trim();
                if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) {
                    value = value.substring(1, value.length() - 1);
                }
                Set<String> rels = new LinkedHashSet<>();
                for (String rel : value.split("\\s+")) {
                    if (!rel.isBlank()) {
                        rels.add(rel.trim());
                    }
                }
                return rels;
            }
        }
        return null;
    }

    private void handleDelete(HttpServletRequest req, HttpServletResponse resp, String path,
            LwsPrincipal principal) {
        String depth = req.getHeader("Depth");
        boolean recursive = depth != null && depth.trim().equalsIgnoreCase("infinity");
        checkIfUnmodifiedSince(req, path, principal);
        service.delete(path, principal, recursive, HttpSupport.ifMatch(req));
        resp.setStatus(HttpServletResponse.SC_NO_CONTENT);
    }

    /**
     * Refuse a stale {@code If-Match} before the request body is read.
     *
     * <p>Advisory only. It reads the entity-tag in a transaction of its own, which had closed by the
     * time the write opened, so it can never be the thing that makes a conditional write safe: the
     * compare-and-swap that does lives inside the write transaction, in {@code ResourceService}
     * (finding H23). What this buys is the same thing {@code requireWriteBeforeBody} buys — a
     * request that is certainly doomed is refused without first reading up to
     * {@code lws.max-request-bytes} of body for it.
     *
     * <p>It therefore runs <em>after</em> {@code requireWriteBeforeBody}, matching the order the
     * transaction itself uses: a caller who may not write here is told so, rather than being told
     * through a 412 or a 428 whether the resource exists and which tag it carries. DELETE, which has
     * no body to bound, does not pre-check at all.
     */
    private void checkIfMatch(String path, LwsPrincipal principal, IfMatch ifMatch) {
        if (!mayLearnTheTag(path, principal)) {
            return;
        }
        service.stat(path).ifPresent(meta -> {
            if (!ifMatch.satisfiedBy(meta)) {
                throw LwsException.preconditionFailed("Precondition Failed");
            }
        });
    }

    /**
     * Refuse a write to a resource modified after the request's {@code If-Unmodified-Since}
     * (RFC 9110 &sect;13.1.4; ignored alongside an {@code If-Match}).
     *
     * <p>Advisory in the same way {@link #checkIfMatch} is: the date is read in a transaction of its
     * own. A date validator has one-second resolution and cannot close the race an entity-tag closes
     * inside the write transaction, which is why RFC 9110 prefers {@code If-Match} where both are
     * available; this honours the weaker guard a client chose to send. Behind
     * {@link #mayLearnTheTag}, so the answer reveals nothing a caller may not read.
     */
    private void checkIfUnmodifiedSince(HttpServletRequest req, String path, LwsPrincipal principal) {
        if (req.getHeader("If-Unmodified-Since") == null || !mayLearnTheTag(path, principal)) {
            return;
        }
        service.stat(path).ifPresent(meta -> {
            if (HttpSupport.modifiedSince(req, meta.modified())) {
                throw LwsException.preconditionFailed("Precondition Failed");
            }
        });
    }

    /**
     * Whether this caller may be told a precondition's answer about {@code path}.
     *
     * <p>{@code requireWriteBeforeBody} is deliberately permissive — a caller with Append on the
     * parent passes it — so on its own it does not stop the two precondition checks below from
     * answering {@code 428} or {@code 412} for a target the caller may not read, while its
     * {@code GET} is masked as {@code 404}. Measured: an append-only drop-box client could read off
     * which names were taken, and which entity-tag each carried, one conditional request at a time.
     *
     * <p>Skipping the check is safe, and is not a hole: these are advisory early-outs that exist to
     * refuse a doomed request before its body is read. The authoritative comparison happens inside
     * the write transaction, which is where authorization happens too, so a caller who may not read
     * simply gets its answer a little later and from the code that was always entitled to give it.
     */
    private boolean mayLearnTheTag(String path, LwsPrincipal principal) {
        return !config.maskForbiddenAsNotFound()
                || service.canRead(principal, Iris.toIri(config.baseUri(), path));
    }

    /**
     * Replacing an existing (ETag-bearing) resource MUST be conditional: an unconditional PUT
     * (no {@code If-Match}) is rejected with 428 Precondition Required, and a stale {@code If-Match}
     * with 412 (per lws10-core update-resource). PUT that creates a new resource is unconditional.
     *
     * <p>The 412 here is the same advisory early-out as {@link #checkIfMatch}; the authoritative
     * comparison happens inside the write transaction. The 428 is a protocol rule rather than a
     * precondition, and still lives only here (finding M20).
     */
    private void requirePutPrecondition(HttpServletRequest req, String path, LwsPrincipal principal,
            IfMatch ifMatch, IfNoneMatch ifNoneMatch) {
        if (!mayLearnTheTag(path, principal)) {
            return; // see mayLearnTheTag: the authoritative check is inside the write transaction
        }
        service.stat(path).ifPresent(meta -> {
            // If-None-Match: * is a conditional request too — "create only if nothing is here" — so
            // it satisfies the rule rather than being answered 428 for want of a tag naming a
            // version the client is asserting does not exist. It then gets the 412 it asked for,
            // below. A tag LIST does not qualify: see ResourceService.requireConditionalReplace.
            if (meta.etag() != null && !ifMatch.isPresent() && !ifNoneMatch.isStar()) {
                throw LwsException.preconditionRequired(
                        "If-Match is required to replace an existing resource");
            }
            if (!ifMatch.satisfiedBy(meta) || !ifNoneMatch.satisfiedBy(meta)) {
                throw LwsException.preconditionFailed("Precondition Failed");
            }
        });
    }

    // ----- Linkset (metadata) resources: <resource>.meta, served as application/linkset+json -----

    private static final String ALLOW_LINKSET = "GET, HEAD, PATCH, PUT, OPTIONS";

    private void handleLinkset(HttpServletRequest req, HttpServletResponse resp, String path, LwsPrincipal principal)
            throws IOException {
        String targetPath = Iris.linksetTargetPath(path);
        if (config.isSystemPath(targetPath)) {
            throw LwsException.notFound(path);
        }
        String targetIri = Iris.toIri(config.baseUri(), targetPath);
        switch (req.getMethod()) {
            case "GET", "HEAD" -> {
                // The linkset of a moved resource moved with it, and its previous address redirects
                // to the new one for whoever may read the resource there.
                if (service.stat(targetPath).isEmpty()
                        && redirectIfMoved(req, resp, targetIri, AclMode.READ, Iris::linkset)) {
                    return;
                }
                requireResourceAccess(principal, targetPath, targetIri, false);
                LinksetService.Linkset linkset = linksets.get(targetPath);
                // A linkset is an auxiliary Storage Resource, so it links to its storage too.
                HttpSupport.addStorageLink(resp, config);
                resp.setHeader("Allow", ALLOW_LINKSET);
                resp.setHeader("Accept-Patch", HttpSupport.ACCEPT_PATCH_JSON);
                // Prefer: include="..." / omit="..." (the LWS PreferLinkRelations read preference).
                // Resolved BEFORE the entity-tag, because a filtered document is a different
                // representation of the same resource and must not carry the full document's tag
                // (RFC 9110 section 8.8.1, the same rule as M21's per-serialization tags). It used
                // to share it, so a client that had read `Prefer: include="describedby"` and then
                // revalidated without the preference was answered 304 and kept the filtered document
                // as though it were the whole thing. The response varies by Prefer, which it now
                // says as well.
                Set<String> include = preferenceList(req, "include");
                Set<String> omit = preferenceList(req, "omit");
                boolean filtered = include != null || omit != null;
                HttpSupport.vary(resp, "Prefer");
                String etag = filtered
                        ? Etags.sha16(linkset.etag() + "|" + (include != null ? "include" : "omit")
                                + "=" + String.join(" ", include != null ? include : omit))
                        : linkset.etag();
                resp.setHeader("ETag", "\"" + etag + "\"");
                if (HttpSupport.ifNoneMatchMatches(req, etag)) {
                    resp.setStatus(HttpServletResponse.SC_NOT_MODIFIED);
                    return;
                }
                String json = filtered
                        ? LinksetService.filterRelations(linkset.json(), include, omit)
                        : linkset.json();
                if (filtered) {
                    resp.setHeader("Preference-Applied", include != null ? "include" : "omit");
                }
                byte[] body = json.getBytes(StandardCharsets.UTF_8);
                resp.setContentType("application/linkset+json;charset=utf-8");
                resp.setContentLength(body.length);
                if (req.getMethod().equals("GET")) {
                    resp.getOutputStream().write(body);
                }
            }
            case "PATCH" -> {
                requireResourceAccess(principal, targetPath, targetIri, true);
                String patchType = RdfFormats.stripParameters(
                        req.getContentType() == null ? "" : req.getContentType());
                if (!patchType.equals(HttpSupport.MERGE_PATCH) && !patchType.equals(HttpSupport.JSON_PATCH)) {
                    throw LwsException.unsupportedMediaType("Expected " + HttpSupport.ACCEPT_PATCH_JSON);
                }
                IfMatch ifMatch = enforceLinksetPrecondition(req, targetPath);
                byte[] patchBody = readVerifiedBody(req);
                LinksetService.Linkset updated = patchType.equals(HttpSupport.JSON_PATCH)
                        ? linksets.jsonPatch(targetPath, patchBody, ifMatch, principal)
                        : linksets.patch(targetPath, patchBody, ifMatch, principal);
                answerLinksetWrite(resp, updated);
            }
            case "PUT" -> {
                requireResourceAccess(principal, targetPath, targetIri, true);
                requireContentType(req, "application/linkset+json");
                IfMatch ifMatch = enforceLinksetPrecondition(req, targetPath);
                LinksetService.Linkset updated =
                        linksets.put(targetPath, readVerifiedBody(req), ifMatch, principal);
                answerLinksetWrite(resp, updated);
            }
            case "OPTIONS" -> {
                resp.setHeader("Allow", ALLOW_LINKSET);
                resp.setHeader("Accept-Patch", HttpSupport.ACCEPT_PATCH_JSON);
                resp.setStatus(HttpServletResponse.SC_NO_CONTENT);
            }
            default -> {
                resp.setHeader("Allow", ALLOW_LINKSET);
                sendProblem(resp, 405, "Method not allowed: " + req.getMethod());
            }
        }
    }

    /**
     * Answer a write of a linkset: {@code 204} with the new entity-tag, as always, unless the write
     * moved the resource.
     *
     * <p>A move gives the resource a new IRI here, because this server derives IRIs from the
     * containment hierarchy, and lws10-core requires such a server to "respond with 200 OK and a
     * representation of the updated linkset resource whose anchor is the new identifier of the
     * resource", with a {@code Content-Location} carrying the linkset's own new identifier. The
     * {@code ETag} is that representation's, so a client can make its next write conditional on it
     * at the new address without reading it again.
     */
    private void answerLinksetWrite(HttpServletResponse resp, LinksetService.Linkset updated)
            throws IOException {
        resp.setHeader("ETag", "\"" + updated.etag() + "\"");
        if (!updated.moved()) {
            resp.setStatus(HttpServletResponse.SC_NO_CONTENT);
            return;
        }
        byte[] body = updated.json().getBytes(StandardCharsets.UTF_8);
        resp.setStatus(HttpServletResponse.SC_OK);
        resp.setHeader("Content-Location", Iris.linkset(updated.movedTo()));
        HttpSupport.addStorageLink(resp, config);
        resp.setContentType("application/linkset+json;charset=utf-8");
        resp.setContentLength(body.length);
        resp.getOutputStream().write(body);
    }

    // ----- Auxiliary description resources: <resource>.desc, RDF (text/turtle unless negotiated) -----

    private static final String ALLOW_DESCRIPTION = "GET, HEAD, PUT, PATCH, OPTIONS";

    /**
     * Serve a resource's auxiliary description resource (lws10-core, Metadata, since the Working
     * Draft of 14 December 2026): the RDF a client attaches to a container or data resource, named by
     * its linkset's {@code rel="describedby"}. It is RDF like any RDF source here — {@code text/turtle}
     * unless another serialization is negotiated, each with its own entity-tag; replaced by
     * {@code PUT} of any RDF media type; patched with SPARQL Update — but it is an auxiliary resource:
     * it exists exactly while its resource does, so it has no {@code DELETE} of its own
     * ("is only deleted when the primary resource is deleted"), and no {@code POST}.
     *
     * <p>Gated exactly as the linkset is ({@link #requireResourceAccess}): read and written by whoever
     * may read and write its resource, with the same masking, so {@code /x.desc} answers precisely
     * what {@code /x} would and is no existence oracle beside it. Writes are conditional, as every
     * write of a resource that already exists is here (divergence 3): a description always exists,
     * so a write without {@code If-Match} is {@code 428}. The previous address of a moved resource's
     * description redirects like the resource's own.
     */
    private void handleDescription(HttpServletRequest req, HttpServletResponse resp, String path,
            LwsPrincipal principal) throws IOException {
        String targetPath = Iris.descriptionTargetPath(path);
        if (descriptions == null || config.isSystemPath(targetPath)) {
            throw LwsException.notFound(path);
        }
        String targetIri = Iris.toIri(config.baseUri(), targetPath);
        switch (req.getMethod()) {
            case "GET", "HEAD" -> {
                if (service.stat(targetPath).isEmpty()
                        && redirectIfMoved(req, resp, targetIri, AclMode.READ, Iris::description)) {
                    return;
                }
                requireResourceAccess(principal, targetPath, targetIri, false);
                // One read for the body and the tag, for the reason recorded on DescriptionService.read.
                DescriptionService.Snapshot description = descriptions.read(targetPath);
                RdfFormats.Entry fmt = RdfFormats.negotiate(req.getHeader("Accept"));
                String etag = Etags.qualify(description.etag(), fmt.variantToken());
                // An auxiliary Storage Resource links to its storage, and to the resource it describes.
                HttpSupport.addStorageLink(resp, config);
                resp.addHeader("Link", "<" + description.primaryIri() + ">; rel=\"describes\"");
                resp.setHeader("Allow", ALLOW_DESCRIPTION);
                resp.setHeader("Accept-Patch", HttpSupport.ACCEPT_PATCH);
                HttpSupport.vary(resp, "Accept");
                resp.setHeader("ETag", "\"" + etag + "\"");
                if (HttpSupport.ifNoneMatchMatches(req, etag)) {
                    resp.setStatus(HttpServletResponse.SC_NOT_MODIFIED);
                    return;
                }
                writeRdf(resp, description.model(), fmt, req, req.getMethod().equals("GET"));
            }
            case "PUT" -> {
                requireResourceAccess(principal, targetPath, targetIri, true);
                Lang lang = RdfFormats.langForContentType(req.getContentType())
                        .orElseThrow(() -> LwsException.unsupportedMediaType(
                                "A description is RDF: expected " + RdfFormats.TURTLE
                                        + " or another RDF media type"));
                IfMatch ifMatch = enforceDescriptionPrecondition(req, targetPath);
                // Relative IRIs resolve against the description's own address, as they would in any
                // document fetched from there: <> is the description, the resource is <name> or its IRI.
                Model description = RdfIO.parse(readVerifiedBody(req), lang, Iris.toIri(config.baseUri(), path));
                answerDescriptionWrite(resp, descriptions.put(targetPath, description, ifMatch));
            }
            case "PATCH" -> {
                requireResourceAccess(principal, targetPath, targetIri, true);
                String patchType = RdfFormats.stripParameters(
                        req.getContentType() == null ? "" : req.getContentType());
                if (!patchType.equals(HttpSupport.ACCEPT_PATCH)) {
                    throw LwsException.unsupportedMediaType("Expected " + HttpSupport.ACCEPT_PATCH);
                }
                IfMatch ifMatch = enforceDescriptionPrecondition(req, targetPath);
                // Checked, and LOAD/SERVICE and named graphs refused, before any transaction opens.
                org.apache.jena.update.UpdateRequest update = com.ebremer.lws.server.core.SparqlUpdateGuard.check(
                        new String(readVerifiedBody(req), StandardCharsets.UTF_8), config.sparqlUpdateAllowedHosts());
                answerDescriptionWrite(resp, descriptions.patch(targetPath, update, ifMatch));
            }
            case "OPTIONS" -> {
                resp.setHeader("Allow", ALLOW_DESCRIPTION);
                resp.setHeader("Accept-Patch", HttpSupport.ACCEPT_PATCH);
                resp.setStatus(HttpServletResponse.SC_NO_CONTENT);
            }
            default -> {
                resp.setHeader("Allow", ALLOW_DESCRIPTION);
                sendProblem(resp, 405, "Method not allowed: " + req.getMethod()
                        + (req.getMethod().equals("DELETE")
                                ? " (a description is deleted only with the resource it describes)" : ""));
            }
        }
    }

    /** A written description: {@code 204} and the tag naming the version just stored. */
    private static void answerDescriptionWrite(HttpServletResponse resp, String etag) {
        resp.setHeader("ETag", "\"" + etag + "\"");
        resp.setStatus(HttpServletResponse.SC_NO_CONTENT);
    }

    /**
     * A description write must name the version it replaces: no {@code If-Match} is {@code 428}, a
     * stale one {@code 412}. Advisory here, before the body is read; the comparison that counts is
     * made again inside the write transaction.
     */
    private IfMatch enforceDescriptionPrecondition(HttpServletRequest req, String targetPath) {
        IfMatch ifMatch = HttpSupport.ifMatch(req);
        if (!ifMatch.isPresent()) {
            throw LwsException.preconditionRequired("If-Match is required to modify a description");
        }
        if (!ifMatch.namesState(descriptions.etag(targetPath))) {
            throw LwsException.preconditionFailed("Precondition Failed");
        }
        return ifMatch;
    }

    /**
     * Answer a {@code GET} or {@code HEAD} of a previous identifier of a moved resource with
     * {@code 301 Moved Permanently}, if the caller may be told where it went.
     *
     * <p>lws10-core: a server that does not preserve identifiers "SHOULD respond to subsequent
     * requests on the previous identifiers of the resource and of its auxiliary resources with 301
     * Moved Permanently", and its privacy considerations add that such a response "discloses the new
     * identifier of a resource" and should get "the same access control ... as the moved resource
     * itself". So {@link ResourceService#movedTo} answers only for a caller allowed {@code mode} on the
     * resource where it is now, and only when nothing is stored at the previous IRI; anyone else is
     * refused as they were before. {@code address} turns the resource's new IRI into the new address
     * of what was asked for — itself, its linkset or its ACL.
     *
     * <p>Only reads redirect: every other method on a previous identifier behaves as it did. The
     * response depends on who asked, so no shared cache may keep it, and the caller's query string
     * goes with it so a paged listing lands on the same page.
     */
    private boolean redirectIfMoved(HttpServletRequest req, HttpServletResponse resp, String iri, AclMode mode,
            java.util.function.UnaryOperator<String> address) {
        if (!req.getMethod().equals("GET") && !req.getMethod().equals("HEAD")) {
            return false;
        }
        java.util.Optional<String> target = service.movedTo(iri, AuthenticationFilter.principal(req), mode);
        if (target.isEmpty()) {
            return false;
        }
        String query = req.getQueryString();
        resp.setStatus(HttpServletResponse.SC_MOVED_PERMANENTLY);
        resp.setHeader("Location", address.apply(target.get()) + (query == null ? "" : "?" + query));
        HttpSupport.setPrivateNoStore(resp);
        resp.setContentLength(0);
        return true;
    }

    /**
     * A linkset is readable/writable exactly when its described resource is.
     *
     * <p>{@code write} means {@link com.ebremer.lws.server.core.AclMode#WRITE}, deliberately, and not
     * {@code DELETE} — a linkset has no {@code DELETE} of its own ({@link #ALLOW_LINKSET}), and the
     * only ways to remove one are a PUT of an empty document, which is a modification, and deleting
     * the described resource, which is authorized as a delete of <em>that</em>. So the mode split
     * added for access grants (finding M8) leaves this path exactly where it was: a grant naming only
     * {@code modify} governs the metadata, as it governs the content.
     */
    /**
     * Gate a metadata ({@code .meta}) request on its target resource.
     *
     * <p>Through the same helpers the resource path uses, and for the same reason. {@code /x.meta}
     * is a total function of {@code /x}, so answering "no such resource" here for one target and
     * "not authorized" for another restored, for every resource in the storage, exactly the
     * existence oracle the resource path had just closed. Measured before this: a hidden
     * {@code /x.meta} answered {@code 403} and an absent one {@code 404}, in both authorization
     * modes, and anonymously it was {@code 401} versus {@code 404}.
     */
    private void requireResourceAccess(LwsPrincipal principal, String targetPath, String targetIri, boolean write) {
        AclMode mode = write ? AclMode.WRITE : AclMode.READ;
        if (service.stat(targetPath).isEmpty()) {
            throw service.absenceFor(principal, targetIri, mode);
        }
        boolean ok = write ? service.canWrite(principal, targetIri) : service.canRead(principal, targetIri);
        if (!ok) {
            throw service.refusalFor(principal, targetIri, mode);
        }
    }

    private void requireContentType(HttpServletRequest req, String expected) {
        String ct = req.getContentType();
        if (ct == null || !RdfFormats.stripParameters(ct).equals(expected)) {
            throw LwsException.unsupportedMediaType("Expected " + expected);
        }
    }

    /**
     * Metadata writes MUST be conditional: no If-Match -> 428, stale If-Match -> 412 (lws10-core).
     * Returns the precondition so the write can re-compare it under the writer lock, where the
     * comparison is a compare-and-swap rather than the advisory early-out it is here (finding M18).
     */
    private IfMatch enforceLinksetPrecondition(HttpServletRequest req, String targetPath) {
        IfMatch ifMatch = HttpSupport.ifMatch(req);
        if (!ifMatch.isPresent()) {
            throw LwsException.preconditionRequired("If-Match is required to modify metadata");
        }
        if (!ifMatch.matches(linksets.get(targetPath).etag())) {
            throw LwsException.preconditionFailed("Precondition Failed");
        }
        return ifMatch;
    }

    // ----- Web Access Control: ACL resources (governed by acl:Control on the target) -----

    /**
     * Send the links a resource's linkset adds to the server-managed ones as {@code Link} headers: its
     * declared types, its user-defined links and the links of other anchors, read with the resource
     * in one transaction ({@link ReadResult#links}). lws10-core, Read Resource, since the Working
     * Draft of 14 December 2026: "All responses MUST include all the links described in the
     * associated linkset resource, as HTTP {@code Link} headers" — before it only the declared types
     * were sent, from a read of their own.
     *
     * <p>A link about the resource itself goes without an {@code anchor} parameter, which the draft
     * allows, unless the request URI is not the resource's own — a container page {@code ?page=2} —
     * where RFC 8288 section 3.2 would make the page the link's context. What a linkset may add is
     * bounded when it is written ({@code lws.linkset.max-link-header-bytes}); a linkset stored before
     * that bound existed, and over it, is sent as far as the bound and the rest left out, with a
     * warning, rather than failing every read of its resource.
     */
    private void addLinkHeaders(HttpServletRequest req, HttpServletResponse resp, LwsResource meta,
            List<WebLink> links) {
        String context = req.getQueryString() == null ? meta.iri() : meta.iri() + "?" + req.getQueryString();
        long budget = config.linksetMaxLinkHeaderBytes();
        long spent = 0;
        for (WebLink link : links) {
            WebLink anchored = link.anchor() != null ? link
                    : new WebLink(meta.iri(), link.rel(), link.href(), link.attributes());
            String measured = WebLinks.format(anchored, meta.iri());
            String value = WebLinks.format(anchored, context);
            if (measured == null || value == null) {
                continue;
            }
            spent += WebLinks.headerCost(measured);
            if (spent > budget) {
                warnOverBudget(meta.iri(), budget);
                return;
            }
            resp.addHeader("Link", value);
        }
    }

    /** Resources already warned about by {@link #warnOverBudget}, so a busy one does not flood the log. */
    private final transient Set<String> warnedOverBudget = java.util.concurrent.ConcurrentHashMap.newKeySet();

    private void warnOverBudget(String iri, long budget) {
        if (warnedOverBudget.size() < 1000 && warnedOverBudget.add(iri)) {
            log.warn("The linkset of {} holds more links than {} bytes of Link headers "
                    + "(lws.linkset.max-link-header-bytes); only those that fit are sent. Write its "
                    + "linkset again, smaller, or raise the bound.", iri, budget);
        }
    }

    /**
     * Relations a {@code GET} or {@code HEAD} of a resource sends whatever its {@code Prefer} says:
     * lws10-core, Read Resource, "In all cases, the server MUST include ... {@code Link} headers with
     * {@code rel="linkset"}, {@code rel="up"}, and {@code rel="type"}", and Discovery's storage link
     * on every such response.
     */
    private static final Set<String> ALWAYS_SENT = Set.of("linkset", "up", "type", HttpSupport.REL_STORAGE);

    /** Pagination relations, which a container page always sends: they say where its other pages are. */
    private static final Set<String> PAGE_RELATIONS = Set.of("first", "prev", "next", "last");

    /**
     * Honour the LWS PreferLinkRelations preference on a resource read: {@code Prefer: include="..."}
     * sends only the listed relations, {@code omit="..."} all but them (this server's wire syntax,
     * divergence 7, as on a linkset read), and {@code Preference-Applied} says which was applied. The
     * draft moved the sentence that allows it into Read Resource on 14 December 2026: "Clients MAY use
     * the Prefer header ... to include or omit specific relations", which used to be honoured on a
     * linkset read only. The relations the draft requires in every response, and a container page's
     * pagination links, are sent regardless. The response varies by {@code Prefer} either way.
     */
    private void applyLinkPreference(HttpServletRequest req, HttpServletResponse resp, LwsResource meta) {
        HttpSupport.vary(resp, "Prefer");
        Set<String> include = preferenceList(req, "include");
        Set<String> omit = include == null ? preferenceList(req, "omit") : null;
        if (include == null && omit == null) {
            return;
        }
        List<String> sent = new java.util.ArrayList<>(resp.getHeaders("Link"));
        resp.setHeader("Link", null);
        for (String value : sent) {
            List<WebLink> parsed = WebLinks.parse(List.of(value), meta.iri(), false);
            String rel = parsed.isEmpty() ? null : parsed.get(0).rel();
            boolean keep = rel == null || containsIgnoreCase(ALWAYS_SENT, rel)
                    || (meta.isContainer() && containsIgnoreCase(PAGE_RELATIONS, rel))
                    || (include != null ? containsIgnoreCase(include, rel) : !containsIgnoreCase(omit, rel));
            if (keep) {
                resp.addHeader("Link", value);
            }
        }
        resp.setHeader("Preference-Applied", include != null ? "include" : "omit");
    }

    private static boolean containsIgnoreCase(Set<String> relations, String rel) {
        for (String r : relations) {
            if (r.equalsIgnoreCase(rel)) {
                return true;
            }
        }
        return false;
    }

    private void addAclLink(HttpServletResponse resp, String iri) {
        if (aclService != null) {
            resp.addHeader("Link", "<" + aclService.aclIriFor(iri) + ">; rel=\"acl\"");
        }
    }

    private void handleAcl(HttpServletRequest req, HttpServletResponse resp, String path, LwsPrincipal principal)
            throws IOException {
        String targetPath = aclService.targetPathOf(path);
        String targetIri = config.baseUri() + targetPath;
        switch (req.getMethod()) {
            case "GET", "HEAD" -> {
                // An ACL moves with its resource; its previous address redirects for whoever may
                // read the ACL where it went, which is whoever has Control of the resource there.
                if (!Iris.isRoot(targetPath) && service.stat(targetPath).isEmpty()
                        && redirectIfMoved(req, resp, targetIri, AclMode.CONTROL, aclService::aclIriFor)) {
                    return;
                }
                requireTargetExists(principal, targetPath, targetIri);
                requireControl(principal, targetIri);
                // One read for the body and the tag together. Taken separately they are two
                // snapshots, and a write landing between them hands the client a body from one
                // version under a tag naming the next — so a write it then conditions on that tag
                // passes a precondition against a version it never saw, which is the lost update the
                // tag exists to prevent.
                WacAclService.AclSnapshot snapshot = aclService.readAcl(targetIri);
                Model acl = snapshot.model();
                if (acl.isEmpty()) {
                    throw LwsException.notFound("No ACL set for " + targetIri);
                }
                // An ACL carries an entity-tag, so a client can name the version it is about to
                // replace — which is what makes a conditional ACL write possible at all
                // (prior-review finding 13). Negotiated first, and the tag qualified per
                // serialization, exactly as every other RDF read is (finding M21).
                RdfFormats.Entry fmt = RdfFormats.negotiate(req.getHeader("Accept"));
                String etag = Etags.qualify(snapshot.etag(), fmt.variantToken());
                HttpSupport.vary(resp, "Accept");
                HttpSupport.addStorageLink(resp, config); // an ACL is an auxiliary Storage Resource
                if (etag != null) {
                    resp.setHeader("ETag", "\"" + etag + "\"");
                    if (HttpSupport.ifNoneMatchMatches(req, etag)) {
                        resp.setStatus(HttpServletResponse.SC_NOT_MODIFIED);
                        return;
                    }
                }
                writeAcl(resp, acl, fmt, req.getMethod().equals("GET"));
            }
            case "PUT" -> {
                requireTargetExists(principal, targetPath, targetIri);
                requireControl(principal, targetIri);
                boolean existed = aclService.aclExistsFor(targetIri);
                Lang lang = RdfFormats.langForContentType(req.getContentType()).orElse(Lang.TURTLE);
                // readVerifiedBody, not readBody: every other body-reading write in this servlet
                // verifies an RFC 9530 Content-Digest when the client sends one, and an ACL is the
                // last body that should be exempt from an integrity check.
                Model acl = RdfIO.parse(readVerifiedBody(req), lang, targetIri);
                aclService.putAclFor(principal, targetIri, acl, HttpSupport.ifMatch(req),
                        HttpSupport.ifNoneMatch(req));
                if (existed) {
                    resp.setStatus(HttpServletResponse.SC_NO_CONTENT);
                } else {
                    resp.setHeader("Location", aclService.aclIriFor(targetIri));
                    resp.setStatus(HttpServletResponse.SC_CREATED);
                }
            }
            case "DELETE" -> {
                if (Iris.isRoot(targetPath)) {
                    throw LwsException.forbidden("The root ACL cannot be deleted");
                }
                requireTargetExists(principal, targetPath, targetIri);
                requireControl(principal, targetIri);
                aclService.deleteAclFor(principal, targetIri, HttpSupport.ifMatch(req));
                resp.setStatus(HttpServletResponse.SC_NO_CONTENT);
            }
            case "OPTIONS" -> {
                resp.setHeader("Allow", "GET, HEAD, PUT, DELETE, OPTIONS");
                resp.setStatus(HttpServletResponse.SC_NO_CONTENT);
            }
            default -> {
                resp.setHeader("Allow", "GET, HEAD, PUT, DELETE, OPTIONS");
                sendProblem(resp, 405, "Method not allowed: " + req.getMethod());
            }
        }
    }

    /**
     * Refuse an ACL request whose target does not exist.
     *
     * <p>Masked like every other absence, and this surface needs it most: under Web Access Control
     * "has an own ACL" is very nearly the same fact as "exists", so an endpoint that answers
     * {@code 404} for one target and {@code 403} for another is answering that question directly,
     * for any resource the caller cares to name.
     */
    private void requireTargetExists(LwsPrincipal principal, String targetPath, String targetIri) {
        if (!Iris.isRoot(targetPath) && service.stat(targetPath).isEmpty()) {
            throw service.absenceFor(principal, targetIri, AclMode.CONTROL);
        }
    }

    private void requireControl(LwsPrincipal principal, String targetIri) {
        if (!service.canControl(principal, targetIri)) {
            throw service.refusalFor(principal, targetIri, AclMode.CONTROL);
        }
    }

    private void writeAcl(HttpServletResponse resp, Model acl, RdfFormats.Entry fmt, boolean writeBody)
            throws IOException {
        byte[] body = RdfIO.write(acl, fmt.writeFormat());
        resp.setContentType(fmt.mediaType() + ";charset=utf-8");
        resp.setContentLength(body.length);
        if (writeBody) {
            resp.getOutputStream().write(body);
        }
    }

    private void sendProblem(HttpServletResponse resp, int status, String message) throws IOException {
        sendProblem(resp, status, null, message);
    }

    private void sendProblem(HttpServletResponse resp, int status, String title, String message)
            throws IOException {
        if (resp.isCommitted()) {
            return;
        }
        resp.setStatus(status);
        resp.setContentType(HttpSupport.PROBLEM_JSON + ";charset=utf-8");
        byte[] body = HttpSupport.problemJson(status, title, message);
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
