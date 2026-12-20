package com.ebremer.lws.server.http;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import com.ebremer.lws.server.LwsConfiguration;
import com.ebremer.lws.server.core.IfMatch;
import com.ebremer.lws.server.core.IfNoneMatch;
import com.ebremer.lws.server.core.Iris;
import com.ebremer.lws.server.core.LwsException;
import com.ebremer.lws.server.core.LwsResource;
import com.ebremer.lws.server.core.ResourceService.TypeHint;
import com.ebremer.lws.server.core.ResourceType;
import com.ebremer.lws.server.rdf.RdfFormats;
import com.ebremer.lws.server.vocab.LDP;
import com.ebremer.lws.server.vocab.LWS;

/**
 * HTTP plumbing shared by the LWS servlets: header formatting, Link relations, conditional
 * requests, body reading and request-type interpretation.
 *
 * @author Erich Bremer
 */
public final class HttpSupport {

    private HttpSupport() {
    }

    /**
     * The link relation from every Storage Resource to the canonical URI of its storage, which
     * dereferences to the storage description (lws10-core, Discovery and Binding).
     */
    public static final String REL_STORAGE = LWS.REL_STORAGE;

    /**
     * The relation this server used before lws10-core defined {@link #REL_STORAGE}. No longer sent;
     * kept so code and tests that name it still compile.
     */
    @Deprecated
    public static final String REL_STORAGE_DESCRIPTION = LWS.NS + "storageDescription";

    /** Media type of the storage description since 23 November 2026 (lws10-core, LWS Media Type). */
    public static final String CID = RdfFormats.CID;
    /** The storage description's media type before 23 November 2026, still honoured (see {@link RdfFormats#LWS_CID}). */
    public static final String LWS_CID = RdfFormats.LWS_CID;

    /** Media type of the Type Search Service's baseline filter format (lws10-index). */
    public static final String LWS_QUERY_JSON = "application/lws-query+json";

    /** The JWS algorithms this server verifies, as a DPoP challenge's {@code algs} (RFC 9449 §7.1). */
    public static final String DPOP_ALGS = "ES256 ES384 ES512 EdDSA RS256 RS384 RS512 PS256 PS384 PS512";

    /** JSON Merge Patch (RFC 7396, which obsoletes RFC 7386): accepted, no longer required. */
    public static final String MERGE_PATCH = "application/merge-patch+json";
    /** JSON Patch (RFC 6902): the patch format lws10-core requires since w3c/lws-protocol#255. */
    public static final String JSON_PATCH = "application/json-patch+json";
    /**
     * What an RDF resource accepts on PATCH. Merge patch is deliberately absent: it is not defined
     * over RDF, and advertising it is what got it used (finding H21). SPARQL Update is the
     * RDF patch mechanism, and {@link #ACCEPT_PATCH_JSON} still offers both JSON patch dialects on
     * the opaque JSON resources where they do have a meaning.
     */
    public static final String ACCEPT_PATCH = "application/sparql-update";
    /** {@code Accept-Patch} for JSON resources and linksets: JSON Patch, the required one, first. */
    public static final String ACCEPT_PATCH_JSON = JSON_PATCH + ", " + MERGE_PATCH;

    /**
     * Media type of LWS container representations and the other LWS JSON-LD documents since 23
     * November 2026: JSON-LD in the LWS profile (lws10-core, LWS Media Type).
     */
    public static final String LWS_JSONLD = RdfFormats.LWS_JSONLD;
    /** Their media type before 23 November 2026, still honoured (see {@link RdfFormats#LWS_JSON}). */
    public static final String LWS_JSON = RdfFormats.LWS_JSON;
    /** The JSON-LD context every LWS JSON-LD document names (the LWS profile's). */
    public static final String LWS_JSON_CONTEXT = LWS.JSON_CONTEXT;

    /**
     * Refuse a request body that does not declare a JSON media type: JSON-LD (in the LWS profile, as
     * lws10-core asks of a subscription request since 23 November 2026), or, for the same document,
     * {@code application/lws+json}, the earlier drafts' media type, or plain {@code application/json}.
     *
     * <p>Cheap, and it belongs before the body is read: it turns "some bytes arrived and the parser
     * disagreed" into an answer the client can act on, and on an endpoint that accepts anonymous
     * requests it is the first thing that costs an attacker something.
     */
    public static void requireJsonContentType(jakarta.servlet.http.HttpServletRequest req) {
        String ct = req.getContentType();
        String mt = ct == null ? "" : RdfFormats.stripParameters(ct);
        if (!mt.equals(LWS_JSON) && !mt.equals("application/ld+json") && !mt.equals("application/json")) {
            throw LwsException.unsupportedMediaType("Request body must be " + LWS_JSONLD);
        }
    }

    public static final String ACCEPT_POST =
            String.join(", ", RdfFormats.TURTLE, RdfFormats.JSONLD, RdfFormats.NTRIPLES, "*/*");

    private static final Pattern LINK_PATTERN =
            Pattern.compile("<([^>]*)>\\s*;\\s*rel\\s*=\\s*\"?([^\";,]+)\"?", Pattern.CASE_INSENSITIVE);

    /**
     * IMF-fixdate, the one date format RFC 9110 §5.6.7 requires a sender to produce.
     *
     * <p>Not {@code RFC_1123_DATE_TIME}: that formatter does not zero-pad the day of month, so it
     * emits {@code Tue, 3 Jun 2008} where the grammar demands {@code Tue, 03 Jun 2008} — a
     * {@code Last-Modified} a strict cache is entitled to ignore, for eleven days of every month.
     * {@code Locale.ROOT} because the day and month names are protocol tokens, not display text.
     */
    private static final DateTimeFormatter HTTP_DATE =
            DateTimeFormatter.ofPattern("EEE, dd MMM yyyy HH:mm:ss 'GMT'", java.util.Locale.ROOT)
                    .withZone(ZoneId.of("GMT"));

    /**
     * The date formats a recipient must ACCEPT, which is not the one it must send.
     *
     * <p>RFC 9110 §5.6.7 requires a recipient to parse all three historical forms, and making the
     * sender strict does not license making the reader strict. Reusing the IMF-fixdate formatter for
     * both turned an unpadded day — {@code Tue, 3 Jun 2008}, which is exactly what <em>this
     * server</em> emitted until the sender was fixed — into an unparseable header, and an
     * unparseable {@code If-Modified-Since} is silently treated as absent: a full {@code 200} where
     * a {@code 304} was due, for any client still echoing a validator it cached earlier.
     */
    private static final DateTimeFormatter HTTP_DATE_LENIENT = new DateTimeFormatterBuilder()
            .parseCaseInsensitive()
            .parseLenient()
            .append(DateTimeFormatter.RFC_1123_DATE_TIME)
            .toFormatter(java.util.Locale.ROOT)
            .withZone(ZoneId.of("GMT"));

    public static String httpDate(Instant instant) {
        return HTTP_DATE.format(instant);
    }

    /**
     * Mark a response whose content depends on <em>who asked</em>, so no shared cache keeps it.
     *
     * <p>Several statuses are heuristically cacheable even with no explicit freshness information —
     * RFC 9110 §15.1 lists {@code 204} and {@code 405} among them — so a per-principal answer at one
     * of those statuses can be stored and replayed to a different client. The container listing and
     * the access and search endpoints already set this; OPTIONS and the {@code Allow} header need it
     * for the same reason, now that both are computed per principal.
     */
    public static void setPrivateNoStore(HttpServletResponse response) {
        response.setHeader("Cache-Control", "private, no-store");
    }

    /**
     * Set the headers a {@code 401} response should carry: the {@code WWW-Authenticate} challenges
     * and a {@code Link} to the storage (LWS OAuth Profile, Authorization Server Discovery, which requires
     * both).
     *
     * <p>Every scheme this storage accepts, not just Bearer: RFC 9110 §11.6.1 lets a 401 carry more
     * than one challenge, and a client that can only do DPoP had no way to discover that this server
     * speaks it. Each challenge is a conforming one — see {@link #challenge} — so a client can find
     * where to get a token from the refusal alone, and what to ask for from the {@code Link}: the
     * storage URI it sends as the token request's {@code resource}. The scheme-specific 401s raised
     * inside {@code AuthenticationFilter} name the single scheme the request actually used; this is
     * the generic one, raised where no scheme was chosen yet.
     *
     * @param request the refused request, whose URL the challenges' {@code resource_metadata} names
     */
    public static void setUnauthorizedHeaders(HttpServletRequest request, HttpServletResponse response,
            LwsConfiguration config) {
        response.setHeader("WWW-Authenticate", challenge("Bearer", config, request, null, null));
        response.addHeader("WWW-Authenticate", challenge("DPoP", config, request, null, null));
        if (!config.samlTrustedIssuers().isEmpty()) {
            response.addHeader("WWW-Authenticate", challenge("SAML2", config, request, null, null));
        }
        addStorageLink(response, config);
    }

    /**
     * One {@code WWW-Authenticate} challenge in the lws10-core shape.
     *
     * <p>A conforming challenge carries {@code resource_metadata} (RFC 9728 section 5.1): the URL of
     * the protected resource metadata <em>of the resource requested</em>, built from the URL the
     * client sent — {@code lws.base-uri} and the raw request path, as every IRI here is — by
     * {@link ProtectedResourceMetadataServlet#metadataUrl}. Not the storage root's metadata: a client
     * checks that the document's {@code resource} is identical to the URL it requested (lws10-core,
     * Discovery Validation by a Client), so one URL for every refusal would be one no client could
     * use. The parameter is left out only when this storage names no authorization server at all,
     * which configuration warns about: there is then no conforming metadata to point to.
     *
     * <p>And {@code realm} (RFC 9110 §11.5), always, first: the LWS OAuth Profile, since
     * w3c/lws-protocol #325 (15 December 2026), requires it of every conforming challenge — "an
     * absolute URI that identifies the protection space to which the requested resource belongs ...
     * An access token for the requested resource is audience-restricted to its realm URI". This
     * server's protection space is the storage, so the realm is the storage URI, the audience of
     * every access token it accepts; it had been sent only for clients of the drafts of 5 October,
     * which named it too, while {@code lws.oauth.legacy-challenge} was on. That switch now governs
     * {@code as_uri} alone, the issuer of the first authorization server, which no current draft
     * names. A DPoP challenge also lists the proof algorithms this server verifies (RFC 9449 §7.1),
     * and a refusal of a presented credential its error.
     *
     * @param request          the refused request, whose URL {@code resource_metadata} describes
     * @param error            an RFC 6750 error code, or {@code null} for a bare challenge
     * @param errorDescription human-readable detail for {@code error}, or {@code null}
     */
    public static String challenge(String scheme, LwsConfiguration config, HttpServletRequest request,
            String error, String errorDescription) {
        List<String> params = new ArrayList<>();
        params.add("realm=\"" + quote(config.storageIri()) + '"');
        String as = config.primaryAuthorizationServer();
        if (as != null) {
            params.add("resource_metadata=\"" + quote(ProtectedResourceMetadataServlet.metadataUrl(
                    config, requestPath(request), request.getQueryString())) + '"');
        }
        // SAML2 never named an authorization server: the assertion is presented here directly.
        if (config.oauthLegacyChallenge() && as != null && !scheme.equalsIgnoreCase("SAML2")) {
            params.add("as_uri=\"" + quote(as) + '"');
        }
        if (scheme.equalsIgnoreCase("DPoP")) {
            params.add("algs=\"" + DPOP_ALGS + '"');
        }
        if (error != null) {
            params.add("error=\"" + quote(error) + '"');
            if (errorDescription != null) {
                params.add("error_description=\"" + quote(errorDescription) + '"');
            }
        }
        return params.isEmpty() ? scheme : scheme + ' ' + String.join(", ", params);
    }

    /**
     * The request path as this server received it — raw, still percent-encoded, without the context
     * path — or {@code /} when it is empty: the same reconstruction the servlets mint IRIs from.
     */
    private static String requestPath(HttpServletRequest request) {
        String uri = request.getRequestURI();
        String ctx = request.getContextPath();
        String p = (ctx != null && !ctx.isEmpty() && uri.startsWith(ctx)) ? uri.substring(ctx.length()) : uri;
        return p.isEmpty() ? "/" : p;
    }

    /** Escape a value for an RFC 9110 quoted-string: backslash and double quote, nothing else. */
    private static String quote(String value) {
        return value.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    /**
     * Add the link from a Storage Resource to its storage: {@code rel="https://www.w3.org/ns/lws#storage"}
     * with the canonical storage URI as target. lws10-core requires it on every {@code GET} and
     * {@code HEAD} response for a Storage Resource, and on a {@code 401}.
     */
    public static void addStorageLink(HttpServletResponse response, LwsConfiguration config) {
        response.addHeader("Link", "<" + config.storageIri() + ">; rel=\"" + REL_STORAGE + "\"");
    }

    /** Content type for structured error responses (RFC 9457). */
    public static final String PROBLEM_JSON = "application/problem+json";

    /** Render an RFC 9457 problem-details object for an error status. */
    public static byte[] problemJson(int status, String detail) {
        return problemJson(status, null, detail);
    }

    /**
     * Render an RFC 9457 problem-details object with a title of its own, or with the status's
     * reason phrase when {@code title} is {@code null}.
     */
    public static byte[] problemJson(int status, String title, String detail) {
        return jakarta.json.Json.createObjectBuilder()
                .add("type", "about:blank")
                .add("title", title == null ? reasonPhrase(status) : title)
                .add("status", status)
                .add("detail", detail == null ? "" : detail)
                .build().toString().getBytes(StandardCharsets.UTF_8);
    }

    /** Refuse a request with a problem document, unless an answer is already on its way. */
    public static void sendProblem(HttpServletResponse resp, int status, String title, String detail)
            throws IOException {
        refuse(resp, status, PROBLEM_JSON + ";charset=utf-8", problemJson(status, title, detail));
    }

    /**
     * Refuse a request, unless an answer is already on its way.
     *
     * <p>The length of {@code body} is deliberately not declared here. Most refusals are decided before
     * the request's own body is read, and what is left of that decides what becomes of the connection:
     * either it is read, or the connection has to be closed, which RFC 9112 section 9.6 has the server
     * say in this very response. Jetty sees to both when the request is complete — and it fills in the
     * {@code Content-Length} then — but only if the headers have not been sent by that time. A servlet
     * that declares a length and writes that much sends them at once. The connection was then closed
     * without a word, and the client's next request on it was lost.
     */
    public static void refuse(HttpServletResponse resp, int status, String contentType, byte[] body)
            throws IOException {
        if (resp.isCommitted()) {
            return;
        }
        resp.setStatus(status);
        resp.setContentType(contentType);
        resp.getOutputStream().write(body);
    }

    private static String reasonPhrase(int status) {
        return switch (status) {
            case 400 -> "Bad Request";
            case 401 -> "Unauthorized";
            case 403 -> "Forbidden";
            case 404 -> "Not Found";
            case 405 -> "Method Not Allowed";
            case 406 -> "Not Acceptable";
            case 409 -> "Conflict";
            case 410 -> "Gone";
            case 412 -> "Precondition Failed";
            case 413 -> "Content Too Large";
            case 415 -> "Unsupported Media Type";
            case 416 -> "Range Not Satisfiable";
            case 422 -> "Unprocessable Content";
            case 428 -> "Precondition Required";
            case 429 -> "Too Many Requests";
            case 500 -> "Internal Server Error";
            case 507 -> "Insufficient Storage";
            default -> "Error";
        };
    }

    /**
     * Read the whole request body, refusing anything larger than {@code maxBytes} with {@code 413}.
     *
     * <p>An unbounded {@code readAllBytes()} here is reachable before any authorization decision:
     * the body is materialised so it can be parsed, and only then does the service layer decide
     * whether the caller may write at all. A few concurrent multi-gigabyte requests therefore
     * exhaust the heap regardless of quota or ACLs, and a body over 2 GiB throws
     * {@link OutOfMemoryError}, which is an {@code Error} and escapes the servlet's
     * {@code catch (RuntimeException)}.
     *
     * @param maxBytes the limit, or {@code <= 0} for unlimited
     */
    public static byte[] readBody(HttpServletRequest request, long maxBytes) throws IOException {
        if (maxBytes <= 0) {
            try (var in = request.getInputStream()) {
                return in.readAllBytes();
            }
        }
        // Refuse on the declared length first, so an honest oversized request costs nothing.
        long declared = request.getContentLengthLong();
        if (declared > maxBytes) {
            throw tooLarge(maxBytes);
        }
        try (var in = request.getInputStream()) {
            // One byte past the limit distinguishes "exactly at the limit" from "over it" for a
            // chunked body, whose length is not known in advance.
            byte[] body = in.readNBytes((int) Math.min(maxBytes + 1, Integer.MAX_VALUE));
            if (body.length > maxBytes) {
                throw tooLarge(maxBytes);
            }
            return body;
        }
    }

    private static LwsException tooLarge(long maxBytes) {
        return new LwsException(413, "Request body exceeds the maximum of " + maxBytes
                + " bytes (lws.max-request-bytes)");
    }

    /**
     * Determine what the client asked to create from any {@code Link: rel="type"} headers,
     * recognising both LDP and LWS interaction-model IRIs.
     */
    public static TypeHint parseTypeHint(HttpServletRequest request) {
        for (String header : headers(request, "Link")) {
            Matcher m = LINK_PATTERN.matcher(header);
            while (m.find()) {
                String uri = m.group(1);
                String rel = m.group(2).trim();
                if (!rel.equalsIgnoreCase("type")) {
                    continue;
                }
                if (uri.equals(LDP.CONTAINER) || uri.equals(LDP.BASIC_CONTAINER) || uri.equals(LWS.Container.getURI())) {
                    return TypeHint.CONTAINER;
                }
                if (uri.equals(LDP.NON_RDF_SOURCE)) {
                    return TypeHint.NON_RDF_SOURCE;
                }
                if (uri.equals(LDP.RDF_SOURCE)) {
                    return TypeHint.RDF_SOURCE;
                }
            }
        }
        return TypeHint.AUTO;
    }

    /**
     * Media types a browser will execute in the origin that served them. Content stored by one
     * agent is read back by another, so serving these inline makes any writable storage a stored
     * cross-site-scripting vector against every other user of the same origin — including the
     * session-authenticated management console at {@code /app/}.
     */
    private static final Set<String> ACTIVE_CONTENT_TYPES = Set.of(
            "text/html", "application/xhtml+xml", "image/svg+xml", "application/xml", "text/xml",
            "application/xslt+xml", "text/xsl");

    /**
     * Harden a non-RDF (client-supplied) representation against being executed by a browser.
     *
     * <p>The stored media type is echoed back verbatim, so the defence is layered rather than a
     * rewrite: {@code nosniff} stops a browser inferring an executable type from the bytes, a
     * restrictive sandbox CSP neuters scripts and same-origin access if it renders anyway, and
     * anything in {@link #ACTIVE_CONTENT_TYPES} is additionally forced to download rather than
     * render. The media type itself is preserved so clients that fetch the bytes still see it.
     */
    public static void setContentSecurityHeaders(HttpServletResponse response, LwsResource meta) {
        response.setHeader("X-Content-Type-Options", "nosniff");
        response.setHeader("Content-Security-Policy", "sandbox; default-src 'none'");
        String type = meta.contentType() == null ? "" : stripParameters(meta.contentType());
        if (ACTIVE_CONTENT_TYPES.contains(type)) {
            response.setHeader("Content-Disposition",
                    "attachment; filename=\"" + safeFilename(meta.iri()) + "\"");
        }
    }

    /** A quoted-string-safe filename derived from the resource IRI's last path segment. */
    private static String safeFilename(String iri) {
        String name = Iris.lastSegment(iri);
        if (name == null || name.isBlank()) {
            return "download";
        }
        StringBuilder sb = new StringBuilder(name.length());
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            // Header-safe subset: no quotes, backslashes or control characters to break out of the
            // quoted string, and no non-ASCII (which would need RFC 5987 encoding).
            sb.append(c >= 0x20 && c < 0x7f && c != '"' && c != '\\' ? c : '_');
        }
        return sb.toString();
    }

    private static String stripParameters(String mediaType) {
        int semi = mediaType.indexOf(';');
        return (semi < 0 ? mediaType : mediaType.substring(0, semi)).trim().toLowerCase(java.util.Locale.ROOT);
    }

    /**
     * Declare that the response varies by {@code fieldName}, without dropping a field another filter
     * has already declared.
     *
     * <p>{@code setHeader("Vary", "Accept")} <em>replaces</em>. Once the CORS filter began adding
     * {@code Vary: Origin} ahead of the servlets, every content-negotiated response then overwrote it
     * — so the responses that vary by both said they varied only by {@code Accept}, and a shared
     * cache could serve one origin's {@code Access-Control-Allow-Origin} to a request from another.
     * A repeated field name is skipped rather than appended, so a path that declares the same field
     * twice does not emit it twice.
     */
    public static void vary(HttpServletResponse response, String fieldName) {
        for (String existing : response.getHeaders("Vary")) {
            for (String token : existing.split(",")) {
                if (token.trim().equalsIgnoreCase(fieldName)) {
                    return;
                }
            }
        }
        response.addHeader("Vary", fieldName);
    }

    /** Set ETag, Last-Modified and the LWS/LDP Link headers common to all resource responses. */
    public static void setResourceHeaders(HttpServletResponse response, LwsResource meta, LwsConfiguration config) {
        if (meta.etag() != null) {
            response.setHeader("ETag", meta.quotedEtag());
        }
        if (meta.modified() != null) {
            response.setHeader("Last-Modified", httpDate(meta.modified()));
        }
        addStorageLink(response, config);
        // Metadata discovery (lws10-core): the parent container (rel="up", non-root only) and the
        // resource's linkset (metadata) resource.
        if (meta.parentIri() != null) {
            response.addHeader("Link", "<" + meta.parentIri() + ">; rel=\"up\"");
        }
        response.addHeader("Link",
                "<" + Iris.linkset(meta.iri()) + ">; rel=\"linkset\"; type=\"application/linkset+json\"");
        // The auxiliary description resource, a read-only link of every linkset since the core draft
        // of 14 December 2026 (w3c/lws-protocol#323): the RDF a client attaches to the resource.
        response.addHeader("Link",
                "<" + Iris.description(meta.iri()) + ">; rel=\"describedby\"; type=\"text/turtle\"");
        addTypeLinks(response, meta.type());
    }

    public static void addTypeLinks(HttpServletResponse response, ResourceType type) {
        response.addHeader("Link", "<" + LDP.RESOURCE + ">; rel=\"type\"");
        switch (type) {
            case CONTAINER -> {
                response.addHeader("Link", "<" + LDP.BASIC_CONTAINER + ">; rel=\"type\"");
                response.addHeader("Link", "<" + LWS.Container.getURI() + ">; rel=\"type\"");
            }
            case RDF_SOURCE -> {
                response.addHeader("Link", "<" + LDP.RDF_SOURCE + ">; rel=\"type\"");
                response.addHeader("Link", "<" + LWS.DataResource.getURI() + ">; rel=\"type\"");
            }
            case NON_RDF_SOURCE -> {
                response.addHeader("Link", "<" + LDP.NON_RDF_SOURCE + ">; rel=\"type\"");
                response.addHeader("Link", "<" + LWS.DataResource.getURI() + ">; rel=\"type\"");
            }
        }
    }

    /** True if an {@code If-None-Match} header matches the resource's etag (so GET => 304). */
    public static boolean ifNoneMatchMatches(HttpServletRequest request, LwsResource meta) {
        return ifNoneMatchMatches(request, meta.etag());
    }

    /**
     * True if the request's {@code If-None-Match} names {@code etag}, so a {@code GET} answers
     * {@code 304}.
     *
     * <p>The two conditional headers share {@link IfMatch}'s entity-tag list syntax but <em>not</em>
     * its meaning when absent: no {@code If-Match} means "no precondition, proceed", while no
     * {@code If-None-Match} means "not a revalidation, send the body". {@link IfMatch#matches}
     * answers the first, so every caller has to test presence itself — which is why this exists, and
     * why the storage-description servlet used to hand-roll a substring test
     * ({@code inm.contains(etag)}) that matched a tag merely appearing inside a longer one.
     *
     * <p>The comparison is exact, not {@link IfMatch#namesState}: a client revalidating the Turtle
     * representation must not be told {@code 304} for the JSON-LD one (finding M21).
     */
    public static boolean ifNoneMatchMatches(HttpServletRequest request, String etag) {
        IfMatch tags = IfMatch.of(request.getHeader("If-None-Match"));
        return tags.isPresent() && etag != null && tags.matches(etag);
    }

    /** True if an {@code If-Modified-Since} precondition shows the resource is unchanged (so GET => 304). */
    public static boolean ifModifiedSinceNotModified(HttpServletRequest request, LwsResource meta) {
        return notModifiedSince(request, meta.modified());
    }

    /**
     * Evaluate an {@code If-Modified-Since} conditional against a last-modified instant. Returns
     * {@code true} (=> 304) when the entity has not changed since the supplied HTTP date.
     * {@code If-None-Match} takes precedence per RFC 9110, so this yields {@code false} when an
     * {@code If-None-Match} header is present.
     */
    public static boolean notModifiedSince(HttpServletRequest request, Instant modified) {
        if (modified == null || request.getHeader("If-None-Match") != null) {
            return false;
        }
        String header = request.getHeader("If-Modified-Since");
        if (header == null) {
            return false;
        }
        try {
            Instant since = ZonedDateTime.parse(header.trim(), HTTP_DATE_LENIENT).toInstant();
            return !modified.truncatedTo(ChronoUnit.SECONDS).isAfter(since);
        } catch (DateTimeParseException e) {
            return false;
        }
    }

    /**
     * RFC 9110 &sect;13.2.2 steps 1 and 2 for a request about an existing resource: true (=> 412)
     * when an {@code If-Match} names none of its states, or, with no {@code If-Match}, when an
     * {@code If-Unmodified-Since} date is earlier than its last modification. "Servers SHOULD support
     * conditional requests as defined in [RFC9110] ... including ... date-based validators"
     * (lws10-core); {@code If-Unmodified-Since} was never consulted, so a client guarding a read or a
     * write with a date was ignored (Touchstone conditional-get-if-unmodified-since-412).
     *
     * <p>Steps 3 and 4 ({@code If-None-Match}, {@code If-Modified-Since}) stay with the callers,
     * since their outcome is a 304 for a read and a 412 for a write.
     */
    public static boolean preconditionFailed(HttpServletRequest request, LwsResource meta) {
        IfMatch ifMatch = IfMatch.of(request.getHeader("If-Match"));
        if (ifMatch.isPresent()) {
            return !ifMatch.satisfiedBy(meta);
        }
        return modifiedSince(request, meta.modified());
    }

    /**
     * True when the request carries an {@code If-Unmodified-Since} and the entity changed after it
     * (RFC 9110 &sect;13.1.4). The condition is ignored, as RFC 9110 requires, alongside an
     * {@code If-Match}, when the date does not parse, and when the entity has no modification time.
     * Compared at the one-second resolution of an HTTP date, as {@link #notModifiedSince} is.
     */
    public static boolean modifiedSince(HttpServletRequest request, Instant modified) {
        String header = request.getHeader("If-Unmodified-Since");
        if (modified == null || header == null || request.getHeader("If-Match") != null) {
            return false;
        }
        try {
            Instant since = ZonedDateTime.parse(header.trim(), HTTP_DATE_LENIENT).toInstant();
            return modified.truncatedTo(ChronoUnit.SECONDS).isAfter(since);
        } catch (DateTimeParseException e) {
            return false;
        }
    }

    /**
     * The request's {@code If-Match} precondition, to be carried into the write transaction that
     * honours it. The comparison itself lives in {@link IfMatch} so that the early check here and
     * the authoritative compare-and-swap inside the transaction cannot disagree about which tags
     * match (findings H23, M18).
     */
    public static IfMatch ifMatch(HttpServletRequest request) {
        return IfMatch.of(request.getHeader("If-Match"));
    }

    /**
     * The request's {@code If-None-Match} precondition <em>as a write precondition</em>, carried into
     * the transaction that honours it (finding L28). For the read-side meaning, which is the
     * opposite when the header is absent, see {@link #ifNoneMatchMatches}.
     */
    public static IfNoneMatch ifNoneMatch(HttpServletRequest request) {
        return IfNoneMatch.of(request.getHeader("If-None-Match"));
    }

    /**
     * Parse a single HTTP {@code Range} request against a known entity length (RFC 7233).
     *
     * @return {@code {start,end}} (inclusive) for a satisfiable single byte range; {@code {-1}} when
     *         the range is a byte range but unsatisfiable (the caller responds 416); or {@code null}
     *         when there is no usable single byte range (the caller serves the full entity, 200).
     */
    public static long[] parseByteRange(String header, long size) {
        if (header == null) {
            return null;
        }
        String h = header.trim();
        if (!h.startsWith("bytes=")) {
            return null;
        }
        String spec = h.substring("bytes=".length()).trim();
        if (spec.isEmpty() || spec.contains(",")) {
            return null; // multiple ranges unsupported: serve the full entity
        }
        int dash = spec.indexOf('-');
        if (dash < 0) {
            return null;
        }
        String startStr = spec.substring(0, dash).trim();
        String endStr = spec.substring(dash + 1).trim();
        try {
            long start;
            long end;
            if (startStr.isEmpty()) {
                if (endStr.isEmpty()) {
                    return null;
                }
                long suffix = Long.parseLong(endStr);
                if (suffix <= 0) {
                    return new long[] {-1};
                }
                start = Math.max(0, size - suffix);
                end = size - 1;
            } else {
                start = Long.parseLong(startStr);
                end = endStr.isEmpty() ? size - 1 : Math.min(Long.parseLong(endStr), size - 1);
            }
            if (start < 0 || start >= size || start > end) {
                return new long[] {-1};
            }
            return new long[] {start, end};
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static List<String> headers(HttpServletRequest request, String name) {
        List<String> out = new ArrayList<>();
        var e = request.getHeaders(name);
        while (e != null && e.hasMoreElements()) {
            out.add(e.nextElement());
        }
        return out;
    }
}
