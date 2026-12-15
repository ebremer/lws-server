package com.ebremer.lws.server.core;

import jakarta.json.JsonObject;
import jakarta.json.JsonValue;

/**
 * One web link (RFC 8288 section 2): a link context, a relation type, a link target and target
 * attributes. The shape both of a {@code Link} header field's links and of one target in an RFC 9264
 * {@code application/linkset+json} document, which is what lets a linkset be read and written through
 * its resource's {@code Link} headers (lws10-core, Metadata).
 *
 * @param anchor     the link context as an absolute IRI, or {@code null} for the resource the link is
 *                   about (the primary resource of a linkset; the request's target for a header)
 * @param rel        one relation type: a registered name, lower-cased, or an absolute URI
 * @param href       the link target, as an absolute IRI once resolved
 * @param attributes the target attributes in their RFC 9264 section 4.2.4 JSON form ({@code title} a
 *                   string, {@code hreflang} an array of strings, {@code title*} an array of
 *                   {@code {"value", "language"}} objects, an extension attribute an array), never null
 *
 * @author Erich Bremer
 */
public record WebLink(String anchor, String rel, String href, JsonObject attributes) {

    public WebLink {
        attributes = attributes == null ? JsonValue.EMPTY_JSON_OBJECT : attributes;
    }

    /** A link from the resource itself, with no target attributes. */
    public static WebLink of(String rel, String href) {
        return new WebLink(null, rel, href, null);
    }
}
