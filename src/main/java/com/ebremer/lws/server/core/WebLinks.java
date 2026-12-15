package com.ebremer.lws.server.core;

import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import jakarta.json.Json;
import jakarta.json.JsonArrayBuilder;
import jakarta.json.JsonObject;
import jakarta.json.JsonObjectBuilder;
import jakarta.json.JsonString;
import jakarta.json.JsonValue;

/**
 * The two directions between RFC 8288 {@code Link} header fields and the links of an RFC 9264
 * linkset: {@link #parse} reads a request's {@code Link} fields into {@link WebLink}s, anchors and
 * target attributes included, and {@link #format} writes one link as a field value for a response.
 *
 * <p>lws10-core (Metadata, since the Working Draft of 14 December 2026) makes a resource's
 * {@code Link} headers the second face of its linkset: "All responses MUST include all the links
 * described in the associated linkset resource, as HTTP {@code Link} headers", and a client may write
 * its linkset through them ({@code Prefer: set-linkset}). Both faces therefore carry the same links,
 * with the same anchors and attributes. The regular expression this replaces saw only
 * {@code <target>; rel=...} and dropped everything else, so a link anchored elsewhere was recorded as
 * one of the resource's own.
 *
 * <p><b>What goes out is checked here, and refused rather than repaired.</b> Everything a client
 * stores in a linkset is now sent back in response headers, to every reader of the resource, so a
 * value that could end a header field or open a new one is response splitting. {@link #format}
 * therefore emits only targets and anchors that are URIs, relation types this class accepts,
 * attribute names that are tokens, and values free of control characters, and returns {@code null}
 * for a link that does not qualify; the write path refuses such links with {@link #problemWithTarget}
 * before they are ever stored.
 *
 * @author Erich Bremer
 */
public final class WebLinks {

    private WebLinks() {
    }

    /** RFC 8288 reg-rel-type, compared case-insensitively (section 2.1.1). */
    private static final Pattern REGISTERED_RELATION = Pattern.compile("[A-Za-z][A-Za-z0-9.\\-]*");

    /** RFC 9110 token, optionally followed by {@code *} (an RFC 8187 extended parameter). */
    private static final Pattern ATTRIBUTE_NAME = Pattern.compile("[!#$%&'+\\-.^_`|~0-9A-Za-z]+\\*?");

    /** A language tag, loosely: what RFC 8187 puts between the two quotes. */
    private static final Pattern LANGUAGE = Pattern.compile("[A-Za-z0-9\\-]{0,64}");

    /**
     * Link parameters that are not target attributes (RFC 9264 section 4.2.4): they define the link
     * itself, so a target attribute with one of these names would, sent as a header, re-anchor or
     * re-type the link it belongs to.
     */
    private static final Set<String> NOT_ATTRIBUTES = Set.of("href", "rel", "rev", "anchor");

    /** Target attributes RFC 8288 section 3.4.1 allows at most once; later occurrences are ignored. */
    private static final Set<String> SINGLE = Set.of("title", "title*", "type", "media");

    /** Overhead counted per header line ({@code "Link: "} and the line break) by {@link #headerCost}. */
    public static final int LINE_OVERHEAD = 8;

    // ----- validation -----

    /**
     * Whether {@code rel} is a relation type this server stores and sends: an RFC 8288
     * reg-rel-type, or an absolute URI of visible ASCII (ext-rel-type). Nothing else can be sent in
     * {@code rel="..."} without changing what it says.
     */
    public static boolean isRelationType(String rel) {
        if (rel == null || rel.isEmpty()) {
            return false;
        }
        if (REGISTERED_RELATION.matcher(rel).matches()) {
            return true;
        }
        if (!isVisibleAscii(rel) || rel.indexOf('"') >= 0 || rel.indexOf('\\') >= 0) {
            return false;
        }
        try {
            return new URI(rel).isAbsolute();
        } catch (URISyntaxException e) {
            return false;
        }
    }

    /**
     * Why {@code value} is not an RFC 9264 array of link target objects this server can store and
     * send as {@code Link} headers, or {@code null} if it is one: each target an object with a string
     * {@code href} that is a URI reference, and target attributes whose names are tokens (not
     * {@code rel}, {@code anchor}, {@code rev} or {@code href}) and whose values are strings, or
     * arrays of strings and {@code {"value", "language"}} objects, none with a control character
     * (RFC 9264 section 4.2.4).
     */
    public static String problemWithTarget(JsonValue value) {
        if (value.getValueType() != JsonValue.ValueType.ARRAY) {
            return "a relation's value must be an array of link target objects (RFC 9264 section 4.2.2)";
        }
        for (JsonValue target : value.asJsonArray()) {
            if (target.getValueType() != JsonValue.ValueType.OBJECT) {
                return "each link target must be an object (RFC 9264 section 4.2.3)";
            }
            JsonValue href = target.asJsonObject().get("href");
            if (!(href instanceof JsonString h) || !isUriReference(h.getString())) {
                return "each link target needs an href that is a URI reference (RFC 9264 section 4.2.3)";
            }
            for (Map.Entry<String, JsonValue> attribute : target.asJsonObject().entrySet()) {
                if (attribute.getKey().equals("href")) {
                    continue;
                }
                String problem = problemWithAttribute(attribute.getKey(), attribute.getValue());
                if (problem != null) {
                    return problem;
                }
            }
        }
        return null;
    }

    private static String problemWithAttribute(String name, JsonValue value) {
        if (!ATTRIBUTE_NAME.matcher(name).matches()
                || NOT_ATTRIBUTES.contains(name.toLowerCase(Locale.ROOT).replace("*", ""))) {
            return "target attribute " + quoteForMessage(name) + " is not one a link can carry";
        }
        if (value instanceof JsonString s) {
            return hasControl(s.getString()) ? "target attribute " + name + " has a control character" : null;
        }
        if (value.getValueType() != JsonValue.ValueType.ARRAY) {
            return "target attribute " + name + " must be a string or an array (RFC 9264 section 4.2.4)";
        }
        for (JsonValue v : value.asJsonArray()) {
            if (v instanceof JsonString s) {
                if (hasControl(s.getString())) {
                    return "target attribute " + name + " has a control character";
                }
            } else if (v.getValueType() == JsonValue.ValueType.OBJECT
                    && v.asJsonObject().get("value") instanceof JsonString s) {
                JsonValue language = v.asJsonObject().get("language");
                if (hasControl(s.getString()) || (language != null && !(language instanceof JsonString l
                        && LANGUAGE.matcher(l.getString()).matches()))) {
                    return "target attribute " + name + " has a malformed value or language";
                }
            } else {
                return "target attribute " + name + " must hold strings or {\"value\", \"language\"} objects";
            }
        }
        return null;
    }

    /** Whether {@code s} is a URI reference (RFC 3986): what an href or an anchor must be. */
    public static boolean isUriReference(String s) {
        if (s == null || hasControl(s)) {
            return false;
        }
        try {
            new URI(s);
            return true;
        } catch (URISyntaxException e) {
            return false;
        }
    }

    // ----- response: one link as a Link field value -----

    /**
     * {@code link} as a {@code Link} header field value, its target and any anchor in ASCII form, or
     * {@code null} if it cannot be sent as one without changing what it says (see the class comment).
     * The {@code anchor} parameter is left out when the link's context is {@code contextIri}, which
     * RFC 8288 section 3.2 makes the default, as lws10-core allows.
     */
    public static String format(WebLink link, String contextIri) {
        String href = asciiUri(link.href());
        if (href == null || !isRelationType(link.rel())) {
            return null;
        }
        StringBuilder sb = new StringBuilder(href.length() + link.rel().length() + 16)
                .append('<').append(href).append(">; rel=\"").append(link.rel()).append('"');
        if (link.anchor() != null && !link.anchor().equals(contextIri)) {
            String anchor = asciiUri(link.anchor());
            if (anchor == null) {
                return null;
            }
            sb.append("; anchor=\"").append(anchor).append('"');
        }
        for (Map.Entry<String, JsonValue> attribute : link.attributes().entrySet()) {
            appendAttribute(sb, attribute.getKey(), attribute.getValue());
        }
        return sb.toString();
    }

    /** What one header line costs against a budget: its value and {@link #LINE_OVERHEAD}. */
    public static int headerCost(String fieldValue) {
        return fieldValue.length() + LINE_OVERHEAD;
    }

    private static void appendAttribute(StringBuilder sb, String name, JsonValue value) {
        if (!ATTRIBUTE_NAME.matcher(name).matches()
                || NOT_ATTRIBUTES.contains(name.toLowerCase(Locale.ROOT).replace("*", ""))) {
            return;
        }
        boolean star = name.endsWith("*");
        String base = star ? name.substring(0, name.length() - 1) : name;
        if (value instanceof JsonString s) {
            appendValue(sb, base, star, s.getString(), null);
        } else if (value.getValueType() == JsonValue.ValueType.ARRAY) {
            for (JsonValue v : value.asJsonArray()) {
                if (v instanceof JsonString s) {
                    appendValue(sb, base, star, s.getString(), null);
                } else if (v.getValueType() == JsonValue.ValueType.OBJECT
                        && v.asJsonObject().get("value") instanceof JsonString s) {
                    String language = v.asJsonObject().get("language") instanceof JsonString l
                            ? l.getString() : null;
                    appendValue(sb, base, true, s.getString(), language);
                }
            }
        }
    }

    /**
     * One parameter: {@code name="value"} for visible ASCII, else the RFC 8187 form
     * {@code name*=UTF-8'language'percent-encoded} that RFC 8288 section 3 allows for {@code title}
     * and extension attributes. {@code hreflang}, {@code type} and {@code media} have no such form,
     * so a value of theirs that needs one is left out, as is any value with a control character.
     */
    private static void appendValue(StringBuilder sb, String base, boolean extended, String value,
            String language) {
        if (hasControl(value) || (language != null && !LANGUAGE.matcher(language).matches())) {
            return;
        }
        if (!extended && isPrintableAscii(value)) {
            sb.append("; ").append(base).append("=\"")
                    .append(value.replace("\\", "\\\\").replace("\"", "\\\"")).append('"');
            return;
        }
        String lower = base.toLowerCase(Locale.ROOT);
        if (lower.equals("hreflang") || lower.equals("type") || lower.equals("media")) {
            return;
        }
        sb.append("; ").append(base).append("*=UTF-8'").append(language == null ? "" : language).append('\'')
                .append(percentEncode(value));
    }

    /** RFC 8187 section 3.2.1 attr-char; everything else is percent-encoded as UTF-8. */
    private static String percentEncode(String value) {
        StringBuilder out = new StringBuilder();
        for (byte b : value.getBytes(StandardCharsets.UTF_8)) {
            int c = b & 0xff;
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                    || "!#$&+-.^_`|~".indexOf(c) >= 0) {
                out.append((char) c);
            } else {
                out.append('%').append(Character.toUpperCase(Character.forDigit(c >> 4, 16)))
                        .append(Character.toUpperCase(Character.forDigit(c & 0xf, 16)));
            }
        }
        return out.toString();
    }

    /** {@code iri} as an ASCII URI that can stand between {@code <} and {@code >}, or {@code null}. */
    private static String asciiUri(String iri) {
        if (iri == null || hasControl(iri)) {
            return null;
        }
        try {
            String ascii = new URI(iri).toASCIIString();
            return isVisibleAscii(ascii) && ascii.indexOf('>') < 0 && ascii.indexOf('"') < 0 ? ascii : null;
        } catch (URISyntaxException e) {
            return null;
        }
    }

    // ----- request: Link fields to links -----

    /**
     * The links in a request's {@code Link} header fields (RFC 8288 Appendix B.2 and B.3), with
     * relative targets and anchors resolved against {@code baseIri}, the request's target. One link
     * per relation type of a {@code rel}; registered relation types lower-cased; a link without
     * {@code rel} dropped; {@code title}, {@code title*}, {@code type} and {@code media} taken from
     * their first occurrence, as section 3.4.1 says.
     *
     * @param strict refuse a malformed field with an {@link IllegalArgumentException}; otherwise
     *               the malformed link-value is skipped and the rest read
     */
    public static List<WebLink> parse(Iterable<String> fieldValues, String baseIri, boolean strict) {
        List<WebLink> out = new ArrayList<>();
        URI base = URI.create(baseIri);
        for (String field : fieldValues) {
            if (field == null) {
                continue;
            }
            Cursor c = new Cursor(field);
            while (true) {
                c.skipSeparators();
                if (c.atEnd()) {
                    break;
                }
                int start = c.pos;
                try {
                    linkValue(c, base, out);
                } catch (IllegalArgumentException e) {
                    if (strict) {
                        throw new IllegalArgumentException("Malformed Link header: " + e.getMessage(), e);
                    }
                    c.pos = start;
                    c.skipLinkValue();
                }
            }
        }
        return out;
    }

    private record Parameter(String name, String value, String language) {
    }

    private static void linkValue(Cursor c, URI base, List<WebLink> out) {
        if (c.peek() != '<') {
            throw new IllegalArgumentException("a link-value starts with <");
        }
        int close = c.s.indexOf('>', c.pos + 1);
        if (close < 0) {
            throw new IllegalArgumentException("no > after the target");
        }
        String target = c.s.substring(c.pos + 1, close);
        c.pos = close + 1;
        List<Parameter> params = new ArrayList<>();
        while (true) {
            c.skipWhitespace();
            if (c.atEnd() || c.peek() == ',') {
                break;
            }
            if (c.peek() != ';') {
                throw new IllegalArgumentException("expected ; or , after a link-value");
            }
            c.pos++;
            c.skipWhitespace();
            String name = c.token().toLowerCase(Locale.ROOT);
            if (name.isEmpty()) {
                throw new IllegalArgumentException("a link-param has no name");
            }
            c.skipWhitespace();
            String value = "";
            if (!c.atEnd() && c.peek() == '=') {
                c.pos++;
                c.skipWhitespace();
                value = !c.atEnd() && c.peek() == '"' ? c.quoted() : c.token();
            }
            if (name.endsWith("*")) {
                params.add(extended(name, value));
            } else {
                params.add(new Parameter(name, value, null));
            }
        }
        String rel = null;
        String anchor = null;
        for (Parameter p : params) {
            if (p.name().equals("rel") && rel == null) {
                rel = p.value();
            } else if (p.name().equals("anchor") && anchor == null) {
                anchor = p.value();
            }
        }
        if (rel == null || rel.isBlank()) {
            return; // a link without a relation type is no link (RFC 8288 section 3.3)
        }
        String href = resolve(base, target);
        String context = anchor == null ? null : resolve(base, anchor);
        JsonObject attributes = attributes(params);
        for (String type : rel.trim().split("[ \\t]+")) {
            String relation = type.contains(":") ? type : type.toLowerCase(Locale.ROOT);
            out.add(new WebLink(context, relation, href, attributes));
        }
    }

    /** The target attributes of a link-value's parameters, in their RFC 9264 section 4.2.4 form. */
    private static JsonObject attributes(List<Parameter> params) {
        Map<String, JsonArrayBuilder> arrays = new LinkedHashMap<>();
        Map<String, JsonValue> singles = new LinkedHashMap<>();
        for (Parameter p : params) {
            if (NOT_ATTRIBUTES.contains(p.name().replace("*", ""))) {
                continue;
            }
            JsonValue value = p.name().endsWith("*")
                    ? (p.language() == null || p.language().isEmpty()
                            ? Json.createObjectBuilder().add("value", p.value()).build()
                            : Json.createObjectBuilder().add("value", p.value()).add("language", p.language()).build())
                    : Json.createValue(p.value());
            if (SINGLE.contains(p.name())) {
                if (p.name().equals("title*")) {
                    singles.putIfAbsent(p.name(), Json.createArrayBuilder().add(value).build());
                } else {
                    singles.putIfAbsent(p.name(), value);
                }
            } else {
                arrays.computeIfAbsent(p.name(), k -> Json.createArrayBuilder()).add(value);
            }
        }
        JsonObjectBuilder out = Json.createObjectBuilder();
        singles.forEach(out::add);
        arrays.forEach((name, values) -> out.add(name, values));
        return out.build();
    }

    /** An RFC 8187 ext-value: {@code charset'language'percent-encoded}. */
    private static Parameter extended(String name, String raw) {
        int first = raw.indexOf('\'');
        int second = first < 0 ? -1 : raw.indexOf('\'', first + 1);
        if (second < 0) {
            throw new IllegalArgumentException(name + " is not an RFC 8187 ext-value");
        }
        Charset charset;
        String charsetName = raw.substring(0, first);
        if (charsetName.equalsIgnoreCase("UTF-8")) {
            charset = StandardCharsets.UTF_8;
        } else if (charsetName.equalsIgnoreCase("ISO-8859-1")) {
            charset = StandardCharsets.ISO_8859_1;
        } else {
            throw new IllegalArgumentException(name + " names an unsupported charset");
        }
        String language = raw.substring(first + 1, second);
        if (!LANGUAGE.matcher(language).matches()) {
            throw new IllegalArgumentException(name + " has a malformed language");
        }
        String encoded = raw.substring(second + 1);
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        for (int i = 0; i < encoded.length(); i++) {
            char ch = encoded.charAt(i);
            if (ch == '%') {
                if (i + 2 >= encoded.length()) {
                    throw new IllegalArgumentException(name + " has a truncated percent-encoding");
                }
                int hi = Character.digit(encoded.charAt(i + 1), 16);
                int lo = Character.digit(encoded.charAt(i + 2), 16);
                if (hi < 0 || lo < 0) {
                    throw new IllegalArgumentException(name + " has a malformed percent-encoding");
                }
                bytes.write(hi << 4 | lo);
                i += 2;
            } else if (ch < 0x80) {
                bytes.write(ch);
            } else {
                throw new IllegalArgumentException(name + " has a character that must be percent-encoded");
            }
        }
        String value = bytes.toString(charset);
        if (hasControl(value)) {
            throw new IllegalArgumentException(name + " has a control character");
        }
        return new Parameter(name, value, language);
    }

    private static String resolve(URI base, String reference) {
        if (hasControl(reference)) {
            throw new IllegalArgumentException("a target or anchor has a control character");
        }
        try {
            return resolve(base, new URI(reference));
        } catch (URISyntaxException | IllegalArgumentException e) {
            throw new IllegalArgumentException("not a URI reference: " + quoteForMessage(reference));
        }
    }

    /**
     * RFC 3986 section 5.2 resolution of {@code reference} against {@code base}, normalized. The
     * empty reference is the base itself (less its fragment), which {@link URI#resolve} gets wrong:
     * it drops the base's last path segment.
     */
    public static String resolve(URI base, URI reference) {
        if (reference.toString().isEmpty()) {
            String b = base.normalize().toString();
            int hash = b.indexOf('#');
            return hash < 0 ? b : b.substring(0, hash);
        }
        return (reference.isAbsolute() ? reference : base.resolve(reference)).normalize().toString();
    }

    /**
     * {@code iri} in the normal form RFC 3986 sections 6.2.2 and 6.2.3 compare by: scheme and host
     * lower-cased, a scheme's default port dropped, an empty path {@code /} under an authority,
     * dot-segments removed, percent-encodings of unreserved characters decoded and the rest
     * upper-cased. Two IRIs a client could use for the same resource therefore compare equal — so a
     * link "anchored elsewhere" at {@code HTTPS://Host:443/c/doc} cannot pass for another anchor while
     * every consumer reads it as the resource's own. {@code iri} itself if it is not a URI.
     */
    public static String canonical(String iri) {
        URI u;
        try {
            u = new URI(iri).normalize();
        } catch (URISyntaxException e) {
            return iri;
        }
        String scheme = u.getScheme() == null ? null : u.getScheme().toLowerCase(Locale.ROOT);
        StringBuilder sb = new StringBuilder(iri.length());
        if (scheme != null) {
            sb.append(scheme).append(':');
        }
        if (u.isOpaque()) {
            sb.append(percentNormalized(u.getRawSchemeSpecificPart()));
        } else {
            if (u.getRawAuthority() != null) {
                sb.append("//");
                if (u.getHost() != null) {
                    if (u.getRawUserInfo() != null) {
                        sb.append(u.getRawUserInfo()).append('@');
                    }
                    sb.append(u.getHost().toLowerCase(Locale.ROOT));
                    int port = u.getPort();
                    boolean defaultPort = ("http".equals(scheme) && port == 80)
                            || ("https".equals(scheme) && port == 443);
                    if (port != -1 && !defaultPort) {
                        sb.append(':').append(port);
                    }
                } else {
                    sb.append(u.getRawAuthority());
                }
            }
            String path = u.getRawPath() == null ? "" : u.getRawPath();
            sb.append(path.isEmpty() && u.getRawAuthority() != null ? "/" : percentNormalized(path));
            if (u.getRawQuery() != null) {
                sb.append('?').append(percentNormalized(u.getRawQuery()));
            }
        }
        if (u.getRawFragment() != null) {
            sb.append('#').append(percentNormalized(u.getRawFragment()));
        }
        return sb.toString();
    }

    /** Whether two IRIs are the same once both are in the {@link #canonical} form. */
    public static boolean sameIri(String a, String b) {
        return a != null && b != null && (a.equals(b) || canonical(a).equals(canonical(b)));
    }

    /** Percent-encodings of unreserved characters decoded, the rest upper-cased (RFC 3986 6.2.2). */
    private static String percentNormalized(String raw) {
        if (raw == null || raw.indexOf('%') < 0) {
            return raw;
        }
        StringBuilder out = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char ch = raw.charAt(i);
            if (ch == '%' && i + 2 < raw.length()
                    && Character.digit(raw.charAt(i + 1), 16) >= 0 && Character.digit(raw.charAt(i + 2), 16) >= 0) {
                int c = Character.digit(raw.charAt(i + 1), 16) << 4 | Character.digit(raw.charAt(i + 2), 16);
                if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                        || c == '-' || c == '.' || c == '_' || c == '~') {
                    out.append((char) c);
                } else {
                    out.append('%').append(Character.toUpperCase(raw.charAt(i + 1)))
                            .append(Character.toUpperCase(raw.charAt(i + 2)));
                }
                i += 2;
            } else {
                out.append(ch);
            }
        }
        return out.toString();
    }

    /** A position in one header field value. */
    private static final class Cursor {
        final String s;
        int pos;

        Cursor(String s) {
            this.s = s;
        }

        boolean atEnd() {
            return pos >= s.length();
        }

        char peek() {
            return s.charAt(pos);
        }

        void skipWhitespace() {
            while (!atEnd() && (peek() == ' ' || peek() == '\t')) {
                pos++;
            }
        }

        void skipSeparators() {
            while (!atEnd() && (peek() == ' ' || peek() == '\t' || peek() == ',')) {
                pos++;
            }
        }

        /** A token: everything up to whitespace, {@code =}, {@code ;} or {@code ,}. */
        String token() {
            int start = pos;
            while (!atEnd() && " \t=;,\"".indexOf(peek()) < 0) {
                pos++;
            }
            return s.substring(start, pos);
        }

        /** A quoted-string (RFC 9110 section 5.6.4), unescaped. */
        String quoted() {
            StringBuilder out = new StringBuilder();
            pos++; // the opening quote
            while (!atEnd()) {
                char ch = s.charAt(pos++);
                if (ch == '"') {
                    return out.toString();
                }
                if (ch == '\\' && !atEnd()) {
                    ch = s.charAt(pos++);
                }
                out.append(ch);
            }
            throw new IllegalArgumentException("unterminated quoted-string");
        }

        /** Past the current link-value, honouring {@code <...>} and quoted-strings, to the next comma. */
        void skipLinkValue() {
            boolean inTarget = false;
            boolean inQuotes = false;
            while (!atEnd()) {
                char ch = s.charAt(pos++);
                if (inQuotes) {
                    if (ch == '\\' && !atEnd()) {
                        pos++;
                    } else if (ch == '"') {
                        inQuotes = false;
                    }
                } else if (inTarget) {
                    inTarget = ch != '>';
                } else if (ch == '"') {
                    inQuotes = true;
                } else if (ch == '<') {
                    inTarget = true;
                } else if (ch == ',') {
                    return;
                }
            }
        }
    }

    // ----- characters -----

    private static boolean hasControl(String s) {
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch < 0x20 || ch == 0x7f || (ch >= 0x80 && ch < 0xa0) || ch == ' ' || ch == ' ') {
                return true;
            }
        }
        return false;
    }

    private static boolean isPrintableAscii(String s) {
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch < 0x20 || ch > 0x7e) {
                return false;
            }
        }
        return true;
    }

    private static boolean isVisibleAscii(String s) {
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch <= 0x20 || ch > 0x7e) {
                return false;
            }
        }
        return true;
    }

    private static String quoteForMessage(String s) {
        String shown = s.length() > 80 ? s.substring(0, 80) + "..." : s;
        StringBuilder out = new StringBuilder("\"");
        for (int i = 0; i < shown.length(); i++) {
            char ch = shown.charAt(i);
            out.append(ch < 0x20 || ch == 0x7f ? '?' : ch);
        }
        return out.append('"').toString();
    }
}
