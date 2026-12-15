package com.ebremer.lws.server.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import java.util.List;
import jakarta.json.Json;
import jakarta.json.JsonObject;
import jakarta.json.JsonValue;
import org.junit.jupiter.api.Test;

/**
 * The two faces of a linkset: RFC 8288 {@code Link} fields read into links with their anchors and
 * target attributes, and links written back out as fields (lws10-core, Metadata, since the Working
 * Draft of 14 December 2026, makes every link in a linkset a header of its resource).
 *
 * <p>What goes out is user-supplied and goes to every reader of the resource, so the refusals here
 * are the response-splitting guard: nothing a client stores can end a header field or add a
 * parameter that changes which link it is.
 *
 * @author Erich Bremer
 */
class WebLinksTest {

    private static final String RESOURCE = "https://s.example/c/doc";

    // ----- parse -----

    @Test
    void readsTargetsAnchorsAndAttributes() {
        List<WebLink> links = WebLinks.parse(List.of(
                "<https://licenses.example/by>; rel=\"license\"; title=\"CC BY\"; hreflang=en; hreflang=de, "
                        + "<../shapes/S>; rel=\"https://shapes.example/conformsTo\"; anchor=\"#it\""),
                RESOURCE, true);
        assertEquals(2, links.size());
        WebLink license = links.get(0);
        assertNull(license.anchor(), "no anchor parameter: the link is about the resource itself");
        assertEquals("license", license.rel());
        assertEquals("https://licenses.example/by", license.href());
        assertEquals("CC BY", license.attributes().getString("title"));
        assertEquals(List.of("en", "de"), license.attributes().getJsonArray("hreflang")
                .getValuesAs(jakarta.json.JsonString::getString));
        WebLink shape = links.get(1);
        assertEquals("https://s.example/shapes/S", shape.href(), "a relative target resolves against the request");
        assertEquals(RESOURCE + "#it", shape.anchor(), "and so does a relative anchor");
        assertEquals("https://shapes.example/conformsTo", shape.rel());
    }

    @Test
    void oneLinkPerRelationTypeAndRegisteredNamesLowerCased() {
        List<WebLink> links = WebLinks.parse(List.of("<https://x.example/>; rel=\"Related ALTERNATE\""),
                RESOURCE, true);
        assertEquals(List.of("related", "alternate"), links.stream().map(WebLink::rel).toList());
    }

    @Test
    void theFirstRelAnchorAndTitleWin() {
        WebLink link = WebLinks.parse(List.of(
                "<https://x.example/>; rel=related; rel=license; anchor=\"https://a.example/\"; "
                        + "anchor=\"https://b.example/\"; title=one; title=two"), RESOURCE, true).get(0);
        assertEquals("related", link.rel());
        assertEquals("https://a.example/", link.anchor());
        assertEquals("one", link.attributes().getString("title"));
    }

    @Test
    void decodesAnRfc8187Value() {
        WebLink link = WebLinks.parse(List.of("<https://x.example/>; rel=related; title*=UTF-8'fr'Caf%C3%A9"),
                RESOURCE, true).get(0);
        JsonObject title = link.attributes().getJsonArray("title*").getJsonObject(0);
        assertEquals("Café", title.getString("value"));
        assertEquals("fr", title.getString("language"));
    }

    @Test
    void commasAndSemicolonsInsideQuotesAndTargetsAreNotSeparators() {
        List<WebLink> links = WebLinks.parse(List.of(
                "<https://x.example/a,b;c>; rel=related; title=\"one, two; three\", <https://y.example/>; rel=next"),
                RESOURCE, true);
        assertEquals(2, links.size());
        assertEquals("https://x.example/a,b;c", links.get(0).href());
        assertEquals("one, two; three", links.get(0).attributes().getString("title"));
    }

    @Test
    void aLinkWithoutARelationIsNoLink() {
        assertTrue(WebLinks.parse(List.of("<https://x.example/>; title=orphan"), RESOURCE, true).isEmpty());
    }

    @Test
    void strictParsingRefusesWhatLenientParsingSkips() {
        String field = "<https://x.example/>; rel=related; title=\"unterminated, <https://y.example/>; rel=next";
        assertThrows(IllegalArgumentException.class, () -> WebLinks.parse(List.of(field), RESOURCE, true));
        String twoValues = "https://no-brackets.example/; rel=related, <https://y.example/>; rel=next";
        assertThrows(IllegalArgumentException.class, () -> WebLinks.parse(List.of(twoValues), RESOURCE, true));
        List<WebLink> lenient = WebLinks.parse(List.of(twoValues), RESOURCE, false);
        assertEquals(1, lenient.size(), "the malformed link-value is skipped, the next one read");
        assertEquals("next", lenient.get(0).rel());
    }

    @Test
    void aControlCharacterInATargetIsRefused() {
        assertThrows(IllegalArgumentException.class,
                () -> WebLinks.parse(List.of("<https://x.example/\u0001>; rel=related"), RESOURCE, true));
    }

    // ----- format -----

    @Test
    void writesWhatItReads() {
        String field = "<https://licenses.example/by>; rel=\"license\"; anchor=\"https://s.example/c/doc#it\";"
                + " title=\"CC \\\"BY\\\"\"; hreflang=\"en\"; hreflang=\"de\"";
        WebLink parsed = WebLinks.parse(List.of(field), RESOURCE, true).get(0);
        String written = WebLinks.format(parsed, RESOURCE);
        assertEquals(field, written);
        assertEquals(parsed, WebLinks.parse(List.of(written), RESOURCE, true).get(0));
    }

    @Test
    void theAnchorIsLeftOutForTheResourceItself() {
        WebLink link = new WebLink(RESOURCE, "license", "https://licenses.example/by", null);
        assertEquals("<https://licenses.example/by>; rel=\"license\"", WebLinks.format(link, RESOURCE));
    }

    @Test
    void nonAsciiTitlesAndTargetsAreEncoded() {
        WebLink link = new WebLink(null, "related", "https://x.example/café",
                Json.createObjectBuilder().add("title", "Café").build());
        String written = WebLinks.format(link, RESOURCE);
        assertEquals("<https://x.example/caf%C3%A9>; rel=\"related\"; title*=UTF-8''Caf%C3%A9", written);
        WebLink back = WebLinks.parse(List.of(written), RESOURCE, true).get(0);
        assertEquals("Café", back.attributes().getJsonArray("title*").getJsonObject(0).getString("value"));
    }

    @Test
    void nothingThatCouldSplitAResponseIsWritten() {
        assertNull(WebLinks.format(WebLink.of("related", "https://x.example/\r\nSet-Cookie: a=b"), RESOURCE));
        assertNull(WebLinks.format(WebLink.of("related\"; anchor=\"https://evil.example/", "https://x.example/"),
                RESOURCE), "a relation type that is neither registered-form nor a URI");
        assertNull(WebLinks.format(new WebLink("https://evil.example/\r\nX: y", "related", "https://x.example/",
                null), RESOURCE));
        String withBadTitle = WebLinks.format(new WebLink(null, "related", "https://x.example/",
                Json.createObjectBuilder().add("title", "a\r\nSet-Cookie: x").add("anchor", "https://evil.example/")
                        .add("bad name", "v").build()), RESOURCE);
        assertEquals("<https://x.example/>; rel=\"related\"", withBadTitle,
                "a control character, an anchor posing as an attribute and a non-token name are all left out");
    }

    // ----- validation of stored targets -----

    @Test
    void acceptsRfc9264TargetArrays() {
        assertNull(WebLinks.problemWithTarget(Json.createArrayBuilder()
                .add(Json.createObjectBuilder().add("href", "https://x.example/").add("title", "T")
                        .add("hreflang", Json.createArrayBuilder().add("en"))
                        .add("title*", Json.createArrayBuilder()
                                .add(Json.createObjectBuilder().add("value", "Café").add("language", "fr"))))
                .add(Json.createObjectBuilder().add("href", "relative/ok"))
                .build()));
    }

    @Test
    void refusesWhatIsNotALink() {
        for (JsonValue notLinks : List.<JsonValue>of(
                Json.createValue("a literal title"),
                Json.createArrayBuilder().add("Alice").build(),
                Json.createArrayBuilder().add(Json.createObjectBuilder().add("title", "no href")).build(),
                Json.createArrayBuilder().add(Json.createObjectBuilder().add("href", "has space")).build(),
                Json.createArrayBuilder().add(Json.createObjectBuilder().add("href", "https://x.example/")
                        .add("anchor", "https://evil.example/")).build(),
                Json.createArrayBuilder().add(Json.createObjectBuilder().add("href", "https://x.example/")
                        .add("title", "a\nb")).build(),
                Json.createArrayBuilder().add(Json.createObjectBuilder().add("href", "https://x.example/")
                        .add("n", 42)).build())) {
            assertNotNull(WebLinks.problemWithTarget(notLinks), notLinks.toString());
        }
    }

    @Test
    void relationTypesAreRegisteredNamesOrUris() {
        assertTrue(WebLinks.isRelationType("license"));
        assertTrue(WebLinks.isRelationType("License"));
        assertTrue(WebLinks.isRelationType("https://www.w3.org/ns/lws#storage"));
        assertFalse(WebLinks.isRelationType("two words"));
        assertFalse(WebLinks.isRelationType("rel\"x"));
        assertFalse(WebLinks.isRelationType(""));
        assertFalse(WebLinks.isRelationType("not/absolute"));
    }
}
