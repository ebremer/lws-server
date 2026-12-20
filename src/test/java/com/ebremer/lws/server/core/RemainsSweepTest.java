package com.ebremer.lws.server.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Properties;
import org.apache.jena.datatypes.xsd.XSDDatatype;
import org.apache.jena.query.Dataset;
import org.apache.jena.rdf.model.Model;
import org.apache.jena.rdf.model.ModelFactory;
import org.apache.jena.rdfconnection.RDFConnection;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import com.ebremer.lws.server.LwsComponents;
import com.ebremer.lws.server.LwsConfiguration;
import com.ebremer.lws.server.TestDirs;
import com.ebremer.lws.server.core.ResourceService.TypeHint;
import com.ebremer.lws.server.core.ResourceService.WriteRequest;
import com.ebremer.lws.server.rdf.Tdb2RdfStore;

/**
 * {@link RemainsSweep} deletes without asking, so most of this is about what it leaves alone.
 *
 * <p>On a TDB2 store on disk, as only that has the remains, which are made here the way the server made
 * them: by deleting a graph over a plain Jena connection. Should a later Jena leave nothing behind,
 * {@code oldDelete} says so, and then this can go, with the sweep.
 *
 * @author Erich Bremer
 */
class RemainsSweepTest {

    private static final String BASE = "http://example.org";
    private static final LwsPrincipal ALICE = new LwsPrincipal("https://alice.example/profile#me", "iss", null);

    private final Path dir = TestDirs.create();
    private final ResourceRegistry registry = new ResourceRegistry();
    private LwsConfiguration config;
    private LwsComponents server;

    @BeforeEach
    void start() {
        Properties p = new Properties();
        p.setProperty("lws.base-uri", BASE);
        p.setProperty("lws.owners", ALICE.webId());
        p.setProperty("lws.data-dir", dir.toString());
        config = LwsConfiguration.of(p);
        server = LwsComponents.create(config);
        forgetTheSweep();
    }

    @AfterEach
    void stop() {
        server.close();
    }

    private Tdb2RdfStore store() {
        return (Tdb2RdfStore) server.rdfStore();
    }

    /** As in a store of an earlier version. */
    private void forgetTheSweep() {
        store().writeDo(conn -> conn.delete(RemainsSweep.MAINTENANCE_GRAPH));
    }

    private static Model decimals() {
        Model model = ModelFactory.createDefaultModel();
        for (String value : new String[] {"1.50", "100", "2.5"}) {
            model.add(model.createResource("urn:s"), model.createProperty("urn:p"),
                    model.createTypedLiteral(value, XSDDatatype.XSDdecimal));
        }
        return model;
    }

    private static Model more() {
        Model model = ModelFactory.createDefaultModel();
        return model.add(model.createResource("urn:s"), model.createProperty("urn:p"), "text");
    }

    private void write(String graph, Model... models) {
        store().writeDo(conn -> {
            for (Model model : models) {
                conn.load(graph, model);
            }
        });
    }

    /** Deletes a graph as earlier versions did, which leaves two of the three decimals. */
    private void oldDelete(String graph) {
        Dataset dataset = store().dataset();
        dataset.executeWrite(() -> {
            try (RDFConnection conn = RDFConnection.connect(dataset)) {
                conn.delete(graph);
            }
        });
        assertEquals(2, size(graph), "this Jena leaves nothing behind any more");
    }

    private long size(String graph) {
        return store().read(conn -> conn.fetch(graph).size());
    }

    private void create(String path, String type, String body) {
        server.resourceService().put(path, ALICE,
                new WriteRequest(type, body.getBytes(StandardCharsets.UTF_8), TypeHint.AUTO, null));
    }

    private int sweep() {
        return RemainsSweep.sweep(store(), config, registry);
    }

    @Test
    void whatIsLeftOfDeletedResourcesIsRemoved() {
        String[] graphs = {BASE + "/gone.ttl", BASE + "/c/gone", DescriptionService.graphName(BASE + "/gone.ttl"),
            DescriptionService.graphName(BASE + "/note")};
        // The description of this one is what is left of an earlier resource at its address.
        create("/note", "text/plain", "x");
        for (String graph : graphs) {
            write(graph, decimals(), more());
            oldDelete(graph);
        }

        assertEquals(graphs.length, sweep());

        for (String graph : graphs) {
            assertEquals(0, size(graph), graph);
        }
        assertTrue(server.resourceService().exists(BASE + "/note"));
    }

    /** A resource of another kind has been created since, which does not keep its content in a graph. */
    @Test
    void whatIsUnderAnotherKindOfResourceIsRemovedToo() {
        for (String path : new String[] {"/note", "/c/"}) {
            write(BASE + path, decimals());
            oldDelete(BASE + path);
        }
        create("/note", "text/plain", "x");
        server.resourceService().put("/c/", ALICE, new WriteRequest(null, new byte[0], TypeHint.CONTAINER, null));
        assertEquals(2, size(BASE + "/note"), "to create it has not cleared that");

        assertEquals(2, sweep());

        assertEquals(0, size(BASE + "/note") + size(BASE + "/c/"));
        assertTrue(server.resourceService().exists(BASE + "/note"));
        assertTrue(server.resourceService().exists(BASE + "/c/"));
    }

    @Test
    void nothingElseIsTouched() {
        // Both hold nothing but decimals, and somebody has written that.
        create("/numbers.ttl", "text/turtle", "<> <urn:p> 1.50, 2.5 .");
        server.descriptionService().put("/numbers.ttl", decimals(),
                IfMatch.of('"' + server.descriptionService().etag("/numbers.ttl") + '"'));
        String[] others = {BASE + "/legacy.acl", "http://example.org.evil/x", "http://elsewhere.example/x",
            "urn:x-lws:acl:" + BASE + "/x", "urn:mine", DescriptionService.graphName(BASE + "/numbers.ttl")};
        write(others[0], more(), decimals());
        for (String graph : new String[] {others[1], others[2], others[3], others[4]}) {
            write(graph, decimals());
        }
        long admin = size(ResourceRegistry.ADMIN_GRAPH);

        assertEquals(0, sweep());

        assertEquals(2, size(BASE + "/numbers.ttl"));
        assertEquals(4, size(others[0]), "something besides decimals is in it, so it is something else");
        for (int i = 1; i < others.length; i++) {
            assertEquals(3, size(others[i]), others[i]);
        }
        assertEquals(admin, size(ResourceRegistry.ADMIN_GRAPH));
    }

    /** Whoever put it there: a link is no decimal either, although it has no datatype to compare. */
    @Test
    void aGraphWithAnythingBesideDecimalsIsLeftAlone() {
        Model link = ModelFactory.createDefaultModel();
        link.add(link.createResource("urn:s"), link.createProperty("urn:p"), link.createResource("urn:o"));
        for (String graph : new String[] {BASE + "/loaded", DescriptionService.graphName(BASE + "/loaded")}) {
            write(graph, decimals(), link);

            assertEquals(0, sweep());

            assertEquals(4, size(graph), graph);
            forgetTheSweep();
        }
    }

    /** It looks at every triple, so once is enough, and this version leaves nothing behind. */
    @Test
    void itIsDoneOnceForEachStore() {
        assertEquals(0, sweep());
        write(BASE + "/later", decimals());

        assertEquals(0, sweep());

        assertEquals(3, size(BASE + "/later"));
    }

    @Test
    void theServerDoesItWhenItStarts() {
        String graph = BASE + "/gone.ttl";
        write(graph, decimals());
        oldDelete(graph);
        server.close();

        server = LwsComponents.create(config);

        assertEquals(0, size(graph));
        assertEquals(0, sweep(), "and has noted that");
    }
}
