package com.ebremer.lws.server.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.util.Map;
import java.util.Properties;
import org.apache.jena.query.DatasetFactory;
import org.apache.jena.rdf.model.Model;
import org.apache.jena.rdf.model.ModelFactory;
import org.apache.jena.update.UpdateFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import com.ebremer.lws.server.LwsConfiguration;
import com.ebremer.lws.server.core.ResourceService.TypeHint;
import com.ebremer.lws.server.core.ResourceService.WriteRequest;
import com.ebremer.lws.server.rdf.Tdb2RdfStore;
import com.ebremer.lws.server.storage.FileSystemBinaryStore;

/**
 * A description that nobody has written is empty, whatever the store holds under its name.
 *
 * <p>Until 20 December 2026 the deletion of a graph could leave decimals behind (see
 * {@code Tdb2RdfStoreTest}), so a store can still hold some of a description whose resource is long
 * gone. Creating a resource writes its content, which clears what was there, but not its description:
 * so these would have been read as that of the next resource at the same IRI.
 *
 * @author Erich Bremer
 */
class DescriptionServiceTest {

    private static final String BASE = "http://example.org";
    private static final String NOTE = BASE + "/note";
    private static final LwsPrincipal ALICE = new LwsPrincipal("https://alice.example/profile#me", "iss", null);

    @TempDir
    Path dir;

    private Tdb2RdfStore store;
    private DescriptionService descriptions;

    @BeforeEach
    void aResourceOverTheRemainsOfAnother() {
        store = new Tdb2RdfStore(DatasetFactory.createTxnMem());
        Properties p = new Properties();
        p.setProperty("lws.base-uri", BASE);
        p.setProperty("lws.owners", ALICE.webId());
        p.setProperty("lws.data-dir", dir.toString());
        LwsConfiguration config = LwsConfiguration.of(p);
        ResourceService resources = new ResourceService(store, new FileSystemBinaryStore(config.blobDir()),
                new ResourceRegistry(), (principal, iri, mode) -> true, config, Clock.systemUTC());
        resources.ensureStorageRoot();
        descriptions = new DescriptionService(store, resources, config);
        store.writeDo(conn -> conn.put(DescriptionService.graphName(NOTE), statement("left over")));
        resources.put("/note", ALICE, new WriteRequest("text/plain", "x".getBytes(StandardCharsets.UTF_8),
                TypeHint.AUTO, null));
    }

    private static Model statement(String value) {
        Model model = ModelFactory.createDefaultModel();
        return model.add(model.createResource(NOTE), model.createProperty("urn:p"), value);
    }

    private void assertSays(Model expected, String path) {
        Model found = descriptions.read(path).model();
        assertTrue(found.isIsomorphicWith(expected), found.listStatements().toList().toString());
    }

    @Test
    void whatIsLeftOfAnEarlierResourceIsNotRead() {
        assertSays(ModelFactory.createDefaultModel(), "/note");
    }

    @Test
    void whatIsLeftOfAnEarlierResourceIsNotPatched() {
        descriptions.patch("/note", UpdateFactory.create("INSERT DATA { <" + NOTE + "> <urn:p> \"new\" }"),
                IfMatch.of('"' + descriptions.etag("/note") + '"'));
        assertSays(statement("new"), "/note");
    }

    @Test
    void whatIsLeftOfAnEarlierResourceIsNotMoved() {
        String moved = BASE + "/moved";
        store.writeDo(conn -> descriptions.onMove(conn, Map.of(NOTE, moved)));
        for (String iri : new String[] {NOTE, moved}) {
            long left = store.read(conn -> conn.fetch(DescriptionService.graphName(iri)).size());
            assertEquals(0L, left, iri);
        }
    }

    @Test
    void whatSomebodyHasWrittenIsRead() {
        descriptions.put("/note", statement("written"), IfMatch.of('"' + descriptions.etag("/note") + '"'));
        assertSays(statement("written"), "/note");
    }
}
