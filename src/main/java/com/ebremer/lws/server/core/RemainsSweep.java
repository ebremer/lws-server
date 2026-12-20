package com.ebremer.lws.server.core;

import java.util.ArrayList;
import java.util.List;
import org.apache.jena.query.ParameterizedSparqlString;
import org.apache.jena.rdfconnection.RDFConnection;
import org.apache.jena.vocabulary.XSD;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import com.ebremer.lws.server.LwsConfiguration;
import com.ebremer.lws.server.rdf.RdfStore;

/**
 * Removes what is left in the store of resources that were deleted or moved before 20 December 2026.
 *
 * <p>Until then the deletion of a graph could leave decimals behind (see
 * {@code Tdb2RdfStore.StoredGraph}). Nothing reads them any more: a resource created at the same IRI
 * clears its graph, and a description without a tag reads as empty. But they are data that somebody has
 * deleted, and the SPARQL endpoint, which sees every graph, still shows them.
 *
 * <p>This deletes without asking, so it only takes what can be nothing else. All of these have to hold:
 * <ul>
 *   <li>the graph is named like the content of a resource of this storage, or like a description;</li>
 *   <li>it is nobody's: there is no such resource, or it is none that keeps its content in a graph; and
 *       for a description, there is no tag, which every write of one stores;</li>
 *   <li>it holds nothing but decimals, the only values that could stay behind.</li>
 * </ul>
 * So an ACL of an earlier version, which {@code LegacyAclMigration} looks after, or a graph that an
 * operator has loaded, stays. What is left <em>beside</em> the content of a resource that was replaced
 * stays as well: nothing tells it from what its client has written. It goes with the next write.
 *
 * <p>It looks at every triple once, so it runs once for each store, and notes that in the same
 * transaction. This version leaves nothing behind that a second run could find.
 *
 * @author Erich Bremer
 */
public final class RemainsSweep {

    private static final Logger log = LoggerFactory.getLogger(RemainsSweep.class);

    /** The graph that says what was done to this store once and for all. */
    static final String MAINTENANCE_GRAPH = "urn:x-lws:maintenance";
    private static final String SWEPT = "urn:x-lws:remainsSwept";

    private RemainsSweep() {
    }

    /**
     * Sweep the store, unless that was done before. To be run before the server answers requests, and
     * before {@code LegacyAclMigration}, which takes a graph of no resource at an ACL address for an ACL.
     *
     * @return how many graphs were removed
     */
    public static int sweep(RdfStore rdf, LwsConfiguration config, ResourceRegistry registry) {
        return rdf.write(conn -> {
            if (conn.queryAsk(swept("ASK { GRAPH ?g { ?g ?p ?done } }").asQuery())) {
                return 0;
            }
            List<String> remains = new ArrayList<>();
            for (String graph : graphsOfDecimals(conn, config.baseUri() + "/")) {
                boolean owned = graph.startsWith(DescriptionService.GRAPH_PREFIX)
                        ? DescriptionService.isWritten(conn, graph.substring(DescriptionService.GRAPH_PREFIX.length()))
                        : registry.find(conn, graph)
                                .filter(resource -> resource.type() == ResourceType.RDF_SOURCE).isPresent();
                if (!owned) {
                    remains.add(graph);
                }
            }
            for (String graph : remains) {
                conn.delete(graph);
                log.warn("Removed what an earlier version had left in {} when it was deleted or moved", graph);
            }
            conn.update(swept("INSERT DATA { GRAPH ?g { ?g ?p true } }").asUpdate());
            return remains.size();
        });
    }

    private static ParameterizedSparqlString swept(String command) {
        ParameterizedSparqlString s = new ParameterizedSparqlString();
        s.setCommandText(command);
        s.setIri("g", MAINTENANCE_GRAPH);
        s.setIri("p", SWEPT);
        return s;
    }

    /** The graphs of descriptions, and those named like a resource of this storage, with nothing but decimals. */
    private static List<String> graphsOfDecimals(RDFConnection conn, String resources) {
        ParameterizedSparqlString q = new ParameterizedSparqlString();
        // One query for all, since there can be very many graphs. isLiteral first: datatype() of anything
        // else is an error, and a sum with an error in it is none.
        q.setCommandText("SELECT ?g WHERE { GRAPH ?g { ?s ?p ?o } "
                + "FILTER( STRSTARTS(STR(?g), ?resources) || STRSTARTS(STR(?g), ?descriptions) ) } GROUP BY ?g "
                + "HAVING( SUM( IF( isLiteral(?o) && datatype(?o) = ?decimal, 0, 1 ) ) = 0 ) ORDER BY ?g");
        q.setLiteral("resources", resources);
        q.setLiteral("descriptions", DescriptionService.GRAPH_PREFIX);
        q.setIri("decimal", XSD.decimal.getURI());
        List<String> names = new ArrayList<>();
        conn.querySelect(q.asQuery(), row -> names.add(row.getResource("g").getURI()));
        return names;
    }
}
