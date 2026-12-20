package com.ebremer.lws.server.core;

import java.io.OutputStream;
import java.util.Map;
import java.util.function.UnaryOperator;
import org.apache.jena.atlas.web.HttpException;
import org.apache.jena.query.ParameterizedSparqlString;
import org.apache.jena.rdf.model.Model;
import org.apache.jena.rdf.model.ModelFactory;
import org.apache.jena.rdfconnection.RDFConnection;
import org.apache.jena.riot.RDFDataMgr;
import org.apache.jena.riot.RDFFormat;
import org.apache.jena.update.UpdateAction;
import org.apache.jena.update.UpdateRequest;
import com.ebremer.lws.server.LwsConfiguration;
import com.ebremer.lws.server.rdf.RdfStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Manages each resource's <em>auxiliary description resource</em> (lws10-core, Metadata, since the
 * Working Draft of 14 December 2026, w3c/lws-protocol#323): the arbitrary RDF a client attaches to a
 * container or data resource, which its linkset names with the read-only {@code rel="describedby"}
 * link. "Every container or data resource MUST have an associated description resource, which is
 * created at the same time as the primary resource itself, and is only deleted when the primary
 * resource is deleted. The description resource MUST be available as {@code text/turtle}."
 *
 * <p><b>It exists exactly when its resource does.</b> Nothing is written when a resource is created:
 * until a client writes one, a resource's description is the empty graph, under an entity-tag derived
 * from the resource's IRI and creation time. That is the same thing as initialising an empty one at
 * create time, without a write per create or a store that can hold a resource without one. It is
 * never conflated with an RDF source's own content, which the draft allows: a client that wrote a
 * description to an address that was really the resource would have replaced its content.
 *
 * <p><b>Stored like an ACL</b> ({@code WacAclService}): one named graph per resource in the
 * server-owned {@code urn:x-lws:} namespace, which no request can name, and one entity-tag per
 * description in a graph beside it. The tag is stored rather than hashed from the graph because a
 * description, like an ACL, is free to use blank nodes, and {@link Etags#forModel} is not
 * blank-node-independent: a derived tag could change on every read and no conditional write could
 * ever match it.
 *
 * <p><b>Bound to its resource.</b> A delete erases it in the delete's own transaction
 * ({@link ResourceCleanup}) and a move carries it to the resource's new IRI in the move's
 * ({@link ResourceRelocation}), unchanged, as the draft has a moved resource's user-defined
 * metadata.
 *
 * <p>Who may read or write a description is decided by the caller, as for a linkset: exactly who may
 * read or write its resource.
 *
 * @author Erich Bremer
 */
public final class DescriptionService implements ResourceCleanup, ResourceRelocation {

    private static final Logger log = LoggerFactory.getLogger(DescriptionService.class);

    /** The prefix of the internal named graph holding a resource's description, joined to its IRI. */
    public static final String GRAPH_PREFIX = "urn:x-lws:description:";

    /** The graph holding one entity-tag per written description. */
    static final String META_GRAPH = "urn:x-lws:description-meta";
    private static final String ETAG = "urn:x-lws:descriptionEtag";

    private final RdfStore rdf;
    private final ResourceService resources;
    private final LwsConfiguration config;

    public DescriptionService(RdfStore rdf, ResourceService resources, LwsConfiguration config) {
        this.rdf = rdf;
        this.resources = resources;
        this.config = config;
    }

    /**
     * A description, the entity-tag naming this version of it, and the IRI of the resource it
     * describes.
     */
    public record Snapshot(Model model, String etag, String primaryIri) {
    }

    /** The named graph a resource's description is stored in: never the description's own IRI. */
    public static String graphName(String primaryIri) {
        return GRAPH_PREFIX + primaryIri;
    }

    /**
     * The description of an existing resource and its entity-tag, read as one state: taken
     * separately they could pair a body from one version with a tag from the next, the lost update
     * a tag exists to prevent ({@code LinksetService.get} and {@code WacAclService.readAcl} read
     * together for the same reason).
     */
    public Snapshot read(String targetPath) {
        return rdf.read(conn -> {
            LwsResource meta = resources.stat(conn, targetPath)
                    .orElseThrow(() -> LwsException.notFound(targetPath));
            return new Snapshot(written(conn, meta.iri()), etagOf(conn, meta), meta.iri());
        });
    }

    /** The entity-tag of an existing resource's description, for an advisory precondition check. */
    public String etag(String targetPath) {
        return rdf.read(conn -> {
            LwsResource meta = resources.stat(conn, targetPath)
                    .orElseThrow(() -> LwsException.notFound(targetPath));
            return etagOf(conn, meta);
        });
    }

    /**
     * Replace a resource's description, honouring {@code If-Match} as a compare-and-swap inside the
     * write transaction. Returns the new entity-tag.
     */
    public String put(String targetPath, Model replacement, IfMatch ifMatch) {
        return write(targetPath, ifMatch, current -> replacement);
    }

    /**
     * Apply a SPARQL Update, already checked by {@link SparqlUpdateGuard}, to a resource's
     * description, honouring {@code If-Match} inside the write transaction. Returns the new tag.
     */
    public String patch(String targetPath, UpdateRequest update, IfMatch ifMatch) {
        return write(targetPath, ifMatch, current -> {
            // Applied to the detached copy that written() made: updating a store-backed model and then
            // putting it back would alias the graph being replaced (ResourceService.patchSparql).
            try {
                UpdateAction.execute(update, current);
            } catch (RuntimeException e) {
                throw LwsException.badRequest("SPARQL Update failed: " + e.getMessage());
            }
            return current;
        });
    }

    /**
     * The read-modify-write of a description in one transaction: the resource must exist, the
     * precondition is compared against the tag stored now, and the result is bounded before it is
     * stored.
     *
     * <p>The bound is {@code lws.max-request-bytes} on the result's N-Triples form. A request body
     * is bounded on the way in, but a description grows by composition — each PATCH is applied to
     * what is already stored — so without one, many individually small, individually authorized
     * updates compose into a graph every later read has to load whole (the reason a JSON merge patch
     * of a stored document is bounded the same way).
     */
    private String write(String targetPath, IfMatch ifMatch, UnaryOperator<Model> mutation) {
        return rdf.write(conn -> {
            LwsResource meta = resources.stat(conn, targetPath)
                    .orElseThrow(() -> LwsException.notFound(targetPath));
            if (!ifMatch.namesState(etagOf(conn, meta))) {
                throw LwsException.preconditionFailed("Precondition Failed");
            }
            Model next = mutation.apply(written(conn, meta.iri()));
            requireBounded(next, config.maxRequestBytes());
            return store(conn, meta.iri(), next);
        });
    }

    /**
     * Store a description and mint the tag naming this version of it. An empty description is the
     * absence of the graph, but still gets a tag of its own: it is a version a client wrote.
     */
    private static String store(RDFConnection conn, String primaryIri, Model description) {
        deleteGraphIfAbsentIsFine(conn, graphName(primaryIri));
        if (!description.isEmpty()) {
            conn.put(graphName(primaryIri), description);
        }
        return writeEtag(conn, primaryIri);
    }

    // ----- the entity-tag -----

    /**
     * The tag of a resource's description: the stored one, or for a description never written, one
     * derived from the resource's IRI and creation time. The derived tag names the empty description
     * of this incarnation of the resource, so a resource deleted and created again at the same IRI
     * does not hand back the tag of the last one's.
     */
    private static String etagOf(RDFConnection conn, LwsResource meta) {
        String stored = readEtag(conn, meta.iri());
        return stored != null ? stored
                : Etags.sha16("description|" + meta.iri() + "|" + meta.created());
    }

    private static String readEtag(RDFConnection conn, String primaryIri) {
        ParameterizedSparqlString q = new ParameterizedSparqlString();
        q.setCommandText("SELECT ?e WHERE { GRAPH ?g { ?s ?p ?e } } LIMIT 1");
        q.setIri("g", META_GRAPH);
        q.setIri("s", graphName(primaryIri));
        q.setIri("p", ETAG);
        String[] holder = new String[1];
        conn.querySelect(q.asQuery(), row -> holder[0] = row.getLiteral("e").getString());
        return holder[0];
    }

    /** Mint and store a fresh tag: random, so two writes in the same instant still differ. */
    private static String writeEtag(RDFConnection conn, String primaryIri) {
        deleteEtag(conn, primaryIri);
        String tag = Etags.sha16(primaryIri + "|" + java.util.UUID.randomUUID());
        insertEtag(conn, primaryIri, tag);
        return tag;
    }

    private static void insertEtag(RDFConnection conn, String primaryIri, String tag) {
        ParameterizedSparqlString u = new ParameterizedSparqlString();
        u.setCommandText("INSERT DATA { GRAPH ?g { ?s ?p ?e } }");
        u.setIri("g", META_GRAPH);
        u.setIri("s", graphName(primaryIri));
        u.setIri("p", ETAG);
        u.setLiteral("e", tag);
        conn.update(u.asUpdate());
    }

    private static void deleteEtag(RDFConnection conn, String primaryIri) {
        ParameterizedSparqlString u = new ParameterizedSparqlString();
        u.setCommandText("DELETE WHERE { GRAPH ?g { ?s ?p ?e } }");
        u.setIri("g", META_GRAPH);
        u.setIri("s", graphName(primaryIri));
        u.setIri("p", ETAG);
        conn.update(u.asUpdate());
    }

    // ----- ResourceCleanup / ResourceRelocation -----

    /**
     * Erase a deleted resource's description and its tag, in the delete's own unit of work. Left
     * behind, a resource later created at the same IRI would inherit a description nobody wrote for
     * it (the H24 resurrection {@link ResourceCleanup} exists to prevent).
     */
    @Override
    public void onDelete(RDFConnection conn, String iri) {
        deleteGraphIfAbsentIsFine(conn, graphName(iri));
        deleteEtag(conn, iri);
    }

    /**
     * Carry each moved resource's description to the resource's new IRI, in the move's own
     * transaction ("auxiliary resources whose lifetime is bound to the moved resource remain bound
     * to it after the move", lws10-core, Moving Resources), unchanged: "the content of the moved
     * resource and its user-defined metadata are unaffected by the move". So nothing in it is
     * rewritten — unlike an ACL, whose {@code acl:accessTo} has to name the resource for it to grant
     * anything — and it keeps its entity-tag, which names the same content. A triple about the
     * resource's previous IRI keeps that IRI, as the content of a moved RDF source does.
     */
    @Override
    public void onMove(RDFConnection conn, Map<String, String> moved) {
        moved.forEach((from, to) -> {
            Model description = written(conn, from);
            String tag = readEtag(conn, from);
            // Whatever is stored at the new IRI is not this resource's description; the moved one,
            // or none, replaces it, as a create would have found none there.
            onDelete(conn, to);
            onDelete(conn, from);
            if (!description.isEmpty()) {
                conn.put(graphName(to), description);
            }
            if (tag != null) {
                insertEtag(conn, to, tag);
            }
        });
    }

    // ----- store helpers -----

    /**
     * What a client has written, as a detached copy: empty if there is no tag, whatever the graph
     * holds. Every write stores a tag and the delete of the resource erases it, so a graph without one
     * is what is left of a resource that is gone. Until 20 December 2026 decimals could stay behind
     * (see {@code Tdb2RdfStore.StoredGraph}), and nothing that creates a resource writes its
     * description, so they would have been read as that of the next resource at the IRI.
     */
    private static Model written(RDFConnection conn, String primaryIri) {
        return isWritten(conn, primaryIri) ? fetchOrEmpty(conn, graphName(primaryIri))
                : ModelFactory.createDefaultModel();
    }

    /** Whether a client has written a description of this resource, be it an empty one. */
    static boolean isWritten(RDFConnection conn, String primaryIri) {
        return readEtag(conn, primaryIri) != null;
    }

    /**
     * Refuse a description larger than {@code max} bytes of N-Triples ({@code 0} is unlimited),
     * counting rather than buffering, and stopping as soon as the bound is passed.
     */
    private static void requireBounded(Model model, long max) {
        if (max <= 0 || model.isEmpty()) {
            return;
        }
        final class Counter extends OutputStream {
            long n;

            @Override
            public void write(int b) {
                count(1);
            }

            @Override
            public void write(byte[] b, int off, int len) {
                count(len);
            }

            private void count(long len) {
                n += len;
                if (n > max) {
                    throw new TooLarge();
                }
            }
        }
        try {
            RDFDataMgr.write(new Counter(), model, RDFFormat.NTRIPLES);
        } catch (TooLarge e) {
            throw LwsException.badRequest("The description would be larger than " + max + " bytes");
        }
    }

    private static final class TooLarge extends RuntimeException {
        private static final long serialVersionUID = 1L;

        TooLarge() {
            super(null, null, false, false);
        }
    }

    /**
     * Read a named graph as a detached copy, treating "no such graph" as empty: TDB2 answers an
     * absent graph with an empty model, a remote Graph Store Protocol service with {@code 404}
     * (the disagreement {@code WacAclService.fetchOrEmpty} absorbs, for the same reason: most
     * resources have no description written).
     */
    private static Model fetchOrEmpty(RDFConnection conn, String graphName) {
        try {
            return ModelFactory.createDefaultModel().add(conn.fetch(graphName));
        } catch (HttpException e) {
            if (e.getStatusCode() == 404) {
                return ModelFactory.createDefaultModel();
            }
            throw e;
        }
    }

    /** Delete a named graph, treating "no such graph" as success, for the same reason. */
    private static void deleteGraphIfAbsentIsFine(RDFConnection conn, String graphName) {
        try {
            conn.delete(graphName);
        } catch (HttpException e) {
            if (e.getStatusCode() != 404) {
                throw e;
            }
        }
    }

    /**
     * Warn about resources whose name ends with the description suffix. They were created before the
     * suffix was reserved. The router still serves each at its own address — it takes precedence
     * over the description the address would otherwise name — so it can be read and deleted, but
     * until it is, the resource its name extends has a description no request can reach. Logged once
     * at startup; nothing is changed.
     */
    public void warnAboutShadowedResources() {
        try {
            java.util.List<String> shadowed = rdf.read(conn -> {
                ParameterizedSparqlString q = new ParameterizedSparqlString();
                q.setCommandText("SELECT DISTINCT ?s WHERE { GRAPH ?g { ?s ?p ?parent } "
                        + "FILTER(isIRI(?s) && (STRENDS(LCASE(STR(?s)), ?suffix) "
                        + "|| STRENDS(LCASE(STR(?s)), ?suffixSlash))) } LIMIT 20");
                q.setIri("g", ResourceRegistry.ADMIN_GRAPH);
                q.setIri("p", com.ebremer.lws.server.vocab.LWS.parent.getURI());
                q.setLiteral("suffix", Iris.DESCRIPTION_SUFFIX);
                q.setLiteral("suffixSlash", Iris.DESCRIPTION_SUFFIX + "/");
                java.util.List<String> out = new java.util.ArrayList<>();
                conn.querySelect(q.asQuery(), row -> out.add(row.getResource("s").getURI()));
                return out;
            });
            if (!shadowed.isEmpty()) {
                log.warn("{}{} stored resource(s) are named with the description suffix '{}', reserved since "
                        + "lws10-core of 14 December 2026. Each is still served at its address, but hides the "
                        + "description of the resource its name extends (<x>{} describes <x>) until it is "
                        + "deleted, and no new resource can be given such a name: {}",
                        shadowed.size(), shadowed.size() == 20 ? "At least " : "", Iris.DESCRIPTION_SUFFIX,
                        Iris.DESCRIPTION_SUFFIX, shadowed);
            }
        } catch (RuntimeException e) {
            log.debug("Could not check for resources shadowed by the description suffix: {}", e.toString());
        }
    }
}
