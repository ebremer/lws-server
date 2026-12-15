package com.ebremer.lws.server.core;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.Predicate;
import java.util.function.Supplier;
import jakarta.json.Json;
import jakarta.json.JsonArray;
import jakarta.json.JsonObject;
import jakarta.json.JsonString;
import jakarta.json.JsonValue;
import com.ebremer.lws.server.vocab.LWS;

/**
 * The <a href="https://w3c.github.io/lws-protocol/lws10-odrl-profile/">LWS ODRL Access Profile</a> as
 * w3c/lws-protocol #324 made it on 15 December 2026: each item of an access request's or grant's
 * {@code access} is an ODRL Policy — an ODRL {@code Request} in a request, an {@code Agreement} in a
 * grant — naming the profile, whose {@code permission}s each give an {@code action}, an
 * {@code assignee}, an {@code assigner} (required in a grant), one or more {@code target}s and any
 * {@code constraint}s. This class validates such a policy when it is submitted and decides, for
 * {@link AccessService#grants}, whether a stored one authorizes an operation. The earlier form, an
 * {@code AccessPolicy} with the action, assignee, target and constraints at its top level, is still
 * handled by {@link AccessService} as it always was.
 *
 * <p><b>Targets.</b> A target is either the URI of a single Storage Resource — which covers that
 * resource and nothing else: "When the resource is a container, the permission does not apply to the
 * resources contained within it" — or an {@code AssetCollection} whose {@code source} is a container,
 * covering the container and everything beneath it that satisfies all of the collection's
 * {@code refinement}s. Both are compared with the IRI the server asks about <em>exactly</em>, as
 * strings, the way the registry stores IRIs (as received, never decoded): a normalized comparison
 * would let a grant on {@code /c/%7Eu} cover {@code /c/~u}, which this server holds as a different
 * resource. Membership is a prefix of the source, which ends with {@code /}, so {@code /c/} does not
 * reach {@code /cx}.
 *
 * <p><b>create.</b> Creating is asked about the container the new resource would go into. A single
 * target allows creating directly in that container; a collection, in any container that is a member
 * of it, "provided that the created resource would itself be a member of the collection, including
 * satisfying all of the collection's refinements", which are "evaluated against the resource being
 * created, using the content and metadata supplied in the request that creates it": the
 * {@link RequestContext.Incoming} the HTTP layer records for a {@code POST} or {@code PUT}. A create
 * with no such description — a move into the container, the console — is not allowed by a refined
 * collection.
 *
 * <p><b>Fail-closed.</b> A constraint or refinement with an operand or operator this server does not
 * evaluate, a right operand of the wrong shape, or a subject that is not there (no client, no
 * declared purpose, no media type) is not satisfied, so the permission authorizes nothing; a policy
 * is never read as granting more than its text.
 *
 * @author Erich Bremer
 */
public final class OdrlAccessProfile {

    private OdrlAccessProfile() {
    }

    private static final String ODRL = "http://www.w3.org/ns/odrl/2/";
    private static final String XSD_DATETIME = "http://www.w3.org/2001/XMLSchema#dateTime";

    /** The actions, by term and by the IRI the profile's context maps each term to. */
    private static final java.util.Map<String, String> ACTIONS = java.util.Map.of(
            "read", "read", ODRL + "read", "read",
            "modify", "modify", ODRL + "modify", "modify",
            "delete", "delete", ODRL + "delete", "delete",
            "create", "create", LWS.NS + "create", "create");

    /** What an operand is evaluated against: a resource's media type and the types of its Link headers. */
    record Subject(String mediaType, Set<String> types) {
    }

    /** Whether {@code policy} is of the current form: an ODRL {@code Request} or {@code Agreement}. */
    public static boolean isOdrlPolicy(JsonObject policy) {
        return typeIncludes(policy, "Request") || typeIncludes(policy, "Agreement");
    }

    // ----- validation -----

    /** The members the profile gives each object; anything else is refused rather than ignored. */
    private static final Set<String> POLICY_MEMBERS = Set.of("type", "uid", "profile", "permission");
    private static final Set<String> PERMISSION_MEMBERS =
            Set.of("action", "assignee", "assigner", "target", "constraint", "uid");
    private static final Set<String> COLLECTION_MEMBERS = Set.of("type", "source", "refinement", "uid");
    private static final Set<String> CONDITION_MEMBERS = Set.of("leftOperand", "operator", "rightOperand", "uid");

    /**
     * Check a policy of the current form submitted as part of a request ({@code issuer} {@code null})
     * or of a grant issued by {@code issuer}, and return it as it is stored, with {@code uid} as its
     * identifier.
     *
     * <p>Refused ({@code 400}): what the profile says a policy MUST NOT be; a {@code profile} other than
     * this one, which ODRL says a processor that does not recognise it "MUST stop processing"; any
     * member the profile does not define — an ODRL {@code prohibition}, {@code duty}, {@code conflict}
     * or {@code inheritFrom}, or an {@code assignee} or {@code target} shared at the policy level —
     * which this server would otherwise store and silently not enforce, granting more than the policy
     * says; {@code format} or {@code type} as a permission's constraint, which the profile defines only
     * as an asset collection's refinements; a grant whose {@code assigner} is not the agent issuing
     * it, whose authority is the only one the grant carries; and targets outside this storage
     * ({@code inside} false), which could only ever authorize nothing or someone else's resources.
     *
     * <p>The {@code uid} is always the server's: ODRL requires a policy's to be unique, a client cannot
     * know the document's identifier before it is created, and a grant copied from a request would
     * otherwise carry the request's, making the two one node in their RDF.
     */
    static JsonObject validate(JsonObject policy, String issuer, String uid, Predicate<String> inside) {
        boolean grant = issuer != null;
        String kind = grant ? "Agreement" : "Request";
        requireMembers(policy, POLICY_MEMBERS, "an access policy");
        if (!typeIncludes(policy, kind)) {
            throw bad("each access policy of " + (grant ? "a grant" : "a request") + " must have the type \""
                    + kind + "\" (LWS ODRL Access Profile, Type)");
        }
        JsonValue profile = policy.get("profile");
        if (!(profile instanceof JsonString p && p.getString().equals(LWS.ODRL_PROFILE))
                && !(profile instanceof JsonArray a && a.size() == 1 && stringOrArrayIncludes(a, LWS.ODRL_PROFILE))) {
            throw bad("each access policy must name the profile " + LWS.ODRL_PROFILE + ", and no other");
        }
        if (!(policy.get("permission") instanceof JsonArray permissions) || permissions.isEmpty()) {
            throw bad("each access policy requires a non-empty \"permission\" array");
        }
        for (JsonValue p : permissions) {
            if (!(p instanceof JsonObject permission)) {
                throw bad("each permission must be an object");
            }
            validatePermission(permission, issuer, inside);
        }
        return Json.createObjectBuilder(policy).add("uid", uid).build();
    }

    private static void requireMembers(JsonObject object, Set<String> allowed, String what) {
        for (String member : object.keySet()) {
            if (!allowed.contains(member)) {
                throw bad("\"" + member + "\" is not part of " + what + " in the LWS ODRL Access Profile, and "
                        + "this server will not store what it would not enforce");
            }
        }
    }

    private static void validatePermission(JsonObject permission, String issuer, Predicate<String> inside) {
        requireMembers(permission, PERMISSION_MEMBERS, "a permission");
        List<String> actions = strings(permission.get("action"));
        if (actions.isEmpty()) {
            throw bad("each permission requires a non-empty \"action\" array");
        }
        for (String action : actions) {
            if (!ACTIONS.containsKey(action)) {
                throw bad("unsupported action: " + action + " (read, modify, create or delete)");
            }
        }
        boolean create = actions.stream().map(ACTIONS::get).anyMatch("create"::equals);
        String assignee = string(permission, "assignee");
        if (assignee == null || !isAbsoluteUri(assignee)) {
            throw bad("each permission requires an \"assignee\" URI");
        }
        JsonValue assigner = permission.get("assigner");
        if (issuer != null) {
            if (!(assigner instanceof JsonString a) || !a.getString().equals(issuer)) {
                throw bad("each permission of a grant requires an \"assigner\" (ODRL Agreement), which must be "
                        + issuer + ", the agent issuing it");
            }
        } else if (assigner != null && !(assigner instanceof JsonString a && isAbsoluteUri(a.getString()))) {
            throw bad("a permission's \"assigner\" must be a URI");
        }
        JsonValue targets = permission.get("target");
        List<JsonValue> values = targets instanceof JsonArray a ? a : targets == null ? List.of() : List.of(targets);
        if (values.isEmpty()) {
            throw bad("each permission requires a \"target\"");
        }
        for (JsonValue target : values) {
            if (target instanceof JsonString t) {
                requireTargetIri(t.getString(), inside);
                if (create && !t.getString().endsWith("/")) {
                    throw bad("a single target of a create permission must identify a container: " + t.getString());
                }
            } else if (target instanceof JsonObject collection) {
                requireMembers(collection, COLLECTION_MEMBERS, "an asset collection");
                if (!typeIncludes(collection, "AssetCollection")) {
                    throw bad("a target object must have the type \"AssetCollection\"");
                }
                String source = string(collection, "source");
                if (source == null) {
                    throw bad("an asset collection requires a \"source\", the URI of a container");
                }
                requireTargetIri(source, inside);
                if (!source.endsWith("/")) {
                    throw bad("an asset collection's source must be a container: " + source);
                }
                requireConditions(collection.get("refinement"), "refinement");
            } else {
                throw bad("a target is a URI or an asset collection object");
            }
        }
        requireConditions(permission.get("constraint"), "constraint");
    }

    private static void requireTargetIri(String iri, Predicate<String> inside) {
        if (!isAbsoluteUri(iri) || iri.indexOf('#') >= 0 || iri.indexOf('?') >= 0) {
            throw bad("a target must be the absolute URI of a Storage Resource: " + iri);
        }
        if (!inside.test(iri)) {
            throw bad("target " + iri + " is outside this storage");
        }
    }

    /** A constraint or refinement list: an array of objects that each give the three operand members. */
    private static void requireConditions(JsonValue conditions, String what) {
        if (conditions == null) {
            return;
        }
        if (!(conditions instanceof JsonArray list)) {
            throw bad("\"" + what + "\" must be an array");
        }
        for (JsonValue c : list) {
            if (!(c instanceof JsonObject o) || string(o, "leftOperand") == null || string(o, "operator") == null
                    || !o.containsKey("rightOperand")) {
                throw bad("each " + what + " needs a leftOperand, an operator and a rightOperand");
            }
            requireMembers(o, CONDITION_MEMBERS, "a " + what);
            String left = string(o, "leftOperand");
            if (what.equals("constraint") && (left.equals("format") || left.equals("type")
                    || left.equals("http://purl.org/dc/terms/format") || left.equals("http://purl.org/dc/terms/type"))) {
                throw bad("\"" + left + "\" describes a resource: it is an asset collection's refinement, not a "
                        + "permission's constraint (LWS ODRL Access Profile, Refinements)");
            }
        }
    }

    // ----- evaluation -----

    /**
     * Whether a stored policy of the current form authorizes {@code principal} to perform {@code mode}
     * on {@code iri}: it is an {@code Agreement} of this profile, and one of its permissions names the
     * principal (or everyone), an action covering the mode, a target covering the IRI, and constraints
     * that all hold. {@code resource} describes the resource at {@code iri}, loaded only if a
     * refinement or a resource-bound constraint needs it.
     */
    static boolean authorizes(JsonObject policy, LwsPrincipal principal, String iri, AclMode mode, Instant now,
            Supplier<Subject> resource) {
        if (mode == AclMode.CONTROL || !typeIncludes(policy, "Agreement")
                || !stringOrArrayIncludes(policy.get("profile"), LWS.ODRL_PROFILE)
                || !(policy.get("permission") instanceof JsonArray permissions)) {
            return false;
        }
        for (JsonValue p : permissions) {
            if (p instanceof JsonObject permission
                    && assigneeMatches(permission, principal)
                    && actionCovers(permission, mode)
                    && targetCovers(permission, iri, mode, resource)
                    && conditionsHold(permission.get("constraint"), false, principal, now, resource)) {
                return true;
            }
        }
        return false;
    }

    private static boolean assigneeMatches(JsonObject permission, LwsPrincipal principal) {
        String assignee = string(permission, "assignee");
        if (assignee == null) {
            return false;
        }
        return assignee.equals(LWS.FOAF_AGENT) || (principal != null && assignee.equals(principal.webId()));
    }

    private static boolean actionCovers(JsonObject permission, AclMode mode) {
        String needed = switch (mode) {
            case READ -> "read";
            case WRITE -> "modify";
            case APPEND -> "create";
            case DELETE -> "delete";
            case CONTROL -> null;
        };
        return needed != null && strings(permission.get("action")).stream().map(ACTIONS::get).anyMatch(needed::equals);
    }

    private static boolean targetCovers(JsonObject permission, String iri, AclMode mode, Supplier<Subject> resource) {
        JsonValue targets = permission.get("target");
        List<JsonValue> values = targets instanceof JsonArray a ? a : targets == null ? List.of() : List.of(targets);
        for (JsonValue target : values) {
            if (target instanceof JsonString t) {
                if (iri.equals(t.getString())) {
                    return true;
                }
            } else if (target instanceof JsonObject collection && typeIncludes(collection, "AssetCollection")) {
                String source = string(collection, "source");
                if (source == null || !source.endsWith("/") || !(iri.equals(source) || iri.startsWith(source))) {
                    continue;
                }
                JsonValue refinements = collection.get("refinement");
                if (refinements == null) {
                    return true;
                }
                RequestContext.Incoming in = RequestContext.incoming();
                if (mode == AclMode.APPEND) {
                    // The member is the resource about to be made inside the container `iri`, and only
                    // the request that makes it can say what it will be.
                    if (in != null && conditionsHold(refinements, true, null, null, () -> new Subject(
                            in.contentType(), in.types()))) {
                        return true;
                    }
                    continue;
                }
                if (!conditionsHold(refinements, true, null, null, resource)) {
                    continue;
                }
                // A write that replaces a member's content must leave a member: otherwise a grant to
                // modify the JPEGs in a collection would let the grantee replace one with anything.
                // The replacement's media type is the request's; its types are the stored ones and any
                // its request declares.
                if (mode == AclMode.WRITE && in != null) {
                    Set<String> types = new LinkedHashSet<>(resource.get().types());
                    types.addAll(in.types());
                    if (!conditionsHold(refinements, true, null, null, () -> new Subject(in.contentType(), types))) {
                        continue;
                    }
                }
                return true;
            }
        }
        return false;
    }

    /**
     * Whether every condition in a constraint or refinement list holds; an absent list holds. A
     * refinement describes which members of a collection a permission applies to, so only the
     * operands that describe a resource — {@code format} and {@code type}, the two the profile requires
     * of refinements — can hold for it; a constraint may also use {@code client}, {@code purpose} and
     * {@code dateTime}, which describe the request.
     */
    private static boolean conditionsHold(JsonValue conditions, boolean refinement, LwsPrincipal principal,
            Instant now, Supplier<Subject> resource) {
        if (conditions == null) {
            return true;
        }
        if (!(conditions instanceof JsonArray list)) {
            return false;
        }
        for (JsonValue c : list) {
            if (!(c instanceof JsonObject condition) || !holds(condition, refinement, principal, now, resource)) {
                return false;
            }
        }
        return true;
    }

    private static boolean holds(JsonObject condition, boolean refinement, LwsPrincipal principal, Instant now,
            Supplier<Subject> resource) {
        String left = string(condition, "leftOperand");
        String operator = string(condition, "operator");
        JsonValue right = condition.get("rightOperand");
        if (left == null || operator == null || right == null) {
            return false;
        }
        switch (left) {
            case "dateTime", ODRL + "dateTime" -> {
                return !refinement && compareInstant(now, operator, instantOf(right));
            }
            case "client", LWS.NS + "client" -> {
                String client = principal == null ? null : principal.clientId();
                return !refinement && single(client, operator, values(right));
            }
            case "purpose", ODRL + "purpose" -> {
                return !refinement && several(RequestContext.purposes(), operator, values(right));
            }
            case "format", "http://purl.org/dc/terms/format" -> {
                // A refinement's: the profile defines format and type only on asset collections, and
                // a constraint naming them is refused when it is submitted.
                if (!refinement || resource == null) {
                    return false;
                }
                String mediaType = baseMediaType(resource.get().mediaType());
                List<String> wanted = values(right).stream().map(OdrlAccessProfile::baseMediaType).toList();
                return single(mediaType, operator, wanted);
            }
            case "type", "http://purl.org/dc/terms/type" -> {
                return refinement && resource != null && several(resource.get().types(), operator, values(right));
            }
            default -> {
                return false; // an operand this server does not evaluate cannot be satisfied
            }
        }
    }

    /** A single-valued subject (a client, a media type) against the right operand's values. */
    private static boolean single(String subject, String operator, List<String> values) {
        if (subject == null || values.isEmpty()) {
            return false;
        }
        return switch (operator) {
            case "eq" -> values.size() == 1 && subject.equals(values.get(0));
            case "neq" -> values.size() == 1 && !subject.equals(values.get(0));
            case "isAnyOf" -> values.contains(subject);
            case "isNoneOf" -> !values.contains(subject);
            case "isAllOf" -> values.stream().allMatch(subject::equals);
            default -> false;
        };
    }

    /** A set-valued subject (the declared purposes, a resource's types) against the right operand's values. */
    private static boolean several(Set<String> subject, String operator, List<String> values) {
        if (subject == null || subject.isEmpty() || values.isEmpty()) {
            return false;
        }
        return switch (operator) {
            case "eq" -> values.size() == 1 && subject.contains(values.get(0));
            case "neq" -> values.size() == 1 && !subject.contains(values.get(0));
            case "isAnyOf" -> values.stream().anyMatch(subject::contains);
            case "isAllOf" -> subject.containsAll(values);
            case "isNoneOf" -> values.stream().noneMatch(subject::contains);
            default -> false;
        };
    }

    private static boolean compareInstant(Instant now, String operator, Instant bound) {
        if (now == null || bound == null) {
            return false;
        }
        return switch (operator) {
            case "eq" -> now.equals(bound);
            case "neq" -> !now.equals(bound);
            case "lt" -> now.isBefore(bound);
            case "gt" -> now.isAfter(bound);
            case "lteq" -> !now.isAfter(bound);
            case "gteq" -> !now.isBefore(bound);
            default -> false;
        };
    }

    /**
     * The values of a right operand, in any of the shapes the profile gives them: a string (an
     * {@code xsd:string}), a node object {@code {"id": ...}} (a URI), a value object
     * {@code {"@value": ...}}, or an array of those. Anything else contributes nothing.
     */
    private static List<String> values(JsonValue right) {
        List<String> out = new ArrayList<>();
        if (right instanceof JsonArray list) {
            for (JsonValue v : list) {
                String s = value(v);
                if (s != null) {
                    out.add(s);
                }
            }
        } else {
            String s = value(right);
            if (s != null) {
                out.add(s);
            }
        }
        return out;
    }

    private static String value(JsonValue v) {
        if (v instanceof JsonString s) {
            return s.getString();
        }
        if (v instanceof JsonObject o) {
            for (String key : List.of("id", "@id", "@value")) {
                if (o.get(key) instanceof JsonString s) {
                    return s.getString();
                }
            }
        }
        return null;
    }

    /**
     * A {@code dateTime} right operand: a value object whose {@code @value} is an
     * {@code xsd:dateTime} (its {@code type}, if given, that datatype), or — as policies of the earlier
     * form wrote it — a bare string; {@code null} for anything else.
     */
    private static Instant instantOf(JsonValue right) {
        String lexical;
        if (right instanceof JsonString s) {
            lexical = s.getString();
        } else if (right instanceof JsonObject o && o.get("@value") instanceof JsonString s) {
            JsonValue type = o.containsKey("type") ? o.get("type") : o.get("@type");
            if (type != null && !(type instanceof JsonString t
                    && (t.getString().equals("xsd:dateTime") || t.getString().equals(XSD_DATETIME)))) {
                return null;
            }
            lexical = s.getString();
        } else {
            return null;
        }
        try {
            return Instant.parse(lexical);
        } catch (DateTimeParseException e) {
            try {
                return java.time.OffsetDateTime.parse(lexical).toInstant();
            } catch (DateTimeParseException e2) {
                return null;
            }
        }
    }

    /** A media type without its parameters, lower-cased, for comparison; {@code null} stays {@code null}. */
    private static String baseMediaType(String mediaType) {
        if (mediaType == null) {
            return null;
        }
        int semi = mediaType.indexOf(';');
        return (semi < 0 ? mediaType : mediaType.substring(0, semi)).trim().toLowerCase(Locale.ROOT);
    }

    // ----- what other parts of the server read from a policy -----

    /** The assignees a policy of the current form names, one per permission, as absolute URIs. */
    static Set<String> assignees(JsonObject policy) {
        Set<String> out = new LinkedHashSet<>();
        if (policy.get("permission") instanceof JsonArray permissions) {
            for (JsonValue p : permissions) {
                if (p instanceof JsonObject permission) {
                    String assignee = string(permission, "assignee");
                    if (assignee != null && isAbsoluteUri(assignee)) {
                        out.add(assignee);
                    }
                }
            }
        }
        return out;
    }

    /**
     * Whether a grant's policy of the current form may be shown to an assignee through a client: some
     * permission names {@code webId} as its assignee, and every {@code client} constraint of that
     * permission is satisfied by {@code clientId}. The LWS ODRL profile's privacy consideration has a
     * server filter a grant with a {@code client} constraint "from responses to requests made by other
     * clients".
     */
    public static boolean visibleTo(JsonObject policy, String webId, String clientId) {
        if (webId == null || !(policy.get("permission") instanceof JsonArray permissions)) {
            return false;
        }
        for (JsonValue p : permissions) {
            if (!(p instanceof JsonObject permission) || !webId.equals(string(permission, "assignee"))) {
                continue;
            }
            boolean allowed = true;
            if (permission.get("constraint") instanceof JsonArray constraints) {
                for (JsonValue c : constraints) {
                    if (c instanceof JsonObject constraint) {
                        String left = string(constraint, "leftOperand");
                        String operator = string(constraint, "operator");
                        if (("client".equals(left) || (LWS.NS + "client").equals(left))
                                && !single(clientId, operator == null ? "" : operator,
                                        values(constraint.get("rightOperand")))) {
                            allowed = false;
                        }
                    }
                }
            }
            if (allowed) {
                return true;
            }
        }
        return false;
    }

    // ----- JSON helpers -----

    static boolean typeIncludes(JsonObject obj, String term) {
        JsonValue type = obj.get("type");
        return stringOrArrayIncludes(type, term) || stringOrArrayIncludes(type, ODRL + term);
    }

    private static boolean stringOrArrayIncludes(JsonValue value, String wanted) {
        if (value instanceof JsonString s) {
            return wanted.equals(s.getString());
        }
        if (value instanceof JsonArray a) {
            for (JsonValue v : a) {
                if (v instanceof JsonString s && wanted.equals(s.getString())) {
                    return true;
                }
            }
        }
        return false;
    }

    private static String string(JsonObject obj, String key) {
        return obj.get(key) instanceof JsonString s ? s.getString() : null;
    }

    /** A value that is a string, or an array of strings, as a list. */
    private static List<String> strings(JsonValue v) {
        if (v instanceof JsonString s) {
            return List.of(s.getString());
        }
        List<String> out = new ArrayList<>();
        if (v instanceof JsonArray a) {
            for (JsonValue e : a) {
                if (e instanceof JsonString s) {
                    out.add(s.getString());
                }
            }
        }
        return out;
    }

    private static boolean isAbsoluteUri(String value) {
        return SearchIndexService.isAbsoluteUri(value);
    }

    private static LwsException bad(String message) {
        return LwsException.badRequest(message);
    }

    /** The contexts a document with policies of the current form carries, in the order the profile shows. */
    static JsonArray contexts() {
        return Json.createArrayBuilder().add(LWS.JSON_CONTEXT).add(ODRL_CONTEXT).build();
    }

    /** The LWS ODRL Access Profile's JSON-LD context. */
    static final String ODRL_CONTEXT = "https://www.w3.org/ns/lws/odrl/v1";

    /** Whether a document's {@code @context} includes both contexts the profile requires. */
    static boolean hasContexts(JsonValue context) {
        return stringOrArrayIncludes(context, LWS.JSON_CONTEXT) && stringOrArrayIncludes(context, ODRL_CONTEXT);
    }
}
