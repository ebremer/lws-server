package com.ebremer.lws.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.TreeMap;
import org.eclipse.jetty.server.Server;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * What follows a refusal whose request had a body that the server did not read.
 *
 * <p>The rest of that body is still to come, so the connection can only be used again once it has been
 * read. Otherwise it has to be closed, and RFC 9112 section 9.6 has the server say so in its last
 * response: {@code Connection: close}. This server used to close it without a word. A client that sent
 * its next request on it got no answer, and for anything but a {@code GET} could not know whether it
 * had been carried out. {@code java.net.http.HttpClient} sends the headers and the body separately, so
 * this was a race, and failed one test or another in half of the builds.
 *
 * <p>So this speaks HTTP over a plain socket, where there is no race: the body is sent when the test
 * says so.
 *
 * @author Erich Bremer
 */
class UnreadBodyTest {

    private static final int PATIENCE_MILLIS = 10_000;

    private static Server server;
    private static LwsComponents components;
    private static int port;

    @BeforeAll
    static void start() throws Exception {
        try (ServerSocket socket = new ServerSocket(0)) {
            port = socket.getLocalPort();
        }
        Properties p = new Properties();
        p.setProperty("lws.base-uri", "http://localhost:" + port);
        // Open mode: this class asserts what happens to connections, not who may do what.
        p.setProperty("lws.dev.open", "true");
        p.setProperty("lws.data-dir", TestDirs.create().toString());
        p.setProperty("lws.max-request-bytes", "1000");
        LwsConfiguration config = LwsConfiguration.of(p);
        components = LwsComponents.create(config);
        server = new Server(port);
        server.setHandler(JettyLauncher.buildHandler(components, config));
        server.start();
        try (Connection connection = new Connection()) {
            connection.send("PUT", "/there", "Content-Type: text/plain", 5);
            connection.sendBody(5);
            assertEquals(201, connection.receive().status());
        }
    }

    @AfterAll
    static void stop() throws Exception {
        if (server != null) {
            server.stop();
        }
        if (components != null) {
            components.close();
        }
    }

    /** Every way in which a request is refused before its body is read, by each of the servlets. */
    @ParameterizedTest(name = "{0} {1} ({2}): {3}")
    @CsvSource({
            "PUT, /there, Content-Type: text/plain, 428",
            "PUT, /there, If-Match: \"x\", 412",
            "FOO, /there, Content-Type: text/plain, 405",
            "POST, /missing/, Content-Type: text/plain, 404",
            "PUT, /.lws/x, Content-Type: text/plain, 404",
            "PUT, /there.desc, Content-Type: text/turtle, 428",
            "FOO, /there.meta, Content-Type: text/plain, 405",
            "POST, /.lws/type-search, Content-Type: application/json, 405",
            "FOO, /.lws/access-grants, Content-Type: text/plain, 405",
            "FOO, /.lws/subscriptions, Content-Type: text/plain, 405",
            "POST, /.lws/token, Content-Type: text/plain, 400",
            "FOO, /.lws/token, Content-Type: text/plain, 405",
            "POST, /.well-known/oauth-protected-resource, Content-Type: text/plain, 405",
            "POST, /.lws/storage-description, Content-Type: text/plain, 405",
            "PUT, /there, Authorization: Bearer nonsense, 401",
    })
    void theServerSaysThatItClosesTheConnection(String method, String path, String header, int status)
            throws Exception {
        try (Connection connection = new Connection()) {
            connection.send(method, path, header, 10);
            Response refusal = connection.receive();

            assertEquals(status, refusal.status(), refusal.body());
            assertTrue(refusal.closes(), "the connection is of no use any more: " + refusal.headers());
        }
    }

    /** What has arrived by then is read, which costs nothing, and the connection can be used again. */
    @Test
    void theConnectionIsKeptIfTheBodyIsThereAlready() throws Exception {
        try (Connection connection = new Connection()) {
            for (int i = 0; i < 3; i++) {
                connection.sendWithBody("PUT", "/there", "Content-Type: text/plain", 10);
                Response refusal = connection.receive();
                assertEquals(428, refusal.status());
                assertFalse(refusal.closes(), refusal.headers().toString());
            }
            connection.send("GET", "/there", "Accept: */*", -1);
            assertEquals("xxxxx", connection.receive().body());
        }
    }

    /** More than the server accepts is not read to the end, whether its length is declared or not. */
    @Test
    void theServerDoesNotReadABodyThatIsTooLarge() throws Exception {
        try (Connection connection = new Connection()) {
            connection.send("POST", "/", "Content-Type: text/plain", 1_000_000_000);
            Response refusal = connection.receive();
            assertEquals(413, refusal.status(), refusal.body());
            assertTrue(refusal.closes(), refusal.headers().toString());
        }
        try (Connection connection = new Connection()) {
            connection.send("POST", "/", "Transfer-Encoding: chunked\r\nContent-Type: text/plain", -1);
            connection.write("1000\r\n" + "x".repeat(0x1000) + "\r\n");
            Response refusal = connection.receive();
            assertEquals(413, refusal.status(), refusal.body());
            assertTrue(refusal.closes(), refusal.headers().toString());
        }
    }

    /** A client that waits for a go-ahead before it sends the body (RFC 9110, 10.1.1) is told, too. */
    @Test
    void aClientThatAsksFirstIsRefusedWithoutSendingTheBody() throws Exception {
        try (Connection connection = new Connection()) {
            connection.send("PUT", "/there", "Expect: 100-continue\r\nContent-Type: text/plain", 10);
            Response refusal = connection.receive();
            assertEquals(428, refusal.status());
            assertTrue(refusal.closes(), refusal.headers().toString());
        }
    }

    /** A refusal is complete in itself: its length is declared, and its body is the problem document. */
    @Test
    void aRefusalStillSaysHowLongItIs() throws Exception {
        try (Connection connection = new Connection()) {
            connection.send("GET", "/missing", "Accept: */*", -1);
            Response refusal = connection.receive();
            assertEquals(404, refusal.status());
            assertEquals("application/problem+json;charset=utf-8", refusal.headers().get("content-type"));
            assertEquals(String.valueOf(refusal.body().length()), refusal.headers().get("content-length"));
            assertFalse(refusal.closes());
            connection.send("HEAD", "/missing", "Accept: */*", -1);
            assertEquals(404, connection.receiveHead().status());
            connection.send("GET", "/there", "Accept: */*", -1);
            assertEquals(200, connection.receive().status(), "nothing follows the answer to a HEAD");
        }
    }

    private record Response(int status, Map<String, String> headers, String body) {

        boolean closes() {
            return "close".equalsIgnoreCase(headers.get("connection"));
        }
    }

    /** A connection to the server on which a request and its body are sent separately. */
    private static final class Connection implements AutoCloseable {

        private final Socket socket;

        Connection() throws IOException {
            socket = new Socket("localhost", port);
            socket.setSoTimeout(PATIENCE_MILLIS);
        }

        private void write(String text) throws IOException {
            socket.getOutputStream().write(text.getBytes(StandardCharsets.ISO_8859_1));
        }

        private static String head(String method, String path, String header, int length) {
            return method + " " + path + " HTTP/1.1\r\nHost: localhost:" + port + "\r\n" + header + "\r\n"
                    + (length < 0 ? "" : "Content-Length: " + length + "\r\n") + "\r\n";
        }

        /** Sends the headers only, with the length of a body unless that is negative. */
        void send(String method, String path, String header, int length) throws IOException {
            write(head(method, path, header, length));
        }

        void sendBody(int length) throws IOException {
            write("x".repeat(length));
        }

        /** Sends all of it at once. */
        void sendWithBody(String method, String path, String header, int length) throws IOException {
            write(head(method, path, header, length) + "x".repeat(length));
        }

        private String line() throws IOException {
            InputStream in = socket.getInputStream();
            StringBuilder line = new StringBuilder();
            while (true) {
                int b = in.read();
                if (b < 0) {
                    throw new EOFException("the server has closed the connection");
                }
                if (b == '\n') {
                    return line.toString().strip();
                }
                line.append((char) b);
            }
        }

        Response receiveHead() throws IOException {
            int status = Integer.parseInt(line().split(" ")[1]);
            Map<String, String> headers = new TreeMap<>();
            for (String line = line(); !line.isEmpty(); line = line()) {
                int colon = line.indexOf(':');
                headers.merge(line.substring(0, colon).toLowerCase(Locale.ROOT),
                        line.substring(colon + 1).strip(), (a, b) -> a + ", " + b);
            }
            return new Response(status, headers, "");
        }

        Response receive() throws IOException {
            Response head = receiveHead();
            int length = Integer.parseInt(head.headers().getOrDefault("content-length", "0"));
            byte[] body = socket.getInputStream().readNBytes(length);
            return new Response(head.status(), head.headers(), new String(body, StandardCharsets.UTF_8));
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }
}
