package io.github.begdebekir.burp.writeproof;

import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import io.github.begdebekir.burp.common.MiniJson;
import io.github.begdebekir.burp.common.Net;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * The read-back machinery: find a writable text field to carry a marker, mark it, build the GET that reads the
 * resource back as the owner, and detect whether a marker survived. All string handling treats request and
 * response bodies as untrusted data.
 */
public final class ReadBack {

    private ReadBack() {}

    /** A field of the request body that can carry a marker, and whether it is a JSON leaf or an HTTP parameter. */
    public static final class Field {
        final String name;
        final List<Object> jsonPath;        // non-null for JSON fields
        final ParsedHttpParameter param;    // non-null for form / multipart fields
        final String original;

        Field(String name, List<Object> jsonPath, ParsedHttpParameter param, String original) {
            this.name = name;
            this.jsonPath = jsonPath;
            this.param = param;
            this.original = original;
        }

        public String name() { return name; }
        public String original() { return original; }
    }

    // ------------------------------------------------------------------ field discovery

    private static final List<String> PREFERRED = List.of(
            "name", "title", "description", "desc", "comment", "text", "note", "notes", "label", "subject",
            "content", "message", "body", "bio", "about", "displayname", "display_name", "nickname",
            "firstname", "first_name", "lastname", "last_name", "fullname", "full_name", "company", "city",
            "address", "street", "summary", "caption", "headline", "tagline");
    private static final List<String> AVOID = List.of(
            "password", "passwd", "pwd", "token", "secret", "csrf", "xsrf", "_method", "apikey", "api_key",
            "signature", "hash", "otp", "code", "captcha");

    /** Candidate text fields, preferred free-text ones first; the caller tries each until the control proves it
     *  is visible in the read-back. */
    public static List<Field> fields(HttpRequest req) {
        List<Field> out = new ArrayList<>();
        String body = req.bodyToString();
        if (isJson(req, body)) {
            return jsonFields(body);
        } else {
            for (ParsedHttpParameter p : req.parameters()) {
                if (p.type() != HttpParameterType.BODY && p.type() != HttpParameterType.MULTIPART_ATTRIBUTE
                        && p.type() != HttpParameterType.URL) continue;
                String v = urlDecode(p.value());
                if (!looksLikeText(v)) continue;
                out.add(new Field(p.name(), null, p, p.value()));
            }
        }
        out.sort((a, b) -> rank(a.name) - rank(b.name));
        return out;
    }

    /** Pure JSON field discovery (used by {@link #fields} and by the unit tests). */
    public static List<Field> jsonFields(String body) {
        List<Field> out = new ArrayList<>();
        Object root = MiniJson.tryParse(body);
        if (root != null) collectJson(root, new ArrayList<>(), out);
        out.sort((a, b) -> rank(a.name) - rank(b.name));
        return out;
    }

    private static void collectJson(Object node, List<Object> path, List<Field> out) {
        Map<String, Object> obj = MiniJson.asObject(node);
        if (obj != null) {
            for (Map.Entry<String, Object> e : obj.entrySet()) {
                List<Object> p = new ArrayList<>(path);
                p.add(e.getKey());
                Object v = e.getValue();
                if (v instanceof String s && looksLikeText(s)) out.add(new Field(e.getKey(), p, null, s));
                else if (v instanceof Map || v instanceof List) collectJson(v, p, out);
            }
            return;
        }
        List<Object> arr = MiniJson.asList(node);
        if (arr != null) {
            for (int i = 0; i < arr.size(); i++) {
                List<Object> p = new ArrayList<>(path);
                p.add(i);
                Object v = arr.get(i);
                if (v instanceof String s && looksLikeText(s)) out.add(new Field("[" + i + "]", p, null, s));
                else if (v instanceof Map || v instanceof List) collectJson(v, p, out);
            }
        }
    }

    private static int rank(String name) {
        String n = name.toLowerCase(Locale.ROOT);
        for (String a : AVOID) if (n.contains(a)) return 100;
        int idx = PREFERRED.indexOf(n);
        if (idx >= 0) return idx;
        for (int i = 0; i < PREFERRED.size(); i++) if (n.contains(PREFERRED.get(i))) return 50 + i;
        return 80;
    }

    /** A value we are willing to overwrite with a marker: short-ish free text, not a number/bool/uuid/email/url. */
    static boolean looksLikeText(String v) {
        if (v == null || v.isBlank() || v.length() > 200) return false;
        if (v.matches("-?\\d+(\\.\\d+)?")) return false;                                   // number
        if (v.equalsIgnoreCase("true") || v.equalsIgnoreCase("false") || v.equalsIgnoreCase("null")) return false;
        if (v.matches("[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")) return false;  // uuid
        if (v.matches("[^@\\s]+@[^@\\s]+\\.[^@\\s]+")) return false;                        // email (often validated)
        if (v.matches("https?://\\S+")) return false;                                      // url
        return true;
    }

    // ------------------------------------------------------------------ marking

    /** Return the write request with {@code marker} placed in {@code f}. */
    public static HttpRequest mark(HttpRequest req, Field f, String marker) {
        if (f.jsonPath != null) return req.withBody(markJson(req.bodyToString(), f, marker));
        return Net.withParamValue(req, f.param, marker);
    }

    /** Pure JSON marking (used by {@link #mark} and by the unit tests): return the body with {@code f} set to
     *  {@code marker}, or the body unchanged if it is not parseable. */
    public static String markJson(String body, Field f, String marker) {
        Object root = MiniJson.tryParse(body);
        if (root == null || f.jsonPath == null) return body;
        setAt(root, f.jsonPath, marker);
        return MiniJson.compact(root);
    }

    @SuppressWarnings("unchecked")
    private static void setAt(Object root, List<Object> path, String value) {
        Object node = root;
        for (int i = 0; i < path.size() - 1; i++) node = step(node, path.get(i));
        Object last = path.get(path.size() - 1);
        if (node instanceof Map && last instanceof String k) ((Map<String, Object>) node).put(k, value);
        else if (node instanceof List && last instanceof Integer idx) ((List<Object>) node).set(idx, value);
    }

    private static Object step(Object node, Object key) {
        if (node instanceof Map && key instanceof String k) return ((Map<?, ?>) node).get(k);
        if (node instanceof List && key instanceof Integer i) return ((List<?>) node).get(i);
        return null;
    }

    // ------------------------------------------------------------------ read-back request

    /** Build the GET that reads the written resource back, carrying the owner's original headers.
     *  {@code override} (optional) is an explicit URL or absolute path the user pinned as the read-back. */
    public static HttpRequest readBack(HttpRequest write, String override, String locationHeader) {
        String path = null;
        if (override != null && !override.isBlank()) {
            String o = override.trim();
            path = o.startsWith("http") ? pathFromUrl(o) : o;
        } else if (locationHeader != null && !locationHeader.isBlank()) {
            path = locationHeader.startsWith("http") ? pathFromUrl(locationHeader) : locationHeader.trim();
        } else {
            path = derivePath(write);
        }
        if (path == null) return null;
        HttpRequest r = write.withMethod("GET").withPath(path).withBody("");
        r = Net.removeHeaderAll(r, "Content-Type");
        r = Net.removeHeaderAll(r, "Content-Length");
        return r;
    }

    /** POST → collection path; PUT/PATCH/DELETE → same resource path. */
    static String derivePath(HttpRequest write) {
        return write.pathWithoutQuery();
    }

    static String pathFromUrl(String url) {
        int s = url.indexOf("://");
        if (s < 0) return url;
        int slash = url.indexOf('/', s + 3);
        return slash < 0 ? "/" : url.substring(slash);
    }

    // ------------------------------------------------------------------ detection helpers

    public static boolean contains(String haystack, String needle) {
        return haystack != null && needle != null && !needle.isEmpty() && haystack.contains(needle);
    }

    static boolean isJson(HttpRequest req, String body) {
        String ct = req.headerValue("Content-Type");
        if (ct != null && ct.toLowerCase(Locale.ROOT).contains("json")) return true;
        String b = body == null ? "" : body.trim();
        return b.startsWith("{") || b.startsWith("[");
    }

    static String urlDecode(String v) {
        try {
            return java.net.URLDecoder.decode(v.replace("+", "%20"), java.nio.charset.StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return v;
        }
    }

    public static String marker() {
        return "wp" + io.github.begdebekir.burp.common.Text.rand(8).toLowerCase(Locale.ROOT);
    }
}
