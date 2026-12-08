package io.github.begdebekir.burp.authguard;

import io.github.begdebekir.burp.common.Text;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Access-control matrix built from AuthGuard's results: one row per endpoint, one column per identity
 * (every low-privilege role and "Unauthenticated"), each cell the verdict for that identity.
 * Built from the table rows, so it also works for results restored from the project file.
 */
final class AccessMatrix {
    static final String UNAUTH = "Unauthenticated";
    private static final Pattern PART = Pattern.compile("(BYPASSED|SUSPICIOUS|ENFORCED|DIFFERENT|ERROR)\\s*\\(([^)]*)\\)");

    final List<String> roles = new ArrayList<>();
    final Map<String, Map<String, String>> cells = new LinkedHashMap<>();

    /** @param rows each row is {method, url, low-priv verdict cell, unauth verdict cell} */
    static AccessMatrix build(List<String[]> rows) { return build(rows, List.of()); }

    /** @param order role names in the order configured by the user (unknown roles follow) */
    static AccessMatrix build(List<String[]> rows, List<String> order) {
        AccessMatrix m = new AccessMatrix();
        Set<String> roleSet = new LinkedHashSet<>();
        boolean unauth = false;
        for (String[] r : rows) {
            String endpoint = r[0] + " " + stripQuery(r[1]);
            Map<String, String> row = m.cells.computeIfAbsent(endpoint, k -> new LinkedHashMap<>());
            for (Map.Entry<String, String> e : parse(r[2]).entrySet()) {
                roleSet.add(e.getKey());
                row.merge(e.getKey(), e.getValue(), AccessMatrix::worst);
            }
            if (r[3] != null && !r[3].isBlank() && !r[3].equals("-")) {
                unauth = true;
                row.merge(UNAUTH, r[3].trim(), AccessMatrix::worst);
            }
        }
        for (String r : order) if (roleSet.remove(r)) m.roles.add(r);
        m.roles.addAll(roleSet);
        if (unauth) m.roles.add(UNAUTH);
        return m;
    }

    /** "BYPASSED (support) · ENFORCED (user)" or a single "BYPASSED" (one role called Low-priv). */
    static Map<String, String> parse(String cell) {
        Map<String, String> out = new LinkedHashMap<>();
        if (cell == null || cell.isBlank() || cell.equals("-")) return out;
        Matcher m = PART.matcher(cell);
        boolean any = false;
        while (m.find()) {
            any = true;
            for (String role : m.group(2).split("\\s*,\\s*")) if (!role.isBlank()) out.put(role.trim(), m.group(1));
        }
        if (!any) out.put("Low-priv", cell.trim());
        return out;
    }

    static int rank(String v) {
        return switch (v == null ? "" : v) {
            case "BYPASSED" -> 4;
            case "SUSPICIOUS" -> 3;
            case "DIFFERENT" -> 2;
            case "ENFORCED" -> 1;
            default -> 0;
        };
    }

    static String worst(String a, String b) { return rank(b) > rank(a) ? b : a; }

    static String stripQuery(String url) {
        int q = url == null ? -1 : url.indexOf('?');
        return q < 0 ? String.valueOf(url) : url.substring(0, q);
    }

    String cell(String endpoint, String role) {
        String v = cells.getOrDefault(endpoint, Map.of()).get(role);
        return v == null ? "-" : v;
    }

    int count(String verdict) {
        int n = 0;
        for (Map<String, String> r : cells.values()) for (String v : r.values()) if (v.equals(verdict)) n++;
        return n;
    }

    String markdown() {
        StringBuilder sb = new StringBuilder("# Access-control matrix (AuthGuard)\n\n");
        sb.append(cells.size()).append(" endpoints, ").append(roles.size()).append(" identities; ")
                .append(count("BYPASSED")).append(" bypassed, ").append(count("SUSPICIOUS")).append(" suspicious.\n\n");
        sb.append("| Endpoint |");
        for (String r : roles) sb.append(' ').append(md(r)).append(" |");
        sb.append("\n|---|");
        sb.append(":---:|".repeat(roles.size())).append('\n');
        for (String e : cells.keySet()) {
            sb.append("| `").append(e.replace("`", "'")).append("` |");
            for (String r : roles) {
                String v = cell(e, r);
                sb.append(' ').append(v.equals("BYPASSED") ? "**BYPASSED**" : v).append(" |");
            }
            sb.append('\n');
        }
        return sb.toString();
    }

    String csv() {
        StringBuilder sb = new StringBuilder("Endpoint");
        for (String r : roles) sb.append(',').append(csvCell(r));
        sb.append('\n');
        for (String e : cells.keySet()) {
            sb.append(csvCell(e));
            for (String r : roles) sb.append(',').append(csvCell(cell(e, r)));
            sb.append('\n');
        }
        return sb.toString();
    }

    String html() {
        StringBuilder sb = new StringBuilder("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Access-control matrix</title><style>"
                + "body{font-family:system-ui,sans-serif;margin:24px}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 10px;font-size:13px}"
                + "td.e{font-family:monospace}td.BYPASSED{background:#f8b4b4;font-weight:bold}td.SUSPICIOUS{background:#fcd9a8}td.ENFORCED{background:#c6efce}"
                + "</style></head><body><h1>Access-control matrix (AuthGuard)</h1><p>")
                .append(cells.size()).append(" endpoints, ").append(roles.size()).append(" identities; ")
                .append(count("BYPASSED")).append(" bypassed, ").append(count("SUSPICIOUS")).append(" suspicious.</p><table><tr><th>Endpoint</th>");
        for (String r : roles) sb.append("<th>").append(Text.html(r)).append("</th>");
        sb.append("</tr>");
        for (String e : cells.keySet()) {
            sb.append("<tr><td class=\"e\">").append(Text.html(e)).append("</td>");
            for (String r : roles) {
                String v = cell(e, r);
                sb.append("<td class=\"").append(v.replaceAll("[^A-Z]", "")).append("\">").append(Text.html(v)).append("</td>");
            }
            sb.append("</tr>");
        }
        return sb.append("</table></body></html>").toString();
    }

    private static String md(String s) { return s.replace("|", "\\|"); }

    private static String csvCell(String s) {
        String v = s == null ? "" : s;
        if (v.matches("^[=+\\-@\t\r].*")) v = "'" + v; // no formula injection in spreadsheets
        return v.contains(",") || v.contains("\"") || v.contains("\n") ? "\"" + v.replace("\"", "\"\"") + "\"" : v;
    }
}
