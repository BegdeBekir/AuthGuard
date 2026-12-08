package io.github.begdebekir.burp.authguard;

import io.github.begdebekir.burp.common.Similarity;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/** Pure decision logic: did the replayed request get the same data as the original? */
public enum Verdict {
    BYPASSED, SUSPICIOUS, ENFORCED, ERROR;

    public static final double SAME_PAGE = 0.92;
    public static final double LOOKS_ALIKE = 0.60;

    /**
     * @param enforcedPattern optional regex that, when found in the replayed response
     *                        (and not in the original), means access was denied
     */
    public static Verdict judge(int origStatus, String origBody, int testStatus, String testBody, Pattern enforcedPattern) {
        return judge(origStatus, origBody, testStatus, testBody, enforcedPattern, List.of());
    }

    /**
     * @param markers values only the privileged user may see (an admin e-mail, another tenant's name, an API key prefix…). When one of them
     *                is in the original response and also in the replayed one, the data leaked — whatever the page layout looks like.
     */
    public static Verdict judge(int origStatus, String origBody, int testStatus, String testBody, Pattern enforcedPattern, List<String> markers) {
        if (testStatus < 0) return ERROR;
        if (leakedMarker(origBody, testBody, markers) != null) return BYPASSED;
        if (enforcedPattern != null && enforcedPattern.matcher(testBody).find()
                && !enforcedPattern.matcher(origBody).find()) return ENFORCED;
        if (testStatus == 401 || testStatus == 403) return origStatus == testStatus ? SUSPICIOUS : ENFORCED;
        boolean origRedirect = origStatus >= 300 && origStatus < 400;
        boolean testRedirect = testStatus >= 300 && testStatus < 400;
        if (testRedirect && !origRedirect) return ENFORCED;
        double sim = Similarity.score(origBody, testBody);
        if (testStatus == origStatus && sim >= SAME_PAGE) return BYPASSED;
        if (testStatus == origStatus && sim >= LOOKS_ALIKE) return SUSPICIOUS;
        return ENFORCED;
    }

    /** First marker present in both responses, or null. Markers shorter than 4 characters are ignored (too unspecific). */
    public static String leakedMarker(String origBody, String testBody, List<String> markers) {
        if (markers == null || origBody == null || testBody == null) return null;
        for (String m : markers) {
            if (m == null || m.trim().length() < 4) continue;
            String t = m.trim();
            if (origBody.contains(t) && testBody.contains(t)) return t;
        }
        return null;
    }

    /** One marker per line (blank lines and # comments ignored). */
    public static List<String> parseMarkers(String text) {
        List<String> out = new ArrayList<>();
        if (text == null) return out;
        for (String line : text.split("\\r?\\n")) {
            String l = line.trim();
            if (!l.isEmpty() && !l.startsWith("#")) out.add(l);
        }
        return out;
    }

    /** Parses "Name: value" lines. Lines without a colon are ignored. */
    public static List<String[]> parseHeaders(String text) {
        List<String[]> out = new ArrayList<>();
        if (text == null) return out;
        for (String line : text.split("\\r?\\n")) {
            String l = line.trim();
            if (l.isEmpty() || l.startsWith("#")) continue;
            int c = l.indexOf(':');
            if (c <= 0) continue;
            out.add(new String[]{l.substring(0, c).trim(), l.substring(c + 1).trim()});
        }
        return out;
    }

    /** Parses "regex => replacement" lines. */
    public static List<String[]> parseRules(String text) {
        List<String[]> out = new ArrayList<>();
        if (text == null) return out;
        for (String line : text.split("\\r?\\n")) {
            String l = line.trim();
            if (l.isEmpty() || l.startsWith("#")) continue;
            int c = l.indexOf("=>");
            if (c <= 0) continue;
            out.add(new String[]{l.substring(0, c).trim(), l.substring(c + 2).trim()});
        }
        return out;
    }
}
