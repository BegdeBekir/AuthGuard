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
        if (testStatus < 0) return ERROR;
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
