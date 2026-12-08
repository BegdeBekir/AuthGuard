package io.github.begdebekir.burp.authguard;

import io.github.begdebekir.burp.test.T;

import java.util.List;
import java.util.regex.Pattern;

public class SelfTest {
    public static void main(String[] args) {
        String page = "<html><h1>Invoice #1001</h1><p>Customer: Alice Smith, Total 99.90 EUR</p><p>Address: Main street 5</p></html>";
        String page2 = page.replace("1001", "1001 ").replace("</html>", "<!-- t=1733650000123 --></html>");
        String login = "<html><form action=/login>Please log in to continue</form></html>";
        Pattern denied = Pattern.compile("(?i)please log ?in|access denied");

        T.eq("identical response is BYPASSED", Verdict.BYPASSED, Verdict.judge(200, page, 200, page, denied));
        T.eq("volatile timestamp still BYPASSED", Verdict.BYPASSED, Verdict.judge(200, page, 200, page2, denied));
        T.eq("403 is ENFORCED", Verdict.ENFORCED, Verdict.judge(200, page, 403, "Forbidden", denied));
        T.eq("redirect to login is ENFORCED", Verdict.ENFORCED, Verdict.judge(200, page, 302, "", denied));
        T.eq("denied regex is ENFORCED", Verdict.ENFORCED, Verdict.judge(200, page, 200, login, denied));
        T.eq("network error is ERROR", Verdict.ERROR, Verdict.judge(200, page, -1, "", denied));
        String half = "<html><h1>Invoice #1001</h1><p>Customer: Alice Smith, Total 99.90 EUR</p><p>Address hidden for your role</p></html>";
        T.eq("partially similar is SUSPICIOUS", Verdict.SUSPICIOUS, Verdict.judge(200, page, 200, half, denied));
        T.eq("different page is ENFORCED", Verdict.ENFORCED, Verdict.judge(200, page, 200, "{\"error\":\"nope\"}", denied));

        var h = Verdict.parseHeaders("# c\nCookie: a=b; c=d\nAuthorization: Bearer x:y\nbogus\n");
        T.eq("parses two headers", 2, h.size());
        T.eq("keeps colon in value", "Bearer x:y", h.get(1)[1]);
        var r = Verdict.parseRules("id=1 => id=2\n# x => y\n");
        T.eq("parses one rule", 1, r.size());
        T.eq("rule replacement", "id=2", r.get(0)[1]);
        T.eq("marker leak = bypass despite different layout", Verdict.BYPASSED, Verdict.judge(200, "<h1>Admin</h1><p>ceo@acme.test</p>" + "x".repeat(400), 200, "<div>other layout</div><span>ceo@acme.test</span>", null, List.of("ceo@acme.test")));
        T.eq("marker only in test response is ignored", null, Verdict.leakedMarker("<p>hi</p>", "<p>ceo@acme.test</p>", List.of("ceo@acme.test")));
        T.check("short markers ignored", Verdict.leakedMarker("abc", "abc", List.of("ab")) == null);
        T.eq("markers parsed, comments skipped", List.of("a@b.test", "tenant-9"), Verdict.parseMarkers("# c\na@b.test\n\n tenant-9 \n"));
        T.done();
    }
}
