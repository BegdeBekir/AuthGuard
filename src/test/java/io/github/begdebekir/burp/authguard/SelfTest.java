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
        String nl = String.valueOf((char) 10);
        var single = Verdict.parseRoles("# comment" + nl + "Cookie: s=1" + nl);
        T.eq("no sections = one role", 1, single.size());
        T.eq("default role name", "Low-priv", single.get(0).name());
        var roles = Verdict.parseRoles("[user]" + nl + "Cookie: s=1" + nl + "[tenant-b]" + nl + "Cookie: s=2" + nl + "\"tenant\":1 => \"tenant\":2" + nl + "[empty]" + nl + "# nothing" + nl);
        T.eq("two non-empty roles", 2, roles.size());
        T.eq("second role name", "tenant-b", roles.get(1).name());
        T.eq("rule with colon is a rule, not a header", 1, roles.get(1).headers().size());
        T.eq("role rule parsed", "\"tenant\":2", roles.get(1).rules().get(0)[1]);
        T.check("blank box = no roles", Verdict.parseRoles("# only comments" + nl).isEmpty());
        T.done();
    }
}
