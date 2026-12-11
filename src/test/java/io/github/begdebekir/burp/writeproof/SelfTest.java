package io.github.begdebekir.burp.writeproof;

import io.github.begdebekir.burp.common.MiniJson;
import io.github.begdebekir.burp.test.T;

import java.util.List;
import java.util.Map;

/** Offline unit tests of the pure logic: identity parsing, JSON field discovery/marking, text heuristics,
 *  read-back path derivation and verdict ranking. Request-level behaviour is covered by the end-to-end test. */
public final class SelfTest {

    public static void main(String[] args) {
        // ---- Identity parsing
        List<Identity> one = Identity.parse("Cookie: session=abc\nAuthorization: Bearer xyz\n");
        T.eq("single identity named attacker", "attacker", one.get(0).name);
        T.eq("single identity header count", 2, one.get(0).headers.size());
        T.check("single identity has no rules", one.get(0).rules.isEmpty());

        List<Identity> multi = Identity.parse(
                "# comment\n[user]\nCookie: session=u\n[other-tenant]\nCookie: session=t\ntenant_id=1 => tenant_id=2\n");
        T.eq("two identities parsed", 2, multi.size());
        T.eq("first role name", "user", multi.get(0).name);
        T.eq("second role name", "other-tenant", multi.get(1).name);
        T.eq("second role rule parsed", 1, multi.get(1).rules.size());
        T.eq("rule regex", "tenant_id=1", multi.get(1).rules.get(0)[0]);
        T.eq("rule replacement", "tenant_id=2", multi.get(1).rules.get(0)[1]);
        T.check("a colon line is a header, not a rule", multi.get(0).headers.size() == 1);
        T.check("blank text = no identities", Identity.parse("# only a comment\n\n").isEmpty());
        T.check("valid rewrite rules: no problems", Identity.invalidRules("[b]\nCookie: s=1\ntenant_id=1 => tenant_id=2\n").isEmpty());
        List<String> bad = Identity.invalidRules("[b]\nuser=(\\d+ => user=2\n");
        T.check("invalid rewrite rule reported", bad.size() == 1 && bad.get(0).contains("[b]") && bad.get(0).contains("user=("));
        T.check("WriteProof.Settings.ids adds the no-credentials identity",
                new WriteProofExtension.Settings("Cookie: s=1", "", "Cookie", true, false, true, true, 0).ids().size() == 2);

        // ---- looksLikeText heuristics
        T.check("plain text is markable", ReadBack.looksLikeText("My note"));
        T.check("number is not markable", !ReadBack.looksLikeText("42"));
        T.check("decimal is not markable", !ReadBack.looksLikeText("3.14"));
        T.check("boolean is not markable", !ReadBack.looksLikeText("true"));
        T.check("uuid is not markable", !ReadBack.looksLikeText("550e8400-e29b-41d4-a716-446655440000"));
        T.check("email is not markable", !ReadBack.looksLikeText("a@b.com"));
        T.check("url is not markable", !ReadBack.looksLikeText("https://x.y/z"));
        T.check("blank is not markable", !ReadBack.looksLikeText("   "));

        // ---- JSON field discovery prefers free-text fields, skips numbers/ids/avoided names
        String body = "{\"id\":7,\"role\":\"user\",\"name\":\"Alice\",\"age\":30,\"token\":\"deadbeef\",\"profile\":{\"bio\":\"hello\"}}";
        List<ReadBack.Field> fields = ReadBack.jsonFields(body);
        T.check("name is discovered", fields.stream().anyMatch(f -> f.name().equals("name")));
        T.check("nested bio is discovered", fields.stream().anyMatch(f -> f.name().equals("bio")));
        T.check("numeric id is not a field", fields.stream().noneMatch(f -> f.name().equals("id")));
        T.check("numeric age is not a field", fields.stream().noneMatch(f -> f.name().equals("age")));
        T.eq("preferred free-text field is first", "name", fields.get(0).name());
        T.check("token field ranks last (avoided), after name/bio",
                fields.indexOf(fields.stream().filter(f -> f.name().equals("token")).findFirst().orElseThrow())
                        > fields.indexOf(fields.stream().filter(f -> f.name().equals("name")).findFirst().orElseThrow()));

        // ---- JSON marking replaces only the chosen leaf, keeps the rest
        ReadBack.Field nameField = fields.stream().filter(f -> f.name().equals("name")).findFirst().orElseThrow();
        T.eq("field keeps its original value", "Alice", nameField.original());
        String marked = ReadBack.markJson(body, nameField, "wpmarker1");
        Map<String, Object> obj = MiniJson.asObject(MiniJson.parse(marked));
        T.eq("marker written into name", "wpmarker1", obj.get("name"));
        T.eq("other fields untouched (role)", "user", obj.get("role"));
        T.eq("other fields untouched (id)", 7L, obj.get("id"));

        ReadBack.Field bioField = fields.stream().filter(f -> f.name().equals("bio")).findFirst().orElseThrow();
        String marked2 = ReadBack.markJson(body, bioField, "wpnested");
        Map<String, Object> o2 = MiniJson.asObject(MiniJson.parse(marked2));
        T.eq("nested marker written", "wpnested", MiniJson.asObject(o2.get("profile")).get("bio"));
        T.eq("sibling of nested marker untouched", "Alice", o2.get("name"));

        // ---- an all-numeric/id body yields no markable field
        T.check("no markable field in an id-only body", ReadBack.jsonFields("{\"id\":1,\"qty\":2}").isEmpty());

        // ---- read-back path helpers
        T.eq("path from url", "/a/b?c=1", ReadBack.pathFromUrl("https://h.example/a/b?c=1"));
        T.eq("path from url root", "/", ReadBack.pathFromUrl("https://h.example"));

        // ---- marker format
        String m = ReadBack.marker();
        T.check("marker starts with wp", m.startsWith("wp"));
        T.check("marker is alphanumeric and lower-case", m.matches("wp[a-z0-9]{8}"));
        T.check("markers are unique", !m.equals(ReadBack.marker()));

        // ---- verdict ranking
        T.check("applied-despite-error outranks applied", Verdict.APPLIED_DESPITE_ERROR.rank > Verdict.APPLIED.rank);
        T.check("applied outranks not-applied-2xx", Verdict.APPLIED.rank > Verdict.NOT_APPLIED_BUT_2XX.rank);
        T.check("not-applied-2xx outranks plain not-applied", Verdict.NOT_APPLIED_BUT_2XX.rank > Verdict.NOT_APPLIED.rank);
        T.check("findings are exactly the two applied verdicts",
                Verdict.APPLIED.isFinding() && Verdict.APPLIED_DESPITE_ERROR.isFinding()
                        && !Verdict.NOT_APPLIED.isFinding() && !Verdict.NOT_APPLIED_BUT_2XX.isFinding()
                        && !Verdict.UNVERIFIABLE.isFinding());

        T.done();
    }
}
